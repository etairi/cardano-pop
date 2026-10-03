//! Wallets: cardano-cli payment and stake keys with a base address (so their funds count as
//! stake, e.g. delegated to a DRep), funded from the devnet faucet.
//!
//! `<state>/wallets/<name>/`: `payment.{skey,vkey}`, `stake.{skey,vkey}`, `wallet.json`, and for
//! a DRep `drep.{skey,vkey}`. Signing keys are mode 0600.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::cardano::{args, Cli};
use crate::ctx::{check_name, Ctx};

/// `wallet.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wallet {
    /// Name.
    pub name: String,
    /// Base address (payment key + stake key).
    pub address: String,
    /// Reward account.
    pub stake_address: String,
    /// Payment key hash.
    pub payment_key_hash: String,
    /// Stake key hash.
    pub stake_key_hash: String,
    /// Network magic.
    pub network_magic: u32,
    /// Creation time.
    pub created_at: String,
    /// The wallet's directory (not serialised).
    #[serde(skip)]
    pub dir: PathBuf,
}

impl Wallet {
    /// The directory of wallet `name`.
    pub fn dir_of(ctx: &Ctx, name: &str) -> PathBuf {
        ctx.state.join("wallets").join(name)
    }

    /// Loads wallet `name`.
    pub fn load(ctx: &Ctx, name: &str) -> Result<Wallet> {
        check_name("wallet", name)?;
        let dir = Self::dir_of(ctx, name);
        let path = dir.join("wallet.json");
        let mut w: Wallet = serde_json::from_slice(
            &std::fs::read(&path)
                .with_context(|| format!("wallet {name:?} not found ({}); create it with `pop wallet new {name}`", path.display()))?,
        )?;
        ensure!(w.network_magic == ctx.net.magic, "wallet {name} is for network magic {}, not {}", w.network_magic, ctx.net.magic);
        w.dir = dir;
        Ok(w)
    }

    /// `payment.skey`.
    pub fn payment_skey(&self) -> PathBuf {
        self.dir.join("payment.skey")
    }

    /// `stake.skey`.
    pub fn stake_skey(&self) -> PathBuf {
        self.dir.join("stake.skey")
    }

    /// `stake.vkey`.
    pub fn stake_vkey(&self) -> PathBuf {
        self.dir.join("stake.vkey")
    }

    /// Creates wallet `name` (refuses to replace one).
    pub fn create(ctx: &Ctx, name: &str) -> Result<Wallet> {
        check_name("wallet", name)?;
        ctx.ensure_state()?;
        let dir = Self::dir_of(ctx, name);
        if dir.join("wallet.json").exists() {
            bail!("wallet {name} already exists ({})", dir.display());
        }
        std::fs::create_dir_all(&dir)?;
        let cli = Cli::new(ctx);
        let (pv, ps, sv, ss) = (dir.join("payment.vkey"), dir.join("payment.skey"), dir.join("stake.vkey"), dir.join("stake.skey"));
        let payment_key_hash = cli.payment_keygen(&pv, &ps)?;
        cli.run([
            std::ffi::OsStr::new("conway"),
            "stake-address".as_ref(),
            "key-gen".as_ref(),
            "--verification-key-file".as_ref(),
            sv.as_os_str(),
            "--signing-key-file".as_ref(),
            ss.as_os_str(),
        ])?;
        crate::cardano::restrict(&ss)?;
        let stake_key_hash = cli
            .run([
                std::ffi::OsStr::new("conway"),
                "stake-address".as_ref(),
                "key-hash".as_ref(),
                "--stake-verification-key-file".as_ref(),
                sv.as_os_str(),
            ])?
            .trim()
            .to_string();
        let magic = ctx.net.magic.to_string();
        let address = cli
            .run([
                std::ffi::OsStr::new("conway"),
                "address".as_ref(),
                "build".as_ref(),
                "--payment-verification-key-file".as_ref(),
                pv.as_os_str(),
                "--stake-verification-key-file".as_ref(),
                sv.as_os_str(),
                "--testnet-magic".as_ref(),
                magic.as_ref(),
            ])?
            .trim()
            .to_string();
        let stake_address = cli
            .run([
                std::ffi::OsStr::new("conway"),
                "stake-address".as_ref(),
                "build".as_ref(),
                "--stake-verification-key-file".as_ref(),
                sv.as_os_str(),
                "--testnet-magic".as_ref(),
                magic.as_ref(),
            ])?
            .trim()
            .to_string();
        let w = Wallet {
            name: name.to_string(),
            address,
            stake_address,
            payment_key_hash,
            stake_key_hash,
            network_magic: ctx.net.magic,
            created_at: crate::time::format_iso8601(crate::time::now_ms()),
            dir,
        };
        pop_core::files::write_json(&w.dir.join("wallet.json"), &w, false)?;
        Ok(w)
    }

    /// Lovelace held (all UTxOs) and the number of UTxOs.
    pub fn balance(&self, ctx: &Ctx) -> Result<(u64, usize)> {
        let u = Cli::new(ctx).utxos(&self.address)?;
        Ok((u.iter().map(|x| x.lovelace).sum(), u.len()))
    }

    /// Registers the wallet's stake key if needed (a deposit-return account must exist before a
    /// proposal; a vote delegation needs it too). Returns the transaction id if one was sent.
    pub fn ensure_stake_registered(&self, ctx: &Ctx) -> Result<Option<String>> {
        let cli = Cli::new(ctx);
        if cli.stake_address_info(&self.stake_address)?.is_some() {
            return Ok(None);
        }
        let dir = crate::cardano::tx_dir(ctx, "stake-reg-cert")?;
        let pp = cli.protocol_parameters(&dir.join("protocol-parameters.json"))?;
        let deposit = pp.get("stakeAddressDeposit").and_then(Value::as_u64).ok_or_else(|| anyhow!("no stakeAddressDeposit"))?;
        let cert = dir.join("stake.reg.cert");
        cli.run(
            args(["conway", "stake-address", "registration-certificate", "--stake-verification-key-file"])
                .into_iter()
                .chain([self.stake_vkey().into_os_string()])
                .chain(args(["--key-reg-deposit-amt".to_string(), deposit.to_string(), "--out-file".into()]))
                .chain([cert.clone().into_os_string()]),
        )?;
        let utxos = cli.utxos(&self.address)?;
        let inputs = crate::cardano::select_inputs(&utxos, deposit + 2_000_000)?;
        let mut a = Vec::new();
        for i in &inputs {
            a.extend(args(["--tx-in", &i.txin]));
        }
        a.extend(args(["--certificate-file"]));
        a.push(cert.into_os_string());
        a.extend(args(["--change-address", &self.address, "--witness-override", "2"]));
        eprintln!("registering the stake key of wallet {} (deposit {deposit} lovelace)", self.name);
        let (id, _) =
            crate::cardano::build_sign_submit(ctx, &format!("stake-reg-{}", self.name), &a, &[self.payment_skey(), self.stake_skey()])?;
        Ok(Some(id))
    }
}

/// `pop wallet new <name>`.
pub fn new(ctx: &Ctx, name: &str) -> Result<()> {
    let w = Wallet::create(ctx, name)?;
    println!("wallet: {}", w.name);
    println!("address: {}", w.address);
    println!("stake_address: {}", w.stake_address);
    println!("payment_key_hash: {}", w.payment_key_hash);
    Ok(())
}

/// `pop wallet fund <name> <ada>`: the devnet faucet (yaci-cli admin API), then waits until the
/// node shows the funds.
pub fn fund(ctx: &Ctx, name: &str, ada: u64) -> Result<()> {
    ensure!((1..=99_999_999_999).contains(&ada), "<ada> must be between 1 and 99 999 999 999");
    let w = Wallet::load(ctx, name)?;
    let (before, _) = w.balance(ctx)?;
    let url = format!("{}/local-cluster/api/addresses/topup", ctx.net.admin);
    let r = crate::http::post_json(&url, &json!({"address": w.address, "adaAmount": ada}), Duration::from_secs(60))?;
    let v = crate::http::json(&r, "topup").unwrap_or(Value::Null);
    ensure!(
        (200..300).contains(&r.status) && v.get("status").and_then(Value::as_bool) == Some(true),
        "topup refused: HTTP {} {}",
        r.status,
        String::from_utf8_lossy(&r.body)
    );
    let want = before + ada * 1_000_000;
    let t0 = Instant::now();
    loop {
        let (now, _) = w.balance(ctx)?;
        if now >= want {
            eprintln!("funded {} with {ada} ADA after {:.1}s", w.name, t0.elapsed().as_secs_f64());
            println!("balance_lovelace: {now}");
            return Ok(());
        }
        if t0.elapsed() > Duration::from_secs(90) {
            bail!("topup not visible after 90 s (balance {now}, expected >= {want})");
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// `pop wallet show [<name>]`.
pub fn show(ctx: &Ctx, name: Option<&str>) -> Result<()> {
    let names: Vec<String> = match name {
        Some(n) => vec![n.to_string()],
        None => {
            let dir = ctx.state.join("wallets");
            let mut v: Vec<String> = std::fs::read_dir(&dir)
                .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
                .unwrap_or_default();
            v.sort();
            v
        }
    };
    let cli = Cli::new(ctx);
    let mut out = Vec::new();
    for n in names {
        let w = Wallet::load(ctx, &n)?;
        let (lovelace, utxos) = w.balance(ctx)?;
        let info = cli.stake_address_info(&w.stake_address)?;
        let drep = w.dir.join("drep.json");
        out.push(json!({
            "name": w.name, "address": w.address, "stake_address": w.stake_address, "payment_key_hash": w.payment_key_hash,
            "lovelace": lovelace, "utxos": utxos,
            "stake_registered": info.is_some(),
            "reward_balance": info.as_ref().and_then(|i| i.get("rewardAccountBalance")).cloned(),
            "vote_delegation": info.as_ref().and_then(|i| i.get("voteDelegation")).cloned(),
            "drep": std::fs::read(&drep).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()),
        }));
    }
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
