//! `cardano-cli` (11.0) driver: queries, keys, and the build → sign/witness → submit → confirm
//! cycle every transaction command uses.
//!
//! Transactions are built with `conway transaction build`, which balances them and evaluates
//! the Plutus scripts in-process (cardano-api's ledger evaluator, with the protocol parameters,
//! UTxO and era history it queries from the node), so a script failure is reported before
//! anything is submitted; the node evaluates them again on submission. Each transaction gets a directory `<state>/tx/<UTC>-<label>/` with the body, the
//! witnesses, the signed transaction and the CBOR inputs, kept for auditing.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;

use crate::ctx::Ctx;

/// A `cardano-cli` invocation helper.
pub struct Cli<'a> {
    ctx: &'a Ctx,
}

/// One UTxO from `query utxo --output-json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Utxo {
    /// `txid#index`.
    pub txin: String,
    /// Address.
    pub address: String,
    /// Lovelace.
    pub lovelace: u64,
    /// Native tokens: (policy hex, asset name hex) → quantity.
    pub assets: BTreeMap<(String, String), u64>,
    /// Inline datum CBOR.
    pub inline_datum: Option<Vec<u8>>,
    /// Carries a datum (inline or hash).
    pub has_datum: bool,
    /// Carries a reference script.
    pub has_ref_script: bool,
}

impl Utxo {
    /// Only lovelace, no datum, no reference script: safe to spend as a fee input or collateral.
    pub fn is_pure_ada(&self) -> bool {
        self.assets.is_empty() && !self.has_datum && !self.has_ref_script
    }
}

/// `cardano-cli query tip`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tip {
    /// Slot.
    pub slot: u64,
    /// Epoch.
    pub epoch: u64,
    /// Block height.
    pub block: u64,
    /// Slots left in the epoch.
    pub slots_to_epoch_end: u64,
}

impl<'a> Cli<'a> {
    /// A driver for `ctx`'s devnet.
    pub fn new(ctx: &'a Ctx) -> Self {
        Cli { ctx }
    }

    fn command(&self) -> Command {
        let mut c = Command::new(&self.ctx.net.cardano_cli);
        c.env("CARDANO_NODE_SOCKET_PATH", &self.ctx.net.socket);
        c.env("CARDANO_NODE_NETWORK_ID", self.ctx.net.magic.to_string());
        c
    }

    /// Runs `cardano-cli <args>`; returns stdout or an error carrying stderr.
    pub fn run<I, S>(&self, args: I) -> Result<String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let args: Vec<OsString> = args.into_iter().map(|a| a.as_ref().to_os_string()).collect();
        let shown: Vec<String> = args.iter().take(4).map(|a| a.to_string_lossy().into_owned()).collect();
        let out = self
            .command()
            .args(&args)
            .output()
            .with_context(|| format!("running {} (set CARDANO_CLI or source devnet/env.sh)", self.ctx.net.cardano_cli.display()))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("cardano-cli {} … failed ({}):\n{}", shown.join(" "), out.status, truncate(err.trim(), 4000));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn magic(&self) -> String {
        self.ctx.net.magic.to_string()
    }

    /// `query tip`.
    pub fn tip(&self) -> Result<Tip> {
        let v: Value = serde_json::from_str(&self.run(["query", "tip", "--testnet-magic", &self.magic()])?)?;
        let get = |k: &str| v.get(k).and_then(Value::as_u64).ok_or_else(|| anyhow!("query tip: no {k} (is the node synced?): {v}"));
        Ok(Tip { slot: get("slot")?, epoch: get("epoch")?, block: get("block")?, slots_to_epoch_end: get("slotsToEpochEnd").unwrap_or(0) })
    }

    /// `query protocol-parameters`, also written to `out` (for `calculate-min-required-utxo`).
    pub fn protocol_parameters(&self, out: &Path) -> Result<Value> {
        self.run([
            OsStr::new("conway"),
            "query".as_ref(),
            "protocol-parameters".as_ref(),
            "--testnet-magic".as_ref(),
            self.magic().as_ref(),
            "--out-file".as_ref(),
            out.as_os_str(),
        ])?;
        Ok(serde_json::from_slice(&std::fs::read(out)?)?)
    }

    /// The UTxOs at an address.
    pub fn utxos(&self, address: &str) -> Result<Vec<Utxo>> {
        let v: Value = serde_json::from_str(&self.run([
            "conway",
            "query",
            "utxo",
            "--address",
            address,
            "--testnet-magic",
            &self.magic(),
            "--output-json",
        ])?)?;
        parse_utxos(&v)
    }

    /// One UTxO by reference, if unspent.
    pub fn utxo(&self, txin: &str) -> Result<Option<Utxo>> {
        let v: Value = serde_json::from_str(&self.run([
            "conway",
            "query",
            "utxo",
            "--tx-in",
            txin,
            "--testnet-magic",
            &self.magic(),
            "--output-json",
        ])?)?;
        Ok(parse_utxos(&v)?.into_iter().next())
    }

    /// `query stake-address-info`: `None` if the account is not registered.
    pub fn stake_address_info(&self, stake_address: &str) -> Result<Option<Value>> {
        let v: Value = serde_json::from_str(&self.run([
            "conway",
            "query",
            "stake-address-info",
            "--address",
            stake_address,
            "--testnet-magic",
            &self.magic(),
            "--output-json",
        ])?)?;
        Ok(v.as_array().and_then(|a| a.first()).cloned())
    }

    /// The reward balance of a registered reward account.
    pub fn reward_balance(&self, stake_address: &str) -> Result<Option<u64>> {
        Ok(self.stake_address_info(stake_address)?.map(|i| i.get("rewardAccountBalance").and_then(Value::as_u64).unwrap_or(0)))
    }

    /// `query gov-state`.
    pub fn gov_state(&self) -> Result<Value> {
        Ok(serde_json::from_str(&self.run(["conway", "query", "gov-state", "--testnet-magic", &self.magic()])?)?)
    }

    /// The transaction id of a transaction or body file.
    pub fn txid(&self, tx_file: &Path) -> Result<String> {
        let out = self.run([
            OsStr::new("conway"),
            "transaction".as_ref(),
            "txid".as_ref(),
            "--tx-file".as_ref(),
            tx_file.as_os_str(),
            "--output-json".as_ref(),
        ])?;
        let v: Value = serde_json::from_str(&out).with_context(|| format!("transaction txid output {out:?}"))?;
        v.get("txhash").and_then(Value::as_str).map(str::to_string).ok_or_else(|| anyhow!("transaction txid: no txhash in {out}"))
    }

    /// `calculate-min-required-utxo` for an output (`extra` adds datum / reference-script flags).
    pub fn min_utxo(&self, pp_file: &Path, tx_out: &str, extra: &[OsString]) -> Result<u64> {
        let mut args: Vec<OsString> =
            ["conway", "transaction", "calculate-min-required-utxo", "--protocol-params-file"].iter().map(OsString::from).collect();
        args.push(pp_file.into());
        args.push("--tx-out".into());
        args.push(tx_out.into());
        args.extend(extra.iter().cloned());
        let out = self.run(&args)?;
        // "Lovelace 1234" (older) or a bare number / JSON
        out.split_whitespace()
            .filter_map(|w| w.trim_matches(|c: char| !c.is_ascii_digit()).parse::<u64>().ok())
            .next_back()
            .ok_or_else(|| anyhow!("unexpected min-UTxO output {out:?}"))
    }

    /// Generates a payment key pair; returns the key hash.
    pub fn payment_keygen(&self, vkey: &Path, skey: &Path) -> Result<String> {
        self.run([
            OsStr::new("conway"),
            "address".as_ref(),
            "key-gen".as_ref(),
            "--verification-key-file".as_ref(),
            vkey.as_os_str(),
            "--signing-key-file".as_ref(),
            skey.as_os_str(),
        ])?;
        restrict(skey)?;
        self.payment_key_hash(vkey)
    }

    /// The hash of a payment verification key.
    pub fn payment_key_hash(&self, vkey: &Path) -> Result<String> {
        Ok(self
            .run([
                OsStr::new("conway"),
                "address".as_ref(),
                "key-hash".as_ref(),
                "--payment-verification-key-file".as_ref(),
                vkey.as_os_str(),
            ])?
            .trim()
            .to_string())
    }

    /// Writes the transaction body; `args` are everything between `build` and `--out-file`.
    pub fn build(&self, args: &[OsString], out: &Path) -> Result<()> {
        let mut all: Vec<OsString> = ["conway", "transaction", "build", "--testnet-magic"].iter().map(OsString::from).collect();
        all.push(self.magic().into());
        all.extend(args.iter().cloned());
        all.push("--out-file".into());
        all.push(out.into());
        self.run(&all).map(|_| ())
    }

    /// Signs a body with every key.
    pub fn sign(&self, body: &Path, skeys: &[PathBuf], out: &Path) -> Result<()> {
        let mut args: Vec<OsString> = ["conway", "transaction", "sign", "--tx-body-file"].iter().map(OsString::from).collect();
        args.push(body.into());
        for k in skeys {
            args.push("--signing-key-file".into());
            args.push(k.into());
        }
        args.push("--testnet-magic".into());
        args.push(self.magic().into());
        args.push("--out-file".into());
        args.push(out.into());
        self.run(&args).map(|_| ())
    }

    /// One key's witness of a body.
    pub fn witness(&self, body: &Path, skey: &Path, out: &Path) -> Result<()> {
        self.run([
            OsStr::new("conway"),
            "transaction".as_ref(),
            "witness".as_ref(),
            "--tx-body-file".as_ref(),
            body.as_os_str(),
            "--signing-key-file".as_ref(),
            skey.as_os_str(),
            "--testnet-magic".as_ref(),
            self.magic().as_ref(),
            "--out-file".as_ref(),
            out.as_os_str(),
        ])
        .map(|_| ())
    }

    /// Assembles a body and witnesses.
    pub fn assemble(&self, body: &Path, witnesses: &[PathBuf], out: &Path) -> Result<()> {
        let mut args: Vec<OsString> = ["conway", "transaction", "assemble", "--tx-body-file"].iter().map(OsString::from).collect();
        args.push(body.into());
        for w in witnesses {
            args.push("--witness-file".into());
            args.push(w.into());
        }
        args.push("--out-file".into());
        args.push(out.into());
        self.run(&args).map(|_| ())
    }

    /// Submits a signed transaction.
    pub fn submit(&self, tx: &Path) -> Result<()> {
        self.run([
            OsStr::new("conway"),
            "transaction".as_ref(),
            "submit".as_ref(),
            "--testnet-magic".as_ref(),
            self.magic().as_ref(),
            "--tx-file".as_ref(),
            tx.as_os_str(),
        ])
        .map(|_| ())
    }
}

/// At most the first `max` bytes of `s`, cut at a character boundary (cardano-cli's errors can
/// be long, e.g. a whole script context, and contain non-ASCII text).
pub fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Makes a secret file readable by its owner only.
pub fn restrict(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).with_context(|| format!("chmod 600 {}", path.display()))?;
    }
    Ok(())
}

/// Parses `query utxo --output-json`.
pub fn parse_utxos(v: &Value) -> Result<Vec<Utxo>> {
    let m = v.as_object().ok_or_else(|| anyhow!("query utxo: expected a JSON object"))?;
    let mut out = Vec::with_capacity(m.len());
    for (txin, u) in m {
        let value = u.get("value").and_then(Value::as_object).ok_or_else(|| anyhow!("UTxO {txin} without value"))?;
        let mut lovelace = 0;
        let mut assets = BTreeMap::new();
        for (k, q) in value {
            if k == "lovelace" {
                lovelace = q.as_u64().ok_or_else(|| anyhow!("UTxO {txin}: lovelace"))?;
            } else if let Some(names) = q.as_object() {
                for (name, n) in names {
                    assets.insert((k.clone(), name.clone()), n.as_u64().ok_or_else(|| anyhow!("UTxO {txin}: token quantity"))?);
                }
            }
        }
        let inline_datum = match u.get("inlineDatumRaw").and_then(Value::as_str) {
            Some(h) => Some(hex::decode(h).context("inlineDatumRaw")?),
            None => match u.get("inlineDatum") {
                Some(d) if !d.is_null() => Some(pop_core::PlutusData::from_json_detailed(&d.to_string())?.to_cbor()),
                _ => None,
            },
        };
        let has_datum = inline_datum.is_some()
            || u.get("datumhash").is_some_and(|d| !d.is_null())
            || u.get("inlineDatumhash").is_some_and(|d| !d.is_null());
        out.push(Utxo {
            txin: txin.clone(),
            address: u.get("address").and_then(Value::as_str).unwrap_or("").to_string(),
            lovelace,
            assets,
            inline_datum,
            has_datum,
            has_ref_script: u.get("referenceScript").is_some_and(|s| !s.is_null()),
        });
    }
    Ok(out)
}

/// Inputs for a transaction: pure-ADA UTxOs, largest first, until `need` lovelace are covered.
pub fn select_inputs(utxos: &[Utxo], need: u64) -> Result<Vec<Utxo>> {
    let mut pure: Vec<&Utxo> = utxos.iter().filter(|u| u.is_pure_ada()).collect();
    pure.sort_by(|a, b| b.lovelace.cmp(&a.lovelace).then(a.txin.cmp(&b.txin)));
    let mut picked = Vec::new();
    let mut total = 0u64;
    for u in pure {
        if total >= need {
            break;
        }
        total += u.lovelace;
        picked.push(u.clone());
    }
    if total < need {
        bail!("not enough funds: {} lovelace in pure-ADA UTxOs, {need} needed (fund the wallet: pop wallet fund <name> <ada>)", total);
    }
    Ok(picked)
}

/// A collateral input: the smallest pure-ADA UTxO of at least 5 ADA, else the largest. Collateral
/// is `collateralPercentage` (150%) of the fee; with the devnet's (mainnet's) prices a transaction
/// at the size and execution limits costs 155 381 + 44·16 384 + 0.0577·16.5·10⁶ + 7.21·10⁻⁵·10¹⁰
/// ≈ 2.55 ADA before reference-script fees, so 5 ADA covers the transactions this tool builds.
pub fn select_collateral(utxos: &[Utxo]) -> Result<Utxo> {
    let mut pure: Vec<&Utxo> = utxos.iter().filter(|u| u.is_pure_ada()).collect();
    pure.sort_by_key(|u| u.lovelace);
    pure.iter()
        .find(|u| u.lovelace >= 5_000_000)
        .or(pure.last())
        .map(|u| (*u).clone())
        .ok_or_else(|| anyhow!("no pure-ADA UTxO for collateral"))
}

/// The directory of a new transaction: `<state>/tx/<UTC>-<label>[-n]`.
pub fn tx_dir(ctx: &Ctx, label: &str) -> Result<PathBuf> {
    let base = ctx.dir("tx")?;
    let stamp = crate::time::format_iso8601(crate::time::now_ms()).replace([':', '-'], "");
    for n in 0..1000 {
        let name = if n == 0 { format!("{stamp}-{label}") } else { format!("{stamp}-{label}-{n}") };
        let d = base.join(name);
        if std::fs::create_dir(&d).is_ok() {
            return Ok(d);
        }
    }
    bail!("cannot create a transaction directory under {}", base.display())
}

/// Confirmation of a transaction.
#[derive(Clone, Debug)]
pub struct Confirmed {
    /// Block height (from Yaci Store, if indexed in time).
    pub block: Option<u64>,
    /// Slot.
    pub slot: Option<u64>,
}

/// Waits until the node shows output 0 of `tx_id` (the transaction is in the ledger), then
/// until Yaci Store has indexed it (later reads of metadata depend on it). The node's view is
/// authoritative; a slow indexer only produces a warning.
pub fn wait_confirmed(ctx: &Ctx, tx_id: &str, timeout: Duration) -> Result<Confirmed> {
    let cli = Cli::new(ctx);
    let t0 = Instant::now();
    loop {
        if cli.utxo(&format!("{tx_id}#0"))?.is_some() {
            break;
        }
        if t0.elapsed() > timeout {
            bail!("transaction {tx_id} not in the ledger after {}s (it may have expired; check its validity interval)", timeout.as_secs());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let store = crate::yaci::Store::new(ctx);
    loop {
        match store.tx(tx_id) {
            Ok(Some(t)) => {
                let c = Confirmed { block: t.get("block_height").and_then(Value::as_u64), slot: t.get("slot").and_then(Value::as_u64) };
                eprintln!(
                    "confirmed {tx_id} in block {} (slot {}) after {:.1}s",
                    c.block.unwrap_or(0),
                    c.slot.unwrap_or(0),
                    t0.elapsed().as_secs_f64()
                );
                return Ok(c);
            }
            Ok(None) if t0.elapsed() < timeout + Duration::from_secs(30) => std::thread::sleep(Duration::from_millis(500)),
            Ok(None) => {
                eprintln!("warning: {tx_id} is in the ledger but Yaci Store has not indexed it yet");
                return Ok(Confirmed { block: None, slot: None });
            }
            Err(e) => {
                eprintln!("warning: {tx_id} is in the ledger; Yaci Store unavailable: {e:#}");
                return Ok(Confirmed { block: None, slot: None });
            }
        }
    }
}

/// Builds, signs with `skeys`, submits and waits; prints `tx_id: …` on stdout. `args` are the
/// `transaction build` arguments. Returns the transaction id and its directory.
pub fn build_sign_submit(ctx: &Ctx, label: &str, args: &[OsString], skeys: &[PathBuf]) -> Result<(String, PathBuf)> {
    let cli = Cli::new(ctx);
    let dir = tx_dir(ctx, label)?;
    let body = dir.join("body.json");
    let signed = dir.join("signed.json");
    std::fs::write(
        dir.join("build-args.txt"),
        args.iter().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>().join("\n") + "\n",
    )?;
    cli.build(args, &body).with_context(|| format!("building the {label} transaction"))?;
    cli.sign(&body, skeys, &signed)?;
    let id = cli.txid(&signed)?;
    cli.submit(&signed).with_context(|| format!("submitting the {label} transaction {id}"))?;
    eprintln!("submitted {label} transaction {id}; waiting for confirmation");
    println!("tx_id: {id}");
    wait_confirmed(ctx, &id, Duration::from_secs(120))?;
    Ok((id, dir))
}

/// `OsString` arguments from string slices.
pub fn args<I: IntoIterator<Item = S>, S: Into<OsString>>(xs: I) -> Vec<OsString> {
    xs.into_iter().map(Into::into).collect()
}

/// Writes CBOR bytes to a file (`--…-cbor-file` arguments).
pub fn write_cbor(path: &Path, bytes: &[u8]) -> Result<PathBuf> {
    std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    Ok(path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn long_errors_are_cut_at_a_character_boundary() {
        // 3,999 ASCII bytes and a two-byte 'é' across byte 4,000 (the case that panicked)
        let s = format!("{}é tail", "x".repeat(3999));
        assert_eq!(truncate(&s, 4000), "x".repeat(3999));
        assert_eq!(truncate("short", 4000), "short");
        assert_eq!(truncate("ééé", 3), "é");
        assert_eq!(truncate("ééé", 4), "éé");
    }

    #[test]
    fn utxo_parsing_and_selection() {
        let v = json!({
            "aa#0": {"address": "addr_test1a", "value": {"lovelace": 5_000_000}},
            "aa#1": {"address": "addr_test1a", "value": {"lovelace": 20_000_000}},
            "bb#0": {"address": "addr_test1a", "value": {"lovelace": 2_000_000, "7e7e": {"9f9f": 1}}, "inlineDatumRaw": "d87980", "inlineDatum": {"constructor": 0, "fields": []}},
            "cc#0": {"address": "addr_test1a", "value": {"lovelace": 30_000_000}, "referenceScript": {"script": {}}},
            "dd#0": {"address": "addr_test1a", "value": {"lovelace": 1_000_000}, "inlineDatum": {"int": 1}}
        });
        let u = parse_utxos(&v).unwrap();
        assert_eq!(u.len(), 5);
        let bb = u.iter().find(|x| x.txin == "bb#0").unwrap();
        assert_eq!(bb.assets.get(&("7e7e".into(), "9f9f".into())), Some(&1));
        assert_eq!(bb.inline_datum, Some(vec![0xd8, 0x79, 0x80]));
        let dd = u.iter().find(|x| x.txin == "dd#0").unwrap();
        assert_eq!(dd.inline_datum, Some(vec![0x01]), "detailed JSON when the raw form is absent");
        assert!(!u.iter().find(|x| x.txin == "cc#0").unwrap().is_pure_ada());
        let picked = select_inputs(&u, 21_000_000).unwrap();
        assert_eq!(picked.iter().map(|x| x.txin.as_str()).collect::<Vec<_>>(), ["aa#1", "aa#0"]);
        assert!(select_inputs(&u, 26_000_000).is_err());
        assert_eq!(select_collateral(&u).unwrap().txin, "aa#0");
    }
}
