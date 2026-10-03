//! Issuers (SPEC §3, §6.1): a zkbk Schnorr/Jubjub key, an admin wallet, the registry entry, and
//! issuance through the mock PAV oracle.
//!
//! `<state>/issuers/<name>/`: `issuer.secret.json` (0600), `issuer.public.json`, `issuer.json`,
//! `pav.json` (the PAV state: one PRF key per identifier), `registry.json` (the entry once
//! registered). The admin wallet is the wallet `<name>-admin`.

use std::ffi::OsString;
use std::path::PathBuf;

use anyhow::{anyhow, ensure, Context, Result};
use cip179::{Hash, Hash28, Hash32};
use pop_core::issuance::{IssuePolicy, IssueRequest, IssuerPublic, IssuerSecret, MockPav};
use pop_core::{JsonFile, OutputReference, Registration, ToPlutusData};
use serde::{Deserialize, Serialize};

use crate::cardano::{self, args, Cli};
use crate::ctx::{check_name, Ctx};
use crate::deployment::Deployment;
use crate::wallet::Wallet;

/// `issuer.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IssuerInfo {
    /// Name.
    pub name: String,
    /// The admin wallet.
    pub admin_wallet: String,
    /// `BE32(ipk.x)`.
    pub ipk_x: String,
    /// Creation time.
    pub created_at: String,
}

/// `registry.json`: the issuer's registry entry.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegistryRecord {
    /// `R`.
    pub registry_policy: Hash28,
    /// NFT asset name.
    pub asset_name: Hash32,
    /// The spent seed.
    pub seed: String,
    /// The UTxO holding the NFT when registered.
    pub utxo: String,
    /// The `Register` transaction.
    pub register_tx: String,
    /// The admin key hash in the datum.
    pub admin: Hash28,
    /// System start of the chain.
    pub system_start: String,
    /// When.
    pub registered_at: String,
}

/// The directory of issuer `name`.
pub fn dir(ctx: &Ctx, name: &str) -> Result<PathBuf> {
    check_name("issuer", name)?;
    Ok(ctx.state.join("issuers").join(name))
}

/// The issuer's registry record.
pub fn registry_record(ctx: &Ctx, name: &str) -> Result<RegistryRecord> {
    let p = dir(ctx, name)?.join("registry.json");
    Ok(serde_json::from_slice(
        &std::fs::read(&p).with_context(|| format!("issuer {name} is not registered ({}): pop issuer register {name}", p.display()))?,
    )?)
}

/// The issuer's public key file.
pub fn public(ctx: &Ctx, name: &str) -> Result<IssuerPublic> {
    Ok(IssuerPublic::load(&dir(ctx, name)?.join("issuer.public.json"))?)
}

/// The name of the issuer of the state directory whose key is `pk`, if any.
pub fn name_of_key(ctx: &Ctx, pk: &pop_core::JubjubAffine) -> Option<String> {
    let rd = std::fs::read_dir(ctx.state.join("issuers")).ok()?;
    rd.filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| public(ctx, n).map(|p| p.pk == *pk).unwrap_or(false))
}

/// The name of the issuer of the state directory whose registry entry is `asset_name`, if any.
pub fn name_of_registry_entry(ctx: &Ctx, asset_name: &Hash32) -> Option<String> {
    let rd = std::fs::read_dir(ctx.state.join("issuers")).ok()?;
    rd.filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| registry_record(ctx, n).map(|r| r.asset_name == *asset_name).unwrap_or(false))
}

/// `pop issuer init <name>`.
pub fn init(ctx: &Ctx, name: &str) -> Result<()> {
    let d = dir(ctx, name)?;
    ensure!(!d.join("issuer.secret.json").exists(), "issuer {name} already exists ({})", d.display());
    ctx.ensure_state()?;
    std::fs::create_dir_all(&d)?;
    let secret = IssuerSecret::generate(&mut rand::rngs::OsRng);
    secret.save_new(&d.join("issuer.secret.json"))?;
    let public = secret.public();
    public.save(&d.join("issuer.public.json"))?;
    let admin = format!("{name}-admin");
    let w = match Wallet::load(ctx, &admin) {
        Ok(w) => w,
        Err(_) => Wallet::create(ctx, &admin)?,
    };
    let ipk_x = hex::encode(pop_core::encoding::fq_to_be32(&public.pk.x));
    pop_core::files::write_json(
        &d.join("issuer.json"),
        &IssuerInfo {
            name: name.into(),
            admin_wallet: admin.clone(),
            ipk_x: ipk_x.clone(),
            created_at: crate::time::format_iso8601(crate::time::now_ms()),
        },
        false,
    )?;
    println!("issuer: {name}");
    println!("ipk_x: {ipk_x}");
    println!("admin_wallet: {admin}");
    println!("admin_address: {}", w.address);
    eprintln!("fund the admin wallet before registering: pop wallet fund {admin} 100");
    Ok(())
}

/// `pop issuer register <name>`: mints the entry NFT with `Register { seed, prf_hint }` and locks
/// it at the registry with the `IssuerDatum` (`info` = the issuer's authorization), signed by the
/// admin (SPEC §6.1).
pub fn register(ctx: &Ctx, name: &str, admin: Option<&str>, force: bool) -> Result<()> {
    let d = dir(ctx, name)?;
    let dep = Deployment::load(ctx)?;
    let chain = dep.on_chain(ctx)?.clone();
    let info: IssuerInfo = serde_json::from_slice(
        &std::fs::read(d.join("issuer.json")).with_context(|| format!("issuer {name} not found: pop issuer init {name}"))?,
    )?;
    if let Ok(r) = registry_record(ctx, name) {
        if r.system_start == chain.system_start && !force {
            println!("asset_name: {}", r.asset_name);
            anyhow::bail!("issuer {name} is already registered on this chain (entry {}); --force registers another entry", r.asset_name);
        }
    }
    let secret = IssuerSecret::load(&d.join("issuer.secret.json"))?;
    let w = Wallet::load(ctx, admin.unwrap_or(&info.admin_wallet))?;
    let admin_kh = Hash28::from_hex(&w.payment_key_hash).map_err(|e| anyhow!(e))?;
    let cli = Cli::new(ctx);
    let utxos = cli.utxos(&w.address)?;
    let inputs = cardano::select_inputs(&utxos, 10_000_000)?;
    let seed_utxo = &inputs[0];
    let (seed_tx, seed_ix) = seed_utxo.txin.split_once('#').ok_or_else(|| anyhow!("bad txin {}", seed_utxo.txin))?;
    let seed = OutputReference {
        transaction_id: hex::decode(seed_tx)?.try_into().map_err(|_| anyhow!("seed tx id"))?,
        output_index: seed_ix.parse()?,
    };
    let reg = Registration::new(&secret, seed, &admin_kh.0, &mut rand::rngs::OsRng)?;
    let asset = hex::encode(reg.asset_name);
    let tx = cardano::tx_dir(ctx, &format!("register-{name}-files"))?;
    let datum = cardano::write_cbor(&tx.join("issuer-datum.cbor"), &reg.datum.to_cbor())?;
    let redeemer = cardano::write_cbor(&tx.join("register-redeemer.cbor"), &reg.redeemer.to_cbor())?;
    let pp = tx.join("protocol-parameters.json");
    cli.protocol_parameters(&pp)?;
    let token = format!("1 {}.{asset}", dep.registry_policy);
    let min = cli.min_utxo(
        &pp,
        &format!("{}+0+{token}", dep.issuer_registry.address),
        &[OsString::from("--tx-out-inline-datum-cbor-file"), datum.clone().into()],
    )?;
    let collateral = cardano::select_collateral(&utxos)?;
    let mut a: Vec<OsString> = Vec::new();
    for i in &inputs {
        a.extend(args(["--tx-in", &i.txin]));
    }
    a.extend(args([
        "--tx-in-collateral".to_string(),
        collateral.txin.clone(),
        "--tx-out".into(),
        format!("{}+{min}+{token}", dep.issuer_registry.address),
        "--tx-out-inline-datum-cbor-file".into(),
    ]));
    a.push(datum.into());
    a.extend(args([
        "--mint".to_string(),
        token.clone(),
        "--mint-tx-in-reference".into(),
        chain.issuer_registry_ref.clone(),
        "--mint-plutus-script-v3".into(),
        "--mint-reference-tx-in-redeemer-cbor-file".into(),
    ]));
    a.push(redeemer.into());
    a.extend(args([
        "--policy-id".to_string(),
        dep.registry_policy.to_hex(),
        "--required-signer-hash".into(),
        w.payment_key_hash.clone(),
        "--change-address".into(),
        w.address.clone(),
    ]));
    eprintln!("registering issuer {name}: seed {}, asset name {asset}, admin {}", seed_utxo.txin, w.payment_key_hash);
    let (id, _) = cardano::build_sign_submit(ctx, &format!("register-{name}"), &a, &[w.payment_skey()])?;
    // read the entry back from the chain
    let entry = crate::registry::find_entry(ctx, &dep, &Hash(reg.asset_name))?;
    ensure!(entry.datum == reg.datum, "the registry datum on chain differs from the one submitted");
    entry.issuer_public()?;
    ensure!(entry.authorized(), "the entry's authorization does not verify");
    let rec = RegistryRecord {
        registry_policy: dep.registry_policy,
        asset_name: Hash(reg.asset_name),
        seed: seed_utxo.txin.clone(),
        utxo: entry.utxo.txin.clone(),
        register_tx: id,
        admin: admin_kh,
        system_start: chain.system_start,
        registered_at: crate::time::format_iso8601(crate::time::now_ms()),
    };
    pop_core::files::write_json(&d.join("registry.json"), &rec, false)?;
    println!("asset_name: {asset}");
    println!("issuer_ref: {}.{asset}", dep.registry_policy);
    println!("registry_utxo: {}", rec.utxo);
    Ok(())
}

/// `pop issuer issue <name> --request <file>`: SPEC §3.1 step 3 with the mock PAV oracle
/// (persist, then deliver).
pub fn issue(ctx: &Ctx, name: &str, request: &std::path::Path, validity_days: u32, out: Option<PathBuf>) -> Result<()> {
    let d = dir(ctx, name)?;
    let secret = IssuerSecret::load(&d.join("issuer.secret.json")).with_context(|| format!("issuer {name}"))?;
    let req = IssueRequest::load(request)?;
    ensure!(req.issuer_pk == secret.pk, "the request is for another issuer key");
    let mut pav = MockPav::open(&d.join("pav.json"))?;
    let admission = pav.admission(&req.identifier, &req.prf_point)?;
    let today = crate::time::day_of_ms(crate::time::now_ms())?;
    let cred = pop_core::issue(&secret, &req, &mut pav, IssuePolicy { today, validity_days }, &mut rand::rngs::OsRng)?;
    let path = match out {
        Some(p) => p,
        None => ctx.dir("credentials")?.join(format!(
            "{name}-rid{}-{}.json",
            cred.attributes.revocation_id,
            crate::time::format_iso8601(crate::time::now_ms()).replace([':', '-'], "")
        )),
    };
    cred.save(&path)?;
    let kind = match admission {
        pop_core::Admission::New { .. } => "new",
        pop_core::Admission::Renewal { .. } => "renewal (same P_U, same nullifiers)",
    };
    println!("credential: {}", path.display());
    println!("admission: {kind}");
    println!("revocation_id: {}", cred.attributes.revocation_id);
    println!("adult_since: {} ({})", cred.attributes.adult_since, crate::time::format_day(cred.attributes.adult_since));
    println!("expiry: {} ({})", cred.attributes.expiry, crate::time::format_day(cred.attributes.expiry));
    Ok(())
}
