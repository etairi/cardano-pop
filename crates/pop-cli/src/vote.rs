//! Votes of persons (SPEC §5, §7): a fresh payment key `kh` per survey, the attestation proof,
//! the Keyholder response, the package for the relayer, and the co-signature.
//!
//! `<state>/holders/<name>/keys/<survey tag>/`: `kh.{skey,vkey}` and `kh.json` (the key hash, the
//! survey, the packages made with it and the transactions co-signed with it). The key is reused
//! for later packages of the same survey (a vote change must come from the same `kh`);
//! `--new-key` makes another one, which then becomes the nullifier's eligible key (SPEC §8
//! rule 3: the latest attestation binds).
//!
//! **Ordering.** CIP-179 counts a key's latest response and SPEC §8 binds a nullifier's latest
//! attestation, so whoever submits the holder's co-signed transactions orders the holder's
//! answers. `vote cosign` accepts only a transaction with a near upper validity bound (at most
//! `--max-ttl` slots after the tip, and not after the survey's `end_epoch`), and records it;
//! `vote prepare` and `vote change` refuse to make a new package for the survey while such a
//! transaction is neither on chain nor expired ([`ensure_settled`]). A relayer can therefore
//! delay or drop a vote, but cannot replay an older answer after a newer one.
//!
//! **Package files** get neutral names (`packages/pkg-<random>.json`): the package is what the
//! voter hands to a relayer, and a name with the holder's name or a timestamp would tell the
//! relayer who stands behind `kh` and the nullifier.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, ensure, Context, Result};
use cip179::{Hash28, SurveyRef};
use pop_core::AttestationRequest;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cardano::Cli;
use crate::ctx::Ctx;
use crate::deployment::Deployment;
use crate::package::{keyholder_response, VotePackage};
use crate::survey;

/// `kh.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VotingKey {
    /// `kh`.
    pub kh: Hash28,
    /// The survey.
    pub survey: SurveyRef,
    /// Packages made with this key (paths), oldest first.
    pub packages: Vec<PathBuf>,
    /// Creation time.
    pub created_at: String,
    /// Transactions co-signed with this key, oldest first.
    #[serde(default)]
    pub cosigned: Vec<CosignedTx>,
}

/// A transaction co-signed with a voting key (`vote cosign`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignedTx {
    /// Transaction id.
    pub tx_id: String,
    /// Its exclusive upper validity bound: it can be included only in earlier slots.
    pub invalid_hereafter: u64,
    /// The package it carries.
    pub package: PathBuf,
    /// When it was co-signed.
    pub at: String,
}

/// The holder's key directory for `survey` (the newest key), if any.
fn key_dir(ctx: &Ctx, holder: &str, survey: &SurveyRef) -> Result<PathBuf> {
    Ok(crate::holder::dir(ctx, holder)?.join("keys").join(survey::tag(survey)))
}

/// The current voting key of `holder` for `survey`: `(directory, kh.json)`.
pub fn current_key(ctx: &Ctx, holder: &str, survey: &SurveyRef) -> Result<Option<(PathBuf, VotingKey)>> {
    let base = key_dir(ctx, holder, survey)?;
    let current = base.join("current");
    let Ok(name) = std::fs::read_to_string(&current) else { return Ok(None) };
    let dir = base.join(name.trim());
    let k: VotingKey = serde_json::from_slice(&std::fs::read(dir.join("kh.json"))?)?;
    Ok(Some((dir, k)))
}

/// A new voting key for `survey` (made current).
fn new_key(ctx: &Ctx, holder: &str, survey: &SurveyRef) -> Result<(PathBuf, VotingKey)> {
    let base = key_dir(ctx, holder, survey)?;
    std::fs::create_dir_all(&base)?;
    let n = (1..).find(|n| !base.join(format!("kh{n}")).exists()).expect("unbounded");
    let name = format!("kh{n}");
    let dir = base.join(&name);
    std::fs::create_dir_all(&dir)?;
    let kh = Cli::new(ctx).payment_keygen(&dir.join("kh.vkey"), &dir.join("kh.skey"))?;
    let k = VotingKey {
        kh: Hash28::from_hex(&kh).map_err(|e| anyhow!(e))?,
        survey: *survey,
        packages: vec![],
        created_at: crate::time::format_iso8601(crate::time::now_ms()),
        cosigned: vec![],
    };
    pop_core::files::write_json(&dir.join("kh.json"), &k, false)?;
    std::fs::write(base.join("current"), &name)?;
    Ok((dir, k))
}

fn record_package(dir: &Path, key: &mut VotingKey, package: &Path) -> Result<()> {
    key.packages.push(package.to_path_buf());
    pop_core::files::write_json(&dir.join("kh.json"), key, false)?;
    Ok(())
}

/// The package file: `--out`, else `<state>/packages/pkg-<16 random hex digits>.json` (a name
/// that says nothing about the holder, the survey or the time; `kh.json` records it).
fn package_path(ctx: &Ctx, out: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = out {
        return Ok(p);
    }
    let d = ctx.dir("packages")?;
    loop {
        let mut r = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut r);
        let p = d.join(format!("pkg-{}.json", hex::encode(r)));
        if !p.exists() {
            return Ok(p);
        }
    }
}

/// The co-signed transactions of every key of `holder` for `survey` that can still land at tip
/// slot `tip` (upper bound not yet reached) and that `on_chain` does not know.
fn unsettled(ctx: &Ctx, holder: &str, survey: &SurveyRef, tip: u64, on_chain: impl Fn(&str) -> Result<bool>) -> Result<Vec<CosignedTx>> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(key_dir(ctx, holder, survey)?) else { return Ok(out) };
    for k in rd.filter_map(|e| e.ok()).filter(|e| e.path().is_dir()) {
        let Ok(bytes) = std::fs::read(k.path().join("kh.json")) else { continue };
        let key: VotingKey = serde_json::from_slice(&bytes).with_context(|| format!("{}", k.path().join("kh.json").display()))?;
        for c in key.cosigned {
            if c.invalid_hereafter > tip && !on_chain(&c.tx_id)? {
                out.push(c);
            }
        }
    }
    Ok(out)
}

/// Refuses while a transaction the holder co-signed for `survey` can still land: it is neither
/// on chain (indexed by Yaci Store) nor expired (the tip has reached its upper bound). A relayer
/// holding it could otherwise submit it after the new package's transaction, and its answer
/// (or its attestation, for a key made with `--new-key`) would count instead (module
/// documentation).
fn ensure_settled(ctx: &Ctx, holder: &str, survey: &SurveyRef) -> Result<()> {
    let tip = Cli::new(ctx).tip()?.slot;
    let store = crate::yaci::Store::new(ctx);
    if let Some(c) = unsettled(ctx, holder, survey, tip, |id| Ok(store.tx(id)?.is_some()))?.first() {
        bail!(
            "transaction {} (co-signed {}) for survey {survey} is neither on chain nor expired: it can still be included until slot {} \
             (the tip is at slot {tip}). Wait until it is confirmed or has expired; otherwise whoever holds it could submit it after \
             this vote, and its answer would count instead",
            c.tx_id,
            c.at,
            c.invalid_hereafter.saturating_sub(1)
        );
    }
    Ok(())
}

/// The arguments of `vote prepare`.
pub struct PrepareArgs<'a> {
    /// Holder.
    pub holder: &'a str,
    /// Survey.
    pub survey: SurveyRef,
    /// Issuer name (credential and registry entry).
    pub issuer: &'a str,
    /// Answers JSON.
    pub answers: &'a Value,
    /// Make a new `kh` even if one exists for the survey.
    pub new_key: bool,
    /// Output file.
    pub out: Option<PathBuf>,
}

/// `pop vote prepare <holder> --survey <ref> --issuer <name> --answers <json>`.
pub fn prepare(ctx: &Ctx, a: &PrepareArgs) -> Result<()> {
    let holder = crate::holder::secrets(ctx, a.holder)?;
    let cred = crate::holder::credential(ctx, a.holder, a.issuer)?;
    let dep = Deployment::load(ctx)?;
    dep.verify_files(ctx)?;
    let s = survey::fetch_definition(ctx, &a.survey)?;
    let def = &s.definition;
    survey::ensure_open(ctx, &a.survey, def)?;
    // the survey must accept persons through this deployment and this issuer entry
    let policy = def
        .effective_personhood_policy()
        .ok_or_else(|| anyhow!("survey {} has no personhood policy (key 9) with the keyholder role", a.survey))?;
    let mismatches = dep.accepted().mismatches(policy);
    ensure!(mismatches.is_empty(), "the survey's key 9 names another deployment: {mismatches:?}");
    let rec = crate::issuer::registry_record(ctx, a.issuer)?;
    let issuer_ref = cip179::IssuerRef { registry_policy: rec.registry_policy, asset_name: rec.asset_name };
    ensure!(policy.issuers.contains(&issuer_ref), "issuer {} (entry {}) is not accepted by the survey", a.issuer, rec.asset_name);
    let entry = crate::registry::find_entry(ctx, &dep, &rec.asset_name)?;
    ensure!(entry.issuer_public()?.pk == cred.issuer_pk, "the credential is not from the key of registry entry {}", rec.asset_name);
    // answers before the (slow) proof
    let items = crate::answers::parse_answers(def, a.answers)?;
    let today = crate::time::day_of_ms(crate::time::now_ms())?;
    let attrs = &cred.attributes;
    ensure!(
        attrs.adult_since <= today && today <= attrs.expiry,
        "the credential does not make the holder eligible on day {today} ({}): adult since {}, expires {}",
        crate::time::format_day(today),
        crate::time::format_day(attrs.adult_since),
        crate::time::format_day(attrs.expiry)
    );
    ensure_settled(ctx, a.holder, &a.survey)?;
    let (dir, mut key) = match current_key(ctx, a.holder, &a.survey)? {
        Some(k) if !a.new_key => k,
        _ => new_key(ctx, a.holder, &a.survey)?,
    };
    eprintln!("voting key kh = {} for survey {}", key.kh, a.survey);
    let t = std::time::Instant::now();
    let pk = pop_core::groth16::read_proving_key(&ctx.keys_dir().join("attest.pk")).context("proving key (pop setup)")?;
    eprintln!("proving key loaded in {:.1}s; proving…", t.elapsed().as_secs_f64());
    let t = std::time::Instant::now();
    let req = AttestationRequest {
        survey: pop_core::SurveyRef { tx_id: a.survey.tx_id.0, index: a.survey.index },
        voter: key.kh.0,
        today,
        issuer_asset_name: rec.asset_name.0,
    };
    let (att, _public) = pop_core::create_attestation(&pk, &cred, &holder, &req, &mut rand::rngs::OsRng)?;
    drop(pk);
    eprintln!("attestation proved in {:.1}s", t.elapsed().as_secs_f64());
    // check it as pop_attest will, against the on-chain datum
    let vk = pop_core::groth16::read_verifying_key(&dep.vk_path)?;
    pop_core::verify_attestation(&pop_core::groth16::prepare(&vk), &att, &entry.datum)
        .context("the new attestation does not verify natively")?;
    let response = keyholder_response(a.survey, key.kh, items);
    let pkg = VotePackage::new(&response, today, Some((att, dep.registry_policy)), crate::time::format_iso8601(crate::time::now_ms()))?;
    let path = package_path(ctx, a.out.clone())?;
    pop_core::files::write_json(&path, &pkg, false)?;
    record_package(&dir, &mut key, &path)?;
    println!("package: {}", path.display());
    println!("kh: {}", key.kh);
    println!("nullifier: {}", pkg.attestation.as_ref().expect("attested").nullifier);
    println!("today: {today} ({})", crate::time::format_day(today));
    Ok(())
}

/// `pop vote change <holder> --survey <ref> --answers <json>`: a new response by the same `kh`,
/// without a proof.
pub fn change(ctx: &Ctx, holder: &str, survey_ref: &SurveyRef, answers: &Value, out: Option<PathBuf>) -> Result<()> {
    let (dir, mut key) = current_key(ctx, holder, survey_ref)?
        .ok_or_else(|| anyhow!("{holder} has no voting key for survey {survey_ref}: pop vote prepare first"))?;
    let s = survey::fetch_definition(ctx, survey_ref)?;
    survey::ensure_open(ctx, survey_ref, &s.definition)?;
    let items = crate::answers::parse_answers(&s.definition, answers)?;
    ensure_settled(ctx, holder, survey_ref)?;
    let today = crate::time::day_of_ms(crate::time::now_ms())?;
    let pkg =
        VotePackage::new(&keyholder_response(*survey_ref, key.kh, items), today, None, crate::time::format_iso8601(crate::time::now_ms()))?;
    let path = package_path(ctx, out)?;
    pop_core::files::write_json(&path, &pkg, false)?;
    record_package(&dir, &mut key, &path)?;
    println!("package: {}", path.display());
    println!("kh: {}", key.kh);
    Ok(())
}

/// The CBOR of a cardano-cli text envelope.
pub fn envelope_cbor(path: &Path) -> Result<Vec<u8>> {
    let v: Value = serde_json::from_slice(&std::fs::read(path).with_context(|| format!("reading {}", path.display()))?)?;
    Ok(hex::decode(
        v.get("cborHex").and_then(Value::as_str).ok_or_else(|| anyhow!("{}: not a cardano-cli text envelope", path.display()))?,
    )?)
}

/// `pop vote cosign <holder> --tx <file> [--max-ttl N]`: the voter's witness, after checking
/// what the relayer built:
///
/// * the transaction requires one of the holder's voting keys, and its label-17 metadata is
///   exactly the response of that key's latest package (the auxiliary data hashes to the
///   body's `auxiliary_data_hash`, [`crate::txcbor::inspect_tx`]);
/// * a package's attestation is the redeemer of the withdrawal from `pop_attest`'s reward
///   account, of its current balance (a redeemer index resolved in the ledger's order of the
///   withdrawals; on another script's withdrawal the attestation would not count);
/// * the transaction has an upper validity bound at most `max_ttl` slots after the tip and not
///   after the survey's `end_epoch`, so a relayer cannot hold it back and submit it after a
///   newer answer (module documentation).
///
/// The transaction is recorded in `kh.json` ([`CosignedTx`]).
pub fn cosign(ctx: &Ctx, holder: &str, tx: &Path, max_ttl: u64, out: Option<PathBuf>) -> Result<()> {
    let summary = crate::txcbor::inspect_tx(&envelope_cbor(tx)?)?;
    // the holder's voting keys
    let keys_root = crate::holder::dir(ctx, holder)?.join("keys");
    let mut found: Option<(PathBuf, VotingKey)> = None;
    if let Ok(surveys) = std::fs::read_dir(&keys_root) {
        for s in surveys.filter_map(|e| e.ok()) {
            for k in std::fs::read_dir(s.path())?.filter_map(|e| e.ok()).filter(|e| e.path().is_dir()) {
                let Ok(bytes) = std::fs::read(k.path().join("kh.json")) else { continue };
                let key: VotingKey = serde_json::from_slice(&bytes)?;
                if summary.required_signers.contains(&key.kh.0) {
                    found = Some((k.path(), key));
                }
            }
        }
    }
    let (dir, mut key) = found.ok_or_else(|| {
        anyhow!(
            "the transaction requires none of {holder}'s voting keys (required signers: {})",
            summary.required_signers.iter().map(hex::encode).collect::<Vec<_>>().join(", ")
        )
    })?;
    // what it carries must be what the holder prepared
    let pkg_path = key.packages.last().ok_or_else(|| anyhow!("no package was made with key {}", key.kh))?.clone();
    let pkg: VotePackage = serde_json::from_slice(&std::fs::read(&pkg_path)?)?;
    pkg.check()?;
    let expected = pkg.response()?;
    let carried = summary
        .metadata
        .iter()
        .find(|(l, _)| *l == cip179::CIP179_LABEL)
        .ok_or_else(|| anyhow!("the transaction carries no label-17 metadata"))?;
    let carried = cip179::Payload::from_metadatum(&crate::txcbor::to_metadatum(&carried.1)?).map_err(|e| anyhow!("its label 17: {e}"))?;
    match carried {
        cip179::Payload::Responses(rs) if rs.len() == 1 && rs[0] == expected => {}
        _ => bail!("the transaction's label-17 metadata is not the response of {} (the relayer changed it?)", pkg_path.display()),
    }
    let cli = Cli::new(ctx);
    if let Some(red) = pkg.redeemer_cbor()? {
        let dep = Deployment::load(ctx)?;
        dep.verify_files(ctx)?;
        let account = crate::chaindata::reward_account_bytes(&dep.pop_attest.reward_address)?;
        let expected = pop_core::PlutusData::from_cbor(&red)?;
        ensure!(
            summary.withdraw_redeemers_of(&account).into_iter().any(|d| crate::txcbor::to_plutus(d).is_ok_and(|d| d == expected)),
            "the transaction does not carry the package's attestation as the redeemer of the withdrawal from pop_attest's reward \
             account {}: it would not count",
            dep.pop_attest.reward_address
        );
        let amount = summary.withdrawals.iter().find(|(a, _)| *a == account).map(|(_, n)| *n).expect("a redeemer points at it");
        let balance = cli.reward_balance(&dep.pop_attest.reward_address)?.unwrap_or(0);
        ensure!(
            amount == balance,
            "the transaction withdraws {amount} lovelace from pop_attest's reward account, whose balance is {balance}"
        );
    }
    // a near, finite upper bound (crate::relay, module documentation)
    let upper = summary.ttl.ok_or_else(|| {
        anyhow!(
            "the transaction has no upper validity bound (invalid_hereafter): whoever holds it could submit it at any later time, \
             after a newer answer of yours, and its answer would count instead"
        )
    })?;
    let tip = cli.tip()?.slot;
    ensure!(upper > tip, "the transaction expired: its upper bound is slot {upper} and the tip is at slot {tip}");
    ensure!(
        upper - tip <= max_ttl,
        "the transaction stays valid until slot {upper}, {} slots after the tip (slot {tip}); at most {max_ttl} are accepted (--max-ttl)",
        upper - tip
    );
    let def = survey::fetch_definition(ctx, &pkg.survey)?.definition;
    let epoch_end = crate::ogmios::chain_time(ctx)?.epoch_first_slot(def.end_epoch.saturating_add(1));
    ensure!(
        upper <= epoch_end,
        "the transaction stays valid after the survey's end_epoch {} (it ends before slot {epoch_end}), when the response would not count",
        def.end_epoch
    );
    let wit = out.unwrap_or_else(|| default_witness(tx, holder));
    cli.witness(tx, &dir.join("kh.skey"), &wit)?;
    let tx_id = hex::encode(summary.tx_id);
    key.cosigned.push(CosignedTx {
        tx_id: tx_id.clone(),
        invalid_hereafter: upper,
        package: pkg_path,
        at: crate::time::format_iso8601(crate::time::now_ms()),
    });
    pop_core::files::write_json(&dir.join("kh.json"), &key, false)?;
    println!("witness: {}", wit.display());
    println!("tx_id: {tx_id}");
    println!("invalid_hereafter: {upper}");
    Ok(())
}

/// The package files of a holder's keys (for `status`).
pub fn packages_of(ctx: &Ctx, holder: &str) -> Vec<PathBuf> {
    let root = match crate::holder::dir(ctx, holder) {
        Ok(d) => d.join("keys"),
        Err(_) => return vec![],
    };
    let mut out = Vec::new();
    for s in std::fs::read_dir(root).into_iter().flatten().filter_map(|e| e.ok()) {
        for k in std::fs::read_dir(s.path()).into_iter().flatten().filter_map(|e| e.ok()) {
            if let Ok(b) = std::fs::read(k.path().join("kh.json")) {
                if let Ok(v) = serde_json::from_slice::<VotingKey>(&b) {
                    out.extend(v.packages);
                }
            }
        }
    }
    out
}

/// A package from a file.
pub fn load_package(path: &Path) -> Result<VotePackage> {
    let p: VotePackage = serde_json::from_slice(&std::fs::read(path).with_context(|| format!("reading {}", path.display()))?)
        .with_context(|| format!("{} is not a vote package", path.display()))?;
    p.check().with_context(|| format!("package {}", path.display()))?;
    Ok(p)
}

/// The witness file written next to the transaction body by default.
pub fn default_witness(tx: &Path, who: &str) -> PathBuf {
    tx.with_file_name(format!("witness-{who}.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_parsing() {
        let dir = std::env::temp_dir().join(format!("pop-cli-vote-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("tx.json");
        std::fs::write(&p, r#"{"type": "Unwitnessed Tx ConwayEra", "description": "", "cborHex": "8400"}"#).unwrap();
        assert_eq!(envelope_cbor(&p).unwrap(), vec![0x84, 0x00]);
        std::fs::write(&p, r#"{"type": "x"}"#).unwrap();
        assert!(envelope_cbor(&p).is_err());
        assert_eq!(default_witness(&p, "alice"), dir.join("witness-alice.json"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn test_ctx(tag: &str) -> Ctx {
        let state = std::env::temp_dir().join(format!("pop-cli-vote-{tag}-{}", std::process::id()));
        Ctx { state, ..Ctx::new(None, None).unwrap() }
    }

    /// A co-signed transaction blocks a new package for its survey until it is on chain or its
    /// upper bound has passed, whichever key of the survey it was made with.
    #[test]
    fn a_pending_cosigned_transaction_blocks_the_next_package() {
        let ctx = test_ctx("pending");
        let survey = SurveyRef { tx_id: cip179::Hash([0xab; 32]), index: 0 };
        let other = SurveyRef { tx_id: cip179::Hash([0xcd; 32]), index: 0 };
        let write_key = |s: &SurveyRef, n: u32, cosigned: Vec<CosignedTx>| {
            let d = key_dir(&ctx, "alice", s).unwrap().join(format!("kh{n}"));
            std::fs::create_dir_all(&d).unwrap();
            let k = VotingKey { kh: cip179::Hash([n as u8; 28]), survey: *s, packages: vec![], created_at: String::new(), cosigned };
            pop_core::files::write_json(&d.join("kh.json"), &k, false).unwrap();
        };
        let tx =
            |id: &str, upper: u64| CosignedTx { tx_id: id.into(), invalid_hereafter: upper, package: PathBuf::new(), at: String::new() };
        let none = |_: &str| -> Result<bool> { Ok(false) };
        assert!(unsettled(&ctx, "alice", &survey, 100, none).unwrap().is_empty(), "no keys yet");
        write_key(&survey, 1, vec![tx("old", 90), tx("landed", 700)]);
        write_key(&survey, 2, vec![tx("pending", 600)]);
        write_key(&other, 1, vec![tx("elsewhere", 900)]);
        let on_chain = |id: &str| -> Result<bool> { Ok(id == "landed") };
        let p = unsettled(&ctx, "alice", &survey, 100, on_chain).unwrap();
        assert_eq!(p.iter().map(|c| c.tx_id.as_str()).collect::<Vec<_>>(), ["pending"]);
        assert!(unsettled(&ctx, "alice", &survey, 600, on_chain).unwrap().is_empty(), "expired at its upper bound");
        assert_eq!(unsettled(&ctx, "alice", &survey, 100, none).unwrap().len(), 2);
        // kh.json files written before this field existed still load
        let k: VotingKey = serde_json::from_str(&format!(
            r#"{{"kh": "{}", "survey": {{"tx_id": "{}", "index": 0}}, "packages": [], "created_at": ""}}"#,
            "11".repeat(28),
            "ab".repeat(32)
        ))
        .unwrap();
        assert!(k.cosigned.is_empty());
        std::fs::remove_dir_all(&ctx.state).unwrap();
    }

    /// Package file names say nothing about the holder, the survey or the time.
    #[test]
    fn package_files_have_neutral_names() {
        let ctx = test_ctx("names");
        let (a, b) = (package_path(&ctx, None).unwrap(), package_path(&ctx, None).unwrap());
        let name = a.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("pkg-") && name.ends_with(".json") && name.len() == "pkg-.json".len() + 16, "{name}");
        assert_ne!(a, b);
        assert_eq!(a.parent().unwrap(), ctx.state.join("packages"));
        assert_eq!(package_path(&ctx, Some(PathBuf::from("x.json"))).unwrap(), PathBuf::from("x.json"));
        std::fs::remove_dir_all(&ctx.state).unwrap();
    }
}
