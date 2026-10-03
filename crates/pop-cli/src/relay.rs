//! The relayer (SPEC §1, DESIGN §3.2 step 4): builds and pays for vote transactions, so the
//! voter's funded wallet never appears on chain; the voter co-signs as `kh`.
//!
//! The vote transaction (SPEC §6.2, §7): relayer inputs and collateral; reference inputs: the
//! issuer's registry UTxO (found by its NFT) and the `pop_attest` reference script; a withdrawal
//! of the reward account's current balance with the redeemer `[Attestation]`; `kh` as required
//! signer; the label-17 response; a validity interval inside the UTC day `today`; change to the
//! relayer. A package without an attestation (a vote change) needs only the metadata and `kh`.
//!
//! **Every** vote transaction, a change included, gets a finite upper bound
//! ([`crate::time::upper_bound`]): `tip + --ttl`, the end of the survey's `end_epoch` and the
//! forecast horizon. Without it a relayer could hold a co-signed body back and submit it later,
//! after a newer answer of the same voter, and so choose which answer counts (CIP-179 counts the
//! latest response); with it the relayer can delay a vote by at most the TTL. `vote cosign`
//! refuses a body whose bound is missing or too far away, and `vote prepare` / `vote change`
//! refuse to make a new package while an earlier co-signed transaction of the survey can still
//! land ([`crate::vote`]).
//!
//! **Pending builds.** A built body names its inputs; until it is submitted (`signed.json`
//! exists) or expired (the upper bound in its `validity.json`, written once the body is built,
//! has passed), [`reserved_inputs`] keeps later builds of this state directory from spending the
//! same UTxOs, which would make one of the two transactions fail at submission. A relayer with several pending votes therefore needs
//! several UTxOs (fund the wallet several times).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, ensure, Context, Result};
use serde_json::{json, Value};

use crate::cardano::{self, args, Cli};
use crate::ctx::Ctx;
use crate::deployment::Deployment;
use crate::time::WindowLimits;
use crate::wallet::Wallet;

/// Slots of validity after the tip (bounded further by the day, the survey's `end_epoch` and
/// the forecast horizon). Also the default bound `vote cosign` accepts.
pub const DEFAULT_TTL: u64 = 600;

/// The fewest slots a vote transaction must have left for inclusion when it is built.
pub const MIN_SLOTS: u64 = 30;

/// `validity.json` of a relay build: the interval and the tip it was built at.
pub const VALIDITY_FILE: &str = "validity.json";

/// Whether a transaction directory is a relay build (`<UTC>-relay[-n]`).
fn is_relay_dir(name: &str) -> bool {
    name.split_once("-relay").is_some_and(|(_, rest)| rest.is_empty() || rest.strip_prefix('-').is_some_and(|n| n.parse::<u32>().is_ok()))
}

/// The `--tx-in` values of a `build-args.txt` (one argument per line).
fn tx_ins(build_args: &str) -> Vec<String> {
    let lines: Vec<&str> = build_args.lines().collect();
    lines.windows(2).filter(|w| w[0] == "--tx-in").map(|w| w[1].to_string()).collect()
}

/// The inputs of this state directory's relay builds that are neither submitted nor expired at
/// tip slot `tip` (see the module documentation).
pub fn reserved_inputs(ctx: &Ctx, tip: u64) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let Ok(rd) = std::fs::read_dir(ctx.state.join("tx")) else { return Ok(out) };
    for e in rd.filter_map(|e| e.ok()) {
        let (dir, name) = (e.path(), e.file_name().to_string_lossy().into_owned());
        if !is_relay_dir(&name) || dir.join("signed.json").exists() {
            continue;
        }
        // builds without a recorded bound predate it; they are not reserved
        let Some(upper) = std::fs::read(dir.join(VALIDITY_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v.get("invalid_hereafter").and_then(Value::as_u64))
        else {
            continue;
        };
        if upper > tip {
            if let Ok(a) = std::fs::read_to_string(dir.join("build-args.txt")) {
                out.extend(tx_ins(&a));
            }
        }
    }
    Ok(out)
}

/// `pop relay build <relayer> --package <file>`: writes the unsigned transaction and prints its
/// path and id.
pub fn build(ctx: &Ctx, relayer: &str, package: &Path, out: Option<PathBuf>, ttl: u64) -> Result<()> {
    let pkg = crate::vote::load_package(package)?;
    let w = Wallet::load(ctx, relayer)?;
    let cli = Cli::new(ctx);
    let def = crate::survey::fetch_definition(ctx, &pkg.survey)?.definition;
    crate::survey::ensure_open(ctx, &pkg.survey, &def)?;
    let ct = crate::ogmios::chain_time(ctx)?;
    let tip = cli.tip()?;
    let limits = WindowLimits { ttl, min_slots: MIN_SLOTS, end_epoch: Some(def.end_epoch) };
    let dir = cardano::tx_dir(ctx, "relay")?;
    std::fs::copy(package, dir.join("package.json"))?;
    let meta = cardano::write_cbor(&dir.join("response.metadata.cbor"), &pkg.response_metadata()?)?;
    // inputs that no pending build of this state directory spends
    let reserved = reserved_inputs(ctx, tip.slot)?;
    let all = cli.utxos(&w.address)?;
    let held = all.iter().filter(|u| reserved.contains(&u.txin)).count();
    let utxos: Vec<_> = all.into_iter().filter(|u| !reserved.contains(&u.txin)).collect();
    let inputs = match cardano::select_inputs(&utxos, 5_000_000) {
        Err(e) if held > 0 => {
            return Err(e.context(format!(
                "{held} of the relayer's UTxOs are inputs of pending relay builds (not submitted, not expired); \
                 fund the wallet again for another UTxO, or wait until those builds expire"
            )))
        }
        r => r?,
    };
    let mut a = Vec::new();
    for i in &inputs {
        a.extend(args(["--tx-in", &i.txin]));
    }
    let validity = match &pkg.attestation {
        Some(att) => {
            let dep = Deployment::load(ctx)?;
            dep.verify_files(ctx)?;
            let chain = dep.on_chain(ctx)?.clone();
            ensure!(
                att.registry_policy == dep.registry_policy,
                "the package is for registry {}, the deployment's is {}",
                att.registry_policy,
                dep.registry_policy
            );
            // relayer policy: only surveys that accept this deployment and issuer entry
            let policy = def.effective_personhood_policy().ok_or_else(|| anyhow!("survey {} has no personhood policy", pkg.survey))?;
            ensure!(dep.accepted().accepts(policy), "survey {} names another deployment", pkg.survey);
            ensure!(
                policy.issuers.contains(&cip179::IssuerRef { registry_policy: att.registry_policy, asset_name: att.issuer }),
                "the survey does not accept issuer entry {}",
                att.issuer
            );
            // verify the proof before paying for it (pop_attest would reject it at build time anyway)
            let entry = crate::registry::find_entry(ctx, &dep, &att.issuer)?;
            entry.issuer_public()?;
            let vk = pop_core::groth16::read_verifying_key(&dep.vk_path)?;
            pop_core::verify_attestation(&pop_core::groth16::prepare(&vk), &att.entry, &entry.datum)
                .context("the package's attestation does not verify against the registry datum")?;
            // the validity interval inside day `today` (SPEC §6.2 rule 4)
            let today = crate::time::day_of_ms(crate::time::now_ms())?;
            ensure!(
                today == pkg.today,
                "the package attests day {} ({}) but it is day {today} (UTC) now: prepare the vote again",
                pkg.today,
                crate::time::format_day(pkg.today)
            );
            let v = crate::time::day_window(&ct, pkg.today, tip.slot, &limits)?;
            // withdraw the current balance (SPEC §6.2: never assume 0)
            let balance = cli
                .reward_balance(&dep.pop_attest.reward_address)?
                .ok_or_else(|| anyhow!("the verifier's reward account {} is not registered (pop deploy)", dep.pop_attest.reward_address))?;
            let red = cardano::write_cbor(&dir.join("withdraw-redeemer.cbor"), &pkg.redeemer_cbor()?.expect("attested package"))?;
            let coll = cardano::select_collateral(&utxos)?;
            a.extend(args([
                "--tx-in-collateral".to_string(),
                coll.txin.clone(),
                "--read-only-tx-in-reference".into(),
                entry.utxo.txin.clone(),
                "--withdrawal".into(),
                format!("{}+{balance}", dep.pop_attest.reward_address),
                "--withdrawal-tx-in-reference".into(),
                chain.pop_attest_ref.clone(),
                "--withdrawal-plutus-script-v3".into(),
                "--withdrawal-reference-tx-in-redeemer-cbor-file".into(),
            ]));
            a.push(red.into_os_string());
            a.extend(args(["--invalid-before".to_string(), v.invalid_before.to_string()]));
            eprintln!(
                "attested vote: registry entry {} ({}), withdrawal {balance} lovelace, validity [{}, {}) = POSIX [{}, {}) inside day {}",
                att.issuer,
                entry.utxo.txin,
                v.invalid_before,
                v.invalid_hereafter,
                ct.slot_to_ms(v.invalid_before),
                ct.slot_to_ms(v.invalid_hereafter),
                crate::time::format_day(pkg.today)
            );
            v
        }
        None => {
            let b = crate::time::upper_bound(&ct, tip.slot, &limits)?;
            eprintln!("vote change: valid until slot {} ({}; tip {})", b.slot, b.limit, tip.slot);
            crate::time::Validity { invalid_before: 0, invalid_hereafter: b.slot }
        }
    };
    a.extend(args(["--invalid-hereafter".to_string(), validity.invalid_hereafter.to_string(), "--metadata-cbor-file".into()]));
    a.push(meta.into_os_string());
    a.extend(args(["--required-signer-hash", &pkg.voter_kh.to_hex(), "--change-address", &w.address, "--witness-override", "2"]));
    std::fs::write(dir.join("build-args.txt"), a.iter().map(|x| x.to_string_lossy().into_owned()).collect::<Vec<_>>().join("\n") + "\n")?;
    let body = out.unwrap_or_else(|| dir.join("body.json"));
    cli.build(&a, &body).context("building the vote transaction (cardano-cli evaluates the scripts with the node's parameters)")?;
    // only a body that exists reserves its inputs (reserved_inputs)
    pop_core::files::write_json(
        &dir.join(VALIDITY_FILE),
        &json!({"tip": tip.slot, "invalid_before": pkg.attestation.as_ref().map(|_| validity.invalid_before), "invalid_hereafter": validity.invalid_hereafter}),
        false,
    )?;
    let id = cli.txid(&body)?;
    println!("tx_body: {}", body.display());
    println!("tx_id: {id}");
    println!("invalid_hereafter: {}", validity.invalid_hereafter);
    Ok(())
}

/// `pop relay submit <relayer> --tx <file> --witness <file>`: adds the relayer's witness,
/// assembles, submits and waits.
pub fn submit(ctx: &Ctx, relayer: &str, tx: &Path, witness: &Path) -> Result<()> {
    let w = Wallet::load(ctx, relayer)?;
    let cli = Cli::new(ctx);
    let mine = crate::vote::default_witness(tx, "relayer");
    cli.witness(tx, &w.payment_skey(), &mine)?;
    let signed = tx.with_file_name("signed.json");
    cli.assemble(tx, &[witness.to_path_buf(), mine], &signed)?;
    let id = cli.txid(&signed)?;
    cli.submit(&signed).with_context(|| format!("submitting the vote transaction {id}"))?;
    eprintln!("submitted vote transaction {id}; waiting for confirmation");
    println!("tx_id: {id}");
    cardano::wait_confirmed(ctx, &id, Duration::from_secs(120))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_relay_builds_reserve_their_inputs() {
        assert!(is_relay_dir("20261003T032936Z-relay") && is_relay_dir("20261003T032936Z-relay-2"));
        assert!(!is_relay_dir("20261003T032936Z-relayer") && !is_relay_dir("20261003T032936Z-survey") && !is_relay_dir("x-relay-y"));
        assert_eq!(tx_ins("--tx-in\naa#1\n--tx-in-collateral\nbb#0\n--tx-in\ncc#0\n"), ["aa#1", "cc#0"]);
        let state = std::env::temp_dir().join(format!("pop-cli-relay-{}", std::process::id()));
        let ctx = Ctx { state: state.clone(), ..Ctx::new(None, None).unwrap() };
        let mk = |name: &str, upper: Option<u64>, signed: bool, input: &str| {
            let d = state.join("tx").join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("build-args.txt"), format!("--tx-in\n{input}\n--change-address\naddr\n")).unwrap();
            if let Some(u) = upper {
                std::fs::write(d.join(VALIDITY_FILE), json!({"invalid_hereafter": u}).to_string()).unwrap();
            }
            if signed {
                std::fs::write(d.join("signed.json"), "{}").unwrap();
            }
        };
        mk("T1-relay", Some(1000), false, "pending#0");
        mk("T2-relay", Some(500), false, "expired#0");
        mk("T3-relay-1", Some(1000), true, "submitted#0");
        mk("T4-relay", None, false, "unbounded#0");
        mk("T5-survey", Some(1000), false, "other#0");
        assert_eq!(reserved_inputs(&ctx, 600).unwrap(), BTreeSet::from(["pending#0".to_string()]));
        assert!(reserved_inputs(&ctx, 1000).unwrap().is_empty(), "expired at its upper bound");
        std::fs::remove_dir_all(&state).unwrap();
    }
}
