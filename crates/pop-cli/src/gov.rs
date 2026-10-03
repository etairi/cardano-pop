//! Governance: the Info action that links a survey (CIP-179 "Governance Action Linkage"), DRep
//! registration with vote delegation, and DRep votes with an optional CIP-179 DRep response in
//! the same transaction (mechanism A through `required_signers`, and the mechanism B binding:
//! the vote's voter credential is the response credential and the action is linked).

use std::path::PathBuf;

use anyhow::{anyhow, bail, ensure, Context, Result};
use cip179::{Credential, GovActionId, Hash, Hash28, Hash32, Payload, ResponseAnswers, Role, SurveyRef, SurveyResponse, SPEC_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::anchor::{self, AnchorText};
use crate::cardano::{self, args, Cli};
use crate::ctx::Ctx;
use crate::survey;
use crate::wallet::Wallet;

/// Parses `<txid>#<index>`.
pub fn parse_action_id(s: &str) -> Result<GovActionId> {
    let (tx, ix) = s.split_once('#').ok_or_else(|| anyhow!("expected <txid>#<index>, got {s:?}"))?;
    Ok(GovActionId {
        tx_id: Hash32::from_hex(tx.trim()).map_err(|e| anyhow!("action tx id: {e}"))?,
        index: ix.trim().parse().map_err(|_| anyhow!("action index {ix:?}"))?,
    })
}

/// `<state>/gov/<txid>-<index>.json`: an Info action this tool proposed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActionRecord {
    /// `txid#index`.
    pub action_id: String,
    /// The linked survey.
    pub survey: String,
    /// The anchor URL and hash.
    pub anchor_url: String,
    /// BLAKE2b-256 of the anchor bytes.
    pub anchor_hash: Hash32,
    /// Local copy of the anchor.
    pub anchor_file: PathBuf,
    /// Proposal epoch (`proposedIn`).
    pub proposed_in: u64,
    /// `expiresAfter` (= the survey's `end_epoch`).
    pub expires_after: u64,
    /// When.
    pub created_at: String,
}

/// The arguments of `gov info-action`.
pub struct InfoArgs<'a> {
    /// Proposer wallet (pays the deposit; its reward account gets it back).
    pub proposer: &'a str,
    /// Survey.
    pub survey: SurveyRef,
    /// Anchor title (default: from the survey).
    pub title: Option<String>,
    /// `http://host:port/dir/` to put in the anchor URL instead of the built-in server's (the
    /// anchor file is written to `<state>/anchors` either way; the caller serves it there).
    pub anchor_url_base: Option<String>,
}

/// `pop gov info-action --proposer <wallet> --survey <ref>`.
pub fn info_action(ctx: &Ctx, a: &InfoArgs) -> Result<()> {
    let cli = Cli::new(ctx);
    let w = Wallet::load(ctx, a.proposer)?;
    let s = survey::fetch_definition(ctx, &a.survey)?;
    let tx = cardano::tx_dir(ctx, "info-files")?;
    let pp = cli.protocol_parameters(&tx.join("protocol-parameters.json"))?;
    let lifetime = pp.get("govActionLifetime").and_then(Value::as_u64).ok_or_else(|| anyhow!("no govActionLifetime"))?;
    let deposit = pp.get("govActionDeposit").and_then(Value::as_u64).ok_or_else(|| anyhow!("no govActionDeposit"))?;
    let end = s.definition.end_epoch;
    ensure!(end >= lifetime, "end_epoch {end} < govActionLifetime {lifetime}");
    let epoch = end - lifetime;
    let tip = cli.tip()?;
    ensure!(
        tip.epoch == epoch,
        "the survey's end_epoch {end} needs the action to be proposed in epoch {epoch} (+ govActionLifetime {lifetime}); the current epoch is {}: create a new survey (end_epoch \"auto\") and propose in the same epoch",
        tip.epoch
    );
    // the deposit-return account must exist when the proposal is processed
    w.ensure_stake_registered(ctx)?;
    // the anchor
    let title = a.title.clone().unwrap_or_else(|| {
        let t = format!("Info: {}", s.definition.title.joined());
        t.chars().take(anchor::MAX_TITLE_CHARS).collect()
    });
    let text = AnchorText {
        title,
        abstract_: format!("Signals the community's view on the question in CIP-179 survey {}. DReps vote on this Info action; persons answer the linked survey, one counted response per person (personhood attestation).", a.survey),
        motivation: "A personhood-weighted signal alongside the stake-weighted DRep vote, without a ledger change.".into(),
        rationale: format!("Responses are gathered in the linked CIP-179 survey {} (end_epoch {end}).", a.survey),
    };
    let doc = anchor::info_action_anchor(&a.survey, &text)?;
    let bytes = anchor::anchor_bytes(&doc);
    let hash = anchor::anchor_hash(&bytes);
    let anchors = ctx.dir("anchors")?;
    let file = anchors.join(format!("info-{}.jsonld", &hex::encode(hash)[..16]));
    std::fs::write(&file, &bytes)?;
    // cardano-cli downloads the anchor during `transaction build` (HTTP(S)/IPFS only) and checks
    // its hash, so serve it unless the caller serves the directory
    let file_name = file.file_name().expect("file name").to_string_lossy().into_owned();
    let (url, _server) = match &a.anchor_url_base {
        Some(base) => (format!("{}/{file_name}", base.trim_end_matches('/')), None),
        None => {
            let port = std::env::var("POP_ANCHOR_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(anchor::DEFAULT_PORT);
            let server = anchor::Server::start(&anchors, port).or_else(|e| {
                eprintln!("warning: {e:#}; using another port");
                anchor::Server::start(&anchors, 0)
            })?;
            (format!("http://127.0.0.1:{}/{file_name}", server.port()), Some(server))
        }
    };
    anchor::check_url_len(&url)?;
    // cardano-cli's own hash of the file must agree
    let cli_hash = cli.run(args(["hash", "anchor-data", "--file-binary"]).into_iter().chain([file.clone().into_os_string()]))?;
    ensure!(cli_hash.trim() == hex::encode(hash), "cardano-cli hashes the anchor to {}", cli_hash.trim());
    let action = tx.join("info.action");
    cli.run(
        args([
            "conway",
            "governance",
            "action",
            "create-info",
            "--testnet",
            "--governance-action-deposit",
            &deposit.to_string(),
            "--deposit-return-stake-verification-key-file",
        ])
        .into_iter()
        .chain([w.stake_vkey().into_os_string()])
        .chain(args(["--anchor-url", &url, "--anchor-data-hash", &hex::encode(hash), "--out-file"]))
        .chain([action.clone().into_os_string()]),
    )?;
    // valid only until the end of this epoch, so that it is proposed in `epoch` or not at all
    let tip = cli.tip()?;
    ensure!(tip.epoch == epoch, "epoch changed to {} while preparing the action; create a new survey", tip.epoch);
    let epoch_end = crate::ogmios::chain_time(ctx)?.epoch_first_slot(epoch + 1);
    ensure!(
        epoch_end == tip.slot + tip.slots_to_epoch_end,
        "the era summaries put the end of epoch {epoch} at slot {epoch_end}, the node at {}",
        tip.slot + tip.slots_to_epoch_end
    );
    ensure!(
        tip.slots_to_epoch_end >= 10,
        "only {} slots left in epoch {epoch}; create a new survey in the next epoch",
        tip.slots_to_epoch_end
    );
    let utxos = cli.utxos(&w.address)?;
    let mut b = Vec::new();
    for i in cardano::select_inputs(&utxos, deposit + 3_000_000)? {
        b.extend(args(["--tx-in", &i.txin]));
    }
    b.extend(args(["--proposal-file"]));
    b.push(action.into_os_string());
    b.extend(args(["--invalid-hereafter".to_string(), epoch_end.to_string(), "--change-address".into(), w.address.clone()]));
    eprintln!(
        "proposing the Info action (deposit {deposit} lovelace, anchor {url}, valid until slot {epoch_end}, the end of epoch {epoch})"
    );
    let (id, _) = cardano::build_sign_submit(ctx, "info-action", &b, &[w.payment_skey()])?;
    // the ledger's view: proposedIn and expiresAfter
    let gs = cli.gov_state()?;
    let p = gs
        .get("proposals")
        .and_then(Value::as_array)
        .and_then(|ps| ps.iter().find(|p| p.get("actionId").and_then(|a| a.get("txId")).and_then(Value::as_str) == Some(id.as_str())))
        .ok_or_else(|| anyhow!("the proposal {id}#0 is not in the ledger's governance state"))?;
    let proposed_in = p.get("proposedIn").and_then(Value::as_u64).ok_or_else(|| anyhow!("no proposedIn"))?;
    let expires_after = p.get("expiresAfter").and_then(Value::as_u64).ok_or_else(|| anyhow!("no expiresAfter"))?;
    ensure!(
        expires_after == end,
        "the action expires after epoch {expires_after}, the survey ends at {end}: the link would not attach (CIP-179)"
    );
    let rec = ActionRecord {
        action_id: format!("{id}#0"),
        survey: a.survey.to_string(),
        anchor_url: url.clone(),
        anchor_hash: Hash(hash),
        anchor_file: file,
        proposed_in,
        expires_after,
        created_at: crate::time::format_iso8601(crate::time::now_ms()),
    };
    pop_core::files::write_json(&ctx.dir("gov")?.join(format!("{id}-0.json")), &rec, false)?;
    println!("gov_action_id: {id}#0");
    println!("proposed_in: {proposed_in}");
    println!("expires_after: {expires_after}");
    println!("anchor_url: {url}");
    println!("anchor_hash: {}", hex::encode(hash));
    Ok(())
}

/// `drep.json` of a DRep wallet.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DrepInfo {
    /// DRep key hash (the DRep credential `[0, hash]`).
    pub drep_key_hash: Hash28,
    /// CIP-129 bech32 id.
    pub drep_id: String,
    /// Registration transaction.
    pub registration_tx: Option<String>,
}

fn drep_paths(w: &Wallet) -> (PathBuf, PathBuf) {
    (w.dir.join("drep.vkey"), w.dir.join("drep.skey"))
}

/// The DRep key hash: BLAKE2b-224 of the verification key (cross-checked with cardano-cli).
fn drep_key_hash(cli: &Cli, vkey: &std::path::Path) -> Result<Hash28> {
    let v: Value = serde_json::from_slice(&std::fs::read(vkey)?)?;
    let cbor = hex::decode(v.get("cborHex").and_then(Value::as_str).ok_or_else(|| anyhow!("drep.vkey: no cborHex"))?)?;
    let crate::txcbor::Item::Bytes(key) = crate::txcbor::decode(&cbor)? else { bail!("drep.vkey: not a byte string") };
    let h = Hash(pop_core::encoding::blake2b_224(&[&key]));
    let cli_hex = cli.run(
        args(["conway", "governance", "drep", "id", "--drep-verification-key-file"])
            .into_iter()
            .chain([vkey.as_os_str().to_os_string()])
            .chain(args(["--output-hex"])),
    )?;
    let cli_hex = cli_hex.trim();
    ensure!(cli_hex.ends_with(&h.to_hex()), "cardano-cli gives the DRep id {cli_hex}, expected (…){h}");
    Ok(h)
}

/// `pop drep register <wallet>`: DRep key, stake registration (if needed), DRep registration
/// (deposit `dRepDeposit`) and the delegation of the wallet's vote to its own DRep, in one
/// transaction.
pub fn drep_register(ctx: &Ctx, name: &str) -> Result<()> {
    let cli = Cli::new(ctx);
    let w = Wallet::load(ctx, name)?;
    let (vkey, skey) = drep_paths(&w);
    if !vkey.exists() {
        cli.run(
            args(["conway", "governance", "drep", "key-gen", "--verification-key-file"])
                .into_iter()
                .chain([vkey.clone().into_os_string()])
                .chain(args(["--signing-key-file"]))
                .chain([skey.clone().into_os_string()]),
        )?;
        cardano::restrict(&skey)?;
    }
    let kh = drep_key_hash(&cli, &vkey)?;
    let drep_id = cli
        .run(
            args(["conway", "governance", "drep", "id", "--drep-verification-key-file"]).into_iter().chain([vkey.clone().into_os_string()]),
        )?
        .trim()
        .to_string();
    let dir = cardano::tx_dir(ctx, &format!("drep-{name}-files"))?;
    let pp = cli.protocol_parameters(&dir.join("protocol-parameters.json"))?;
    let drep_deposit = pp.get("dRepDeposit").and_then(Value::as_u64).ok_or_else(|| anyhow!("no dRepDeposit"))?;
    let key_deposit = pp.get("stakeAddressDeposit").and_then(Value::as_u64).ok_or_else(|| anyhow!("no stakeAddressDeposit"))?;
    let mut certs: Vec<PathBuf> = Vec::new();
    let mut need = 3_000_000;
    let mut skeys = vec![w.payment_skey(), w.stake_skey()];
    if cli.stake_address_info(&w.stake_address)?.is_none() {
        let c = dir.join("stake.reg.cert");
        cli.run(
            args(["conway", "stake-address", "registration-certificate", "--stake-verification-key-file"])
                .into_iter()
                .chain([w.stake_vkey().into_os_string()])
                .chain(args(["--key-reg-deposit-amt".to_string(), key_deposit.to_string(), "--out-file".into()]))
                .chain([c.clone().into_os_string()]),
        )?;
        certs.push(c);
        need += key_deposit;
    }
    let state: Value = serde_json::from_str(&cli.run([
        "conway",
        "query",
        "drep-state",
        "--drep-key-hash",
        &kh.to_hex(),
        "--testnet-magic",
        &ctx.net.magic.to_string(),
        "--output-json",
    ])?)?;
    let registered = state.as_array().is_some_and(|a| !a.is_empty());
    if !registered {
        let c = dir.join("drep.reg.cert");
        cli.run(
            args(["conway", "governance", "drep", "registration-certificate", "--drep-verification-key-file"])
                .into_iter()
                .chain([vkey.clone().into_os_string()])
                .chain(args(["--key-reg-deposit-amt".to_string(), drep_deposit.to_string(), "--out-file".into()]))
                .chain([c.clone().into_os_string()]),
        )?;
        certs.push(c);
        need += drep_deposit;
        skeys.push(skey.clone());
    }
    let c = dir.join("vote-deleg.cert");
    cli.run(
        args(["conway", "stake-address", "vote-delegation-certificate", "--stake-verification-key-file"])
            .into_iter()
            .chain([w.stake_vkey().into_os_string()])
            .chain(args(["--drep-verification-key-file"]))
            .chain([vkey.clone().into_os_string(), "--out-file".into(), c.clone().into_os_string()]),
    )?;
    certs.push(c);
    let utxos = cli.utxos(&w.address)?;
    let mut a = Vec::new();
    for i in cardano::select_inputs(&utxos, need)? {
        a.extend(args(["--tx-in", &i.txin]));
    }
    for c in &certs {
        a.extend(args(["--certificate-file"]));
        a.push(c.clone().into_os_string());
    }
    a.extend(args(["--change-address".to_string(), w.address.clone(), "--witness-override".into(), skeys.len().to_string()]));
    eprintln!("registering DRep {drep_id} (key hash {kh}) and delegating {}'s vote to it", w.name);
    let (id, _) = cardano::build_sign_submit(ctx, &format!("drep-{name}"), &a, &skeys)?;
    let info = DrepInfo { drep_key_hash: kh, drep_id: drep_id.clone(), registration_tx: Some(id) };
    pop_core::files::write_json(&w.dir.join("drep.json"), &info, false)?;
    println!("drep_id: {drep_id}");
    println!("drep_key_hash: {kh}");
    Ok(())
}

/// `--survey-response` of `drep vote`: `{"survey": "<txid>#<index>", "answers": …}` (answers as
/// for `vote prepare`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurveyResponseArg {
    /// The survey.
    pub survey: String,
    /// The answers.
    pub answers: Value,
}

/// `pop drep vote <wallet> --action <txid#idx> --vote yes|no|abstain [--survey-response JSON]`.
pub fn drep_vote(ctx: &Ctx, name: &str, action: &GovActionId, vote: &str, response: Option<&str>) -> Result<()> {
    let cli = Cli::new(ctx);
    let w = Wallet::load(ctx, name)?;
    let info: DrepInfo = serde_json::from_slice(
        &std::fs::read(w.dir.join("drep.json")).with_context(|| format!("{name} is not a DRep: pop drep register {name}"))?,
    )?;
    let (vkey, skey) = drep_paths(&w);
    let flag = match vote {
        "yes" => "--yes",
        "no" => "--no",
        "abstain" => "--abstain",
        other => bail!("--vote must be yes, no or abstain, got {other:?}"),
    };
    let dir = cardano::tx_dir(ctx, &format!("drep-vote-{name}-files"))?;
    let vote_file = dir.join("vote.json");
    cli.run(
        args([
            "conway",
            "governance",
            "vote",
            "create",
            flag,
            "--governance-action-tx-id",
            &action.tx_id.to_hex(),
            "--governance-action-index",
            &action.index.to_string(),
            "--drep-verification-key-file",
        ])
        .into_iter()
        .chain([vkey.into_os_string(), "--out-file".into(), vote_file.clone().into_os_string()]),
    )?;
    let mut a = Vec::new();
    let utxos = cli.utxos(&w.address)?;
    for i in cardano::select_inputs(&utxos, 3_000_000)? {
        a.extend(args(["--tx-in", &i.txin]));
    }
    a.extend(args(["--vote-file"]));
    a.push(vote_file.into_os_string());
    if let Some(r) = response {
        let arg: SurveyResponseArg =
            serde_json::from_str(r).context("--survey-response must be {\"survey\": \"<txid>#<index>\", \"answers\": …}")?;
        let survey = survey::parse_survey_ref(&arg.survey)?;
        let def = survey::fetch_definition(ctx, &survey)?.definition;
        survey::ensure_open(ctx, &survey, &def)?;
        let items = crate::answers::parse_answers(&def, &arg.answers)?;
        let resp = SurveyResponse {
            spec_version: SPEC_VERSION,
            survey_ref: survey,
            role: Role::DRep,
            credential: Credential::Key(info.drep_key_hash),
            answers: ResponseAnswers::Public(items),
            rationale: None,
            unknown_entries: vec![],
        };
        let problems = cip179::validate_response(&def, &resp);
        ensure!(
            !cip179::has_errors(&problems),
            "the response is invalid: {}",
            problems.iter().map(|p| p.to_string()).collect::<Vec<_>>().join("; ")
        );
        if !linked_by_own_record(ctx, &survey, action) {
            eprintln!("warning: this tool did not record action {action} as linking survey {survey}; the vote binds the response (mechanism B) only if it does");
        }
        let meta = cardano::write_cbor(&dir.join("response.metadata.cbor"), &Payload::Responses(vec![resp]).to_metadata_cbor())?;
        a.extend(args(["--metadata-cbor-file"]));
        a.push(meta.into_os_string());
        // mechanism A as well: the DRep key in required_signers
        a.extend(args(["--required-signer-hash", &info.drep_key_hash.to_hex()]));
        // never valid after the survey's end_epoch, when the response would not count (CIP-179)
        let limits = crate::time::WindowLimits {
            ttl: crate::relay::DEFAULT_TTL,
            min_slots: crate::relay::MIN_SLOTS,
            end_epoch: Some(def.end_epoch),
        };
        let upper = crate::time::upper_bound(&crate::ogmios::chain_time(ctx)?, cli.tip()?.slot, &limits)?;
        a.extend(args(["--invalid-hereafter".to_string(), upper.slot.to_string()]));
    }
    a.extend(args(["--change-address", &w.address, "--witness-override", "2"]));
    eprintln!("DRep {} votes {vote} on {action}{}", info.drep_id, if response.is_some() { " with a CIP-179 DRep response" } else { "" });
    cardano::build_sign_submit(ctx, &format!("drep-vote-{name}"), &a, &[w.payment_skey(), skey])?;
    Ok(())
}

/// Whether a `gov/` record of this tool links `survey` from `action`.
fn linked_by_own_record(ctx: &Ctx, survey: &SurveyRef, action: &GovActionId) -> bool {
    let p = ctx.state.join("gov").join(format!("{}-{}.json", action.tx_id, action.index));
    std::fs::read(p).ok().and_then(|b| serde_json::from_slice::<ActionRecord>(&b).ok()).is_some_and(|r| r.survey == survey.to_string())
}

/// `pop chain tip`.
pub fn chain_tip(ctx: &Ctx) -> Result<()> {
    let tip = Cli::new(ctx).tip()?;
    let store = crate::yaci::Store::new(ctx).latest_block().ok();
    let start = crate::ogmios::start_time(ctx).ok();
    let out = json!({"slot": tip.slot, "epoch": tip.epoch, "block": tip.block, "slots_to_epoch_end": tip.slots_to_epoch_end,
        "yaci_store_block": store.map(|s| s.0), "system_start": start,
        "utc_day": crate::time::day_of_ms(crate::time::now_ms())?, "utc_now": crate::time::format_iso8601(crate::time::now_ms())});
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_ids() {
        let a = parse_action_id(&format!("{}#1", "cc".repeat(32))).unwrap();
        assert_eq!(a.index, 1);
        assert_eq!(a.to_string(), format!("{}#1", "cc".repeat(32)));
        assert!(parse_action_id(&"cc".repeat(32)).is_err());
        let r: SurveyResponseArg = serde_json::from_str(r#"{"survey": "x#0", "answers": {"0": 1}}"#).unwrap();
        assert_eq!(r.answers, json!({"0": 1}));
        assert!(serde_json::from_str::<SurveyResponseArg>(r#"{"survey": "x#0", "answers": {}, "role": 0}"#).is_err());
    }
}
