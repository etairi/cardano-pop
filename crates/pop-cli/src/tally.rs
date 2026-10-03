//! `pop tally --survey <ref>`: reads the chain, runs the CIP-179 v5 tally with the personhood
//! rule (cip179, SPEC §8), and adds the stake-weighted DRep votes on the linked Info action.
//!
//! Data sources (`devnet/VERIFIED.md`):
//! * Ogmios chain-sync from the origin: block order (`slot`, `tx_index`), validity (`spends`:
//!   `"inputs"` or `"collaterals"` for a phase-2-invalid transaction; anything else skips the
//!   transaction with a note), required signers, withdrawals and their redeemers (decoded with
//!   pop-core into attestation records), votes, proposals with their anchors, DRep
//!   certificates, and the registry entries' outputs;
//! * Yaci Store: the byte-exact label-17 metadata. It is used only if the auxiliary data it
//!   implies hashes to the auxiliary-data hash the transaction body commits to (Ogmios), so an
//!   indexer can make the tally leave a response out but never change one: metadata that cannot
//!   be verified is excluded and the inputs are reported incomplete;
//! * DRep voting power: `cardano-cli query drep-stake-distribution` (the node's distribution of
//!   the current epoch) is what the stake-weighted totals sum; Yaci Store
//!   (`/governance-state/dreps`, all pages, and `/governance/live/dreps/{hash}/stake`) is a
//!   cross-check only (its aggregation lags the epoch boundary).
//!
//! Governance anchors: a proposal's anchor is first looked up by hash in the local
//! content-addressed store (`<state>/anchors`); otherwise it is downloaded only if the proposal
//! could attach to the survey (its expiry epoch equals the survey's `end_epoch`) and only over
//! `http://`, with a size cap, a timeout and no redirects. `file://` URLs from chain data are
//! never read ([`crate::anchor::fetch`]).
//!
//! The accepted deployment (SPEC §8) is `deploy/deployment.json` after
//! [`Deployment::verify_files`] has re-derived it from the trusted verifying key and the
//! published blueprint. For every registry entry seen under its registry policy the tally's
//! ledger view carries, from the entry's latest inline datum ([`entry_status`]), the issuer's
//! authorization and the datum's check against the `Register` rules of SPEC v1.2 §6.1, computed
//! with pop-core (in range, `ipk` on Jubjub and not of small order, `prf_base = H(ipk)`
//! recomputed); cip179 refuses the personhood tally of a survey that lists a violating entry
//! (SPEC §8 rule 5).
//!
//! Outputs in `--out` (default `<state>/reports/<survey tag>/`): `report.json` (the cip179
//! `SurveyReport`), `ledger.json` (stake-weighted votes, links, data-source checks and notes),
//! `chain-txs.json` and `ledger-view.json` (the exact tally inputs, so the tally can be re-run
//! offline: `pop tally --offline DIR`), and `report.md` / `report.html` (the cip179 renderings
//! with the stake-weighted section inserted after the personhood section).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use cip179::{
    AttestationRecord, ChainTx, Credential, EntryDatumCheck, GovActionId, Hash, Hash28, Hash32, IssuerEntryStatus, LinkedAction, Role,
    StaticLedger, SurveyRef, SurveyReport, TallyConfig, Vote, VoteRecord,
};
use pop_core::registry::RegisterDatumViolation;
use pop_core::{FromPlutusData, IssuerDatum, PlutusData};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::chaindata::{self, DrepCert, Proposal};
use crate::ctx::Ctx;
use crate::deployment::Deployment;
use crate::time::ChainTime;

/// A proposal seen on chain.
#[derive(Clone, Debug)]
struct ProposalSeen {
    action: GovActionId,
    epoch: u64,
    proposal: Proposal,
}

/// A vote seen on chain (valid transactions only), in chain order.
#[derive(Clone, Debug)]
struct VoteSeen {
    tx: Hash32,
    slot: u64,
    record: VoteRecord,
}

/// What chain-sync collects.
struct Collector<'a> {
    dep: &'a Deployment,
    ct: &'a ChainTime,
    txs: Vec<(ChainTx, bool, Option<[u8; 32]>)>,
    drep_events: Vec<(u64, DrepCert)>,
    proposals: Vec<ProposalSeen>,
    votes: Vec<VoteSeen>,
    registry: BTreeMap<Hash32, (Option<Vec<u8>>, String)>,
    notes: Vec<String>,
    transactions: u64,
    /// Transactions that could not be read (ids), each with a note.
    skipped: Vec<String>,
}

impl<'a> Collector<'a> {
    fn block(&mut self, block: &Value) -> Result<()> {
        let (Some(height), Some(slot)) = (block.get("height").and_then(Value::as_u64), block.get("slot").and_then(Value::as_u64)) else {
            return Ok(());
        };
        let epoch = self.ct.epoch_of_slot(slot);
        let Some(txs) = block.get("transactions").and_then(Value::as_array) else { return Ok(()) };
        for (index, tx) in txs.iter().enumerate() {
            self.transactions += 1;
            // a transaction this reader cannot interpret is reported, not fatal: one odd
            // transaction must not stop the tally (the note says the result may be incomplete)
            if let Err(e) = self.tx(tx, height, slot, epoch, index as u32) {
                let id = tx.get("id").and_then(Value::as_str).unwrap_or("?");
                let note =
                    format!("transaction {id} (block {height}) could not be read and was skipped; the tally may be incomplete: {e:#}");
                eprintln!("warning: {note}");
                self.notes.push(note);
                self.skipped.push(id.to_string());
            }
        }
        Ok(())
    }

    fn tx(&mut self, tx: &Value, height: u64, slot: u64, epoch: u64, index: u32) -> Result<()> {
        let id = chaindata::tx_id(tx)?;
        let valid = chaindata::is_valid(tx)?;
        let label17 = chaindata::metadata_labels(tx).contains(&cip179::CIP179_LABEL);
        // pop_attest withdraw redeemers → attestation records (SPEC §8 rule 2)
        let mut attestations = Vec::new();
        for (account, r) in chaindata::withdraw_redeemers(tx)? {
            if chaindata::script_of_reward_account(&account) != Some(self.dep.pop_attest.hash) {
                continue;
            }
            match PlutusData::from_cbor(&r.data).map_err(anyhow::Error::from).and_then(|d| Ok(pop_core::plutus::redeemer_from_plutus(&d)?))
            {
                Ok(entries) => {
                    for (i, e) in entries.iter().enumerate() {
                        attestations.push(AttestationRecord {
                            verifier_script_hash: self.dep.pop_attest.hash,
                            survey_tx_id: Hash(e.survey_tx_id),
                            survey_index: u16::try_from(e.survey_index).unwrap_or(u16::MAX),
                            issuer_policy: self.dep.registry_policy,
                            issuer_asset: Hash(e.issuer),
                            voter_kh: Hash(e.voter),
                            nullifier: crate::package::nullifier_be32(e).unwrap_or(Hash([0xff; 32])),
                            today: u32::try_from(e.today).unwrap_or(u32::MAX),
                            entry_index: i as u32,
                        });
                    }
                }
                Err(e) => self.notes.push(format!("transaction {id}: a pop_attest withdraw redeemer does not decode ({e:#}); ignored")),
            }
        }
        if valid {
            for c in chaindata::drep_certs(tx)? {
                self.drep_events.push((epoch, c));
            }
            for p in chaindata::proposals(tx)? {
                self.proposals.push(ProposalSeen { action: GovActionId { tx_id: id, index: p.index }, epoch, proposal: p });
            }
            for v in chaindata::votes(tx)? {
                self.votes.push(VoteSeen { tx: id, slot, record: v });
            }
            for o in chaindata::outputs_with_policy(tx, &self.dep.registry_policy)? {
                if let (Some(name), 1) = (Hash32::from_slice(&o.asset.0), o.asset.1) {
                    self.registry.insert(name, (o.inline_datum, format!("{id}#{}", o.index)));
                }
            }
        }
        if label17 || !attestations.is_empty() {
            let mut t = ChainTx::new(id, slot, height, index, epoch);
            t.valid = valid;
            t.required_signers = chaindata::required_signers(tx)?;
            t.votes = chaindata::votes(tx)?;
            t.attestations = attestations;
            (t.validity_start, t.validity_end) = chaindata::validity(tx);
            if let Some(scripts) = tx.get("scripts").and_then(Value::as_object) {
                for (h, s) in scripts {
                    if s.get("language").and_then(Value::as_str) == Some("native") {
                        if let (Ok(hash), Some(Ok(cbor))) = (Hash28::from_hex(h), s.get("cbor").and_then(Value::as_str).map(hex::decode)) {
                            t.add_native_script_cbor(hash, &cbor);
                        }
                    }
                }
            }
            self.txs.push((t, label17, chaindata::metadata_hash(tx)));
        }
        Ok(())
    }
}

/// The ledger-view status of registry entry `asset` under `policy` whose latest inline datum is
/// `d` (SPEC §8 rule 5): the issuer's authorization in `info` ([`IssuerDatum::authorization_ok`])
/// and the datum's check against the `Register` rules of SPEC v1.2 §6.1, computed with pop-core
/// without a hint ([`pop_core::registry::register_datum_violation`]: integers in `[0, q)` and a
/// 28-byte `admin`, `ipk` on Jubjub and not of small order, `prf_base = H(ipk)` recomputed). The
/// small-order test is not a prime-order test: the twin `(x, −y)` of an honest key and
/// mixed-order keys pass, as on chain. Errors if `ipk_x` does not fit in 32 bytes.
pub fn entry_status(policy: Hash28, asset: Hash32, d: &IssuerDatum) -> Result<IssuerEntryStatus> {
    let ipk_x = Hash32::from_hex(&pop_core::encoding::serde_be32::to_hex(&d.ipk_x).map_err(|e| anyhow!(e))?).map_err(|e| anyhow!(e))?;
    Ok(IssuerEntryStatus {
        registry_policy: policy,
        asset_name: asset,
        authorized: Some(d.authorization_ok(&asset.0)),
        ipk_x,
        datum_check: Some(datum_check(pop_core::registry::register_datum_violation(d))),
    })
}

/// pop-core's verdict on a registry datum as cip179's [`EntryDatumCheck`].
fn datum_check(violation: Option<RegisterDatumViolation>) -> EntryDatumCheck {
    match violation {
        None => EntryDatumCheck::Passes,
        Some(RegisterDatumViolation::OutOfRange) => EntryDatumCheck::OutOfRange,
        Some(RegisterDatumViolation::IpkOffCurve) => EntryDatumCheck::IpkOffCurve,
        Some(RegisterDatumViolation::IpkSmallOrder) => EntryDatumCheck::IpkSmallOrder,
        Some(RegisterDatumViolation::PrfBaseNotHIpk) => EntryDatumCheck::PrfBaseNotHIpk,
    }
}

/// One DRep's latest vote on an action, with its voting power.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DrepVote {
    /// The DRep credential.
    pub drep: Credential,
    /// Vote.
    pub vote: Vote,
    /// The transaction of the latest vote.
    pub tx: Hash32,
    /// Its slot.
    pub slot: u64,
    /// Voting power from Yaci Store `/governance-state/dreps` (lovelace): a cross-check.
    pub voting_power_yaci: Option<u64>,
    /// Delegated stake from Yaci Store `/governance/live/dreps/{hash}/stake` and its epoch.
    pub live_stake_yaci: Option<(u64, Option<u64>)>,
    /// Voting power from `cardano-cli query drep-stake-distribution` (lovelace): what the totals
    /// sum. `None`: the DRep is not in the node's distribution (no delegated stake, or registered
    /// or delegated to since the last epoch boundary); it counts 0.
    pub voting_power_node: Option<u64>,
}

/// The stake-weighted votes on one linked action.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActionVotes {
    /// The action.
    pub action_id: GovActionId,
    /// Proposal epoch.
    pub proposal_epoch: u64,
    /// Expiry epoch (proposal epoch + `govActionLifetime`).
    pub expiry_epoch: u64,
    /// Whether the survey attached to it (CIP-179: `end_epoch` = expiry epoch).
    pub attached: bool,
    /// DRep votes (latest per DRep).
    pub dreps: Vec<DrepVote>,
    /// Other voters (CC, SPO): count per vote, not stake-weighted here.
    pub other_votes: BTreeMap<String, u64>,
    /// Lovelace per vote (the node's DRep distribution), and DReps per vote.
    pub totals: BTreeMap<String, VoteTotal>,
    /// Where `totals` come from.
    pub power_source: String,
    /// Whether every voting DRep is in the node's distribution.
    pub complete: bool,
    /// Whether Yaci Store's voting power equals the node's for every voting DRep.
    pub sources_agree: bool,
}

/// Total per vote value.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VoteTotal {
    /// DReps.
    pub dreps: u64,
    /// Voting power, lovelace (the node's DRep distribution).
    pub lovelace: u64,
}

/// A governance anchor examined for a survey link.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AnchorCheck {
    /// The action.
    pub action_id: GovActionId,
    /// Action type.
    pub action: String,
    /// Anchor URL.
    pub url: String,
    /// Outcome.
    pub outcome: String,
}

/// A label-17 value left out of the tally because its bytes could not be verified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedMetadata {
    /// The transaction.
    pub tx: Hash32,
    /// Why.
    pub reason: String,
}

/// Whether the tally saw every relevant transaction as it is on chain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputCheck {
    /// No transaction was skipped and every label-17 value was verified.
    pub complete: bool,
    /// Transactions that could not be read (see the notes).
    pub skipped_transactions: Vec<String>,
    /// Label-17 values left out (fail closed).
    pub metadata_excluded: Vec<ExcludedMetadata>,
}

/// `ledger.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LedgerSection {
    /// The survey.
    pub survey: SurveyRef,
    /// The completeness of the tally's inputs.
    pub inputs: InputCheck,
    /// Stake-weighted votes per linked action.
    pub actions: Vec<ActionVotes>,
    /// Every anchor examined.
    pub anchors: Vec<AnchorCheck>,
    /// Data sources and checks.
    pub sources: Value,
    /// Notes.
    pub notes: Vec<String>,
}

fn vote_name(v: Vote) -> &'static str {
    match v {
        Vote::Yes => "yes",
        Vote::No => "no",
        Vote::Abstain => "abstain",
    }
}

/// `pop tally --survey <ref> [--out DIR]`.
pub fn tally(ctx: &Ctx, survey: &SurveyRef, out: Option<PathBuf>) -> Result<()> {
    let out = match out {
        Some(o) => o,
        None => ctx.dir("reports")?.join(crate::survey::tag(survey)),
    };
    std::fs::create_dir_all(&out)?;
    let dep = Deployment::load(ctx)?;
    dep.verify_files(ctx).context("checking the accepted deployment against its trusted inputs (SPEC §8)")?;
    let ct = crate::ogmios::chain_time(ctx)?;
    let system_start = crate::ogmios::start_time(ctx)?;
    let cli = crate::cardano::Cli::new(ctx);
    let pp = cli.protocol_parameters(&out.join("protocol-parameters.json"))?;
    let lifetime = pp.get("govActionLifetime").and_then(Value::as_u64).ok_or_else(|| anyhow!("no govActionLifetime"))?;
    // 1. chain-sync
    let t0 = std::time::Instant::now();
    let mut c = Collector {
        dep: &dep,
        ct: &ct,
        txs: vec![],
        drep_events: vec![],
        proposals: vec![],
        votes: vec![],
        registry: BTreeMap::new(),
        notes: vec![],
        transactions: 0,
        skipped: vec![],
    };
    let synced = crate::ogmios::sync_from_origin(ctx, 64, |b| c.block(b))?;
    eprintln!(
        "chain-sync: {} blocks, {} transactions up to block {} (slot {}) in {:.1}s",
        synced.blocks,
        c.transactions,
        synced.tip_height,
        synced.tip_slot,
        t0.elapsed().as_secs_f64()
    );
    // 2. label-17 bytes from Yaci Store, used only if they hash to the auxiliary-data hash the
    //    transaction body commits to (fail closed: unverifiable bytes are left out)
    let store = crate::yaci::Store::new(ctx);
    store.wait_height(synced.tip_height, Duration::from_secs(60))?;
    let mut checked = 0;
    let mut excluded: Vec<ExcludedMetadata> = Vec::new();
    for (t, label17, aux_hash) in c.txs.iter_mut() {
        if !*label17 {
            continue;
        }
        let entries = store.metadata_cbor(&t.tx_hash.to_hex())?;
        let Some((_, bytes)) = entries.iter().find(|(l, _)| l == "17") else {
            if t.valid {
                c.notes
                    .push(format!("transaction {}: Yaci Store returned no label-17 metadata although Ogmios lists the label", t.tx_hash));
                excluded.push(ExcludedMetadata { tx: t.tx_hash, reason: "the indexer returned no label-17 metadata".into() });
            }
            continue;
        };
        let labelled: Option<Vec<(u64, Vec<u8>)>> = entries.iter().map(|(l, b)| l.parse::<u64>().ok().map(|l| (l, b.clone()))).collect();
        let verified = match (aux_hash.as_ref(), labelled) {
            (Some(h), Some(e)) => chaindata::metadata_matches_aux_hash(&e, h),
            _ => false,
        };
        if !verified {
            if t.valid {
                let reason = "the indexer's metadata bytes do not hash to the auxiliary-data hash of the transaction body (other \
                              auxiliary data, such as scripts, or bytes that differ from the transaction's); left out"
                    .to_string();
                c.notes.push(format!("transaction {}: {reason}", t.tx_hash));
                excluded.push(ExcludedMetadata { tx: t.tx_hash, reason });
            }
            continue;
        }
        checked += 1;
        // a value that is not under label 17 of a metadata map is kept raw (reported, never fatal)
        let value = crate::survey::label17_value(bytes).unwrap_or_else(|e| {
            c.notes.push(format!("transaction {}: {e:#}", t.tx_hash));
            bytes.clone()
        });
        t.set_metadata_17_cbor(&value);
    }
    let inputs = InputCheck {
        complete: excluded.is_empty() && c.skipped.is_empty(),
        skipped_transactions: c.skipped.clone(),
        metadata_excluded: excluded,
    };
    if !inputs.complete {
        eprintln!(
            "warning: incomplete inputs: {} transactions skipped, {} label-17 values left out (ledger.json \"inputs\")",
            inputs.skipped_transactions.len(),
            inputs.metadata_excluded.len()
        );
    }
    // 3. the ledger view: DRep membership, links, registry entries
    let tip_epoch = ct.epoch_of_slot(synced.tip_slot);
    let mut ledger = StaticLedger::default().complete(Role::DRep);
    let mut open: BTreeMap<Credential, u64> = BTreeMap::new();
    for (epoch, ev) in &c.drep_events {
        match ev {
            DrepCert::Register(cred) => {
                open.entry(*cred).or_insert(*epoch);
            }
            DrepCert::Retire(cred) => {
                if let Some(from) = open.remove(cred) {
                    if *epoch > from {
                        ledger = ledger.with_member(Role::DRep, *cred, from, Some(epoch - 1));
                    }
                }
            }
        }
    }
    for (cred, from) in open {
        ledger = ledger.with_member(Role::DRep, cred, from, None);
    }
    let mut anchors = Vec::new();
    let mut linked: Vec<ProposalSeen> = Vec::new();
    // only an action whose expiry epoch is the survey's end_epoch can attach (CIP-179), so only
    // such an anchor is worth downloading
    let end_epoch = survey_end_epoch(&c.txs, survey);
    for p in &c.proposals {
        let Some((url, hash)) = &p.proposal.anchor else { continue };
        let expiry = p.epoch + lifetime;
        // anchors are content-addressed: a local copy with the right hash is the anchor
        let local = crate::anchor::cached(&ctx.state.join("anchors"), hash);
        let source = if local.is_some() { " (document from the local anchor store, matched by hash)" } else { "" };
        let fetched = match (local, end_epoch) {
            (Some(b), _) => Ok(b),
            (None, Some(e)) if e == expiry => crate::anchor::fetch(url, Duration::from_secs(5)),
            (None, Some(e)) => {
                Err(anyhow!("cannot attach to this survey (the action expires after epoch {expiry}, the survey's end_epoch is {e})"))
            }
            (None, None) => Err(anyhow!("the survey's definition is not among the verified inputs")),
        };
        let outcome = match fetched {
            Err(e) => format!("not fetched: {e:#}"),
            Ok(bytes) if crate::anchor::anchor_hash(&bytes) != *hash => {
                "hash mismatch: the document does not hash to the on-chain anchor hash".to_string()
            }
            Ok(bytes) => match serde_json::from_slice::<Value>(&bytes)
                .map_err(|e| e.to_string())
                .and_then(|doc| cip179::SurveyLink::from_cip108_anchor(&doc).map(|l| (l, doc)))
            {
                Err(e) => format!("no survey link: {e}"),
                Ok((link, doc)) if link.survey == *survey => {
                    ledger = ledger.with_link(*survey, LinkedAction { action_id: p.action, expiry_epoch: expiry });
                    linked.push(p.clone());
                    if cip179::linkage::anchor_context_maps_cip179_terms(&doc) {
                        format!("links this survey{source}")
                    } else {
                        format!("links this survey (warning: @context does not map the CIP-179 terms){source}")
                    }
                }
                Ok((link, _)) => format!("links another survey ({})", link.survey),
            },
        };
        anchors.push(AnchorCheck { action_id: p.action, action: p.proposal.action.clone(), url: url.clone(), outcome });
    }
    // the ledger's own expiry for the linked actions still in the governance state
    let gov = cli.gov_state().ok();
    let mut notes = std::mem::take(&mut c.notes);
    for p in &linked {
        if let Some(e) = gov.as_ref().and_then(|g| g.get("proposals")).and_then(Value::as_array).and_then(|ps| {
            ps.iter().find(|x| {
                x.get("actionId").and_then(|a| a.get("txId")).and_then(Value::as_str) == Some(p.action.tx_id.to_hex().as_str())
                    && x.get("actionId").and_then(|a| a.get("govActionIx")).and_then(Value::as_u64) == Some(p.action.index as u64)
            })
        }) {
            if e.get("expiresAfter").and_then(Value::as_u64) != Some(p.epoch + lifetime) {
                notes.push(format!(
                    "action {}: the ledger's expiresAfter {} differs from proposal epoch {} + govActionLifetime {lifetime}",
                    p.action,
                    e.get("expiresAfter").unwrap_or(&Value::Null),
                    p.epoch
                ));
            }
        }
    }
    for (asset, (datum, utxo)) in &c.registry {
        let status = match datum
            .as_ref()
            .map(|d| PlutusData::from_cbor(d).map_err(anyhow::Error::from).and_then(|p| Ok(IssuerDatum::from_plutus_data(&p)?)))
        {
            Some(Ok(d)) => {
                let status = entry_status(dep.registry_policy, *asset, &d)?;
                match (status.violation(), d.issuer_public()) {
                    (Some(v), _) => notes.push(format!(
                        "registry entry {asset} ({utxo}) violates SPEC §6.1: {v}; a survey listing it gets no personhood tally (SPEC §8 rule 5)"
                    )),
                    (None, Err(e)) => notes.push(format!(
                        "registry entry {asset} ({utxo}): the datum fails the off-chain trust check ({e}); it satisfies SPEC §6.1, so a survey listing it is tallied as usual"
                    )),
                    (None, Ok(_)) => {}
                }
                status
            }
            _ => {
                notes.push(format!("registry entry {asset} ({utxo}): no decodable inline datum"));
                continue;
            }
        };
        ledger = ledger.with_issuer_entry(status);
    }
    // 4. the tally
    let txs: Vec<ChainTx> = c.txs.iter().map(|(t, _, _)| t.clone()).collect();
    let config = TallyConfig {
        current_epoch: Some(tip_epoch),
        label: Some(format!(
            "Yaci DevKit devnet, network magic {}, system start {system_start}, tip block {} (slot {})",
            ctx.net.magic, synced.tip_height, synced.tip_slot
        )),
        generated_at: Some(crate::time::format_iso8601(crate::time::now_ms())),
        accepted_deployment: Some(dep.accepted()),
    };
    let report = cip179::tally_survey(&txs, survey, &ledger, &config).map_err(|e| anyhow!("tally: {e}"))?;
    // 5. stake-weighted DRep votes on the linked actions
    let actions = ledger_votes(ctx, &report, &linked, &c.votes, lifetime, &mut notes)?;
    let sources = json!({
        "chain_sync": {"source": "Ogmios chain-sync from the origin", "url": ctx.net.ogmios_ws, "blocks": synced.blocks, "transactions": c.transactions,
                       "tip_height": synced.tip_height, "tip_slot": synced.tip_slot, "tip_epoch": tip_epoch},
        "metadata": {"source": "Yaci Store /txs/{h}/metadata/cbor", "url": ctx.net.store, "label17_transactions": c.txs.iter().filter(|t| t.1).count(),
                     "aux_data_hash_verified": checked, "left_out": inputs.metadata_excluded.len()},
        "validity": "Ogmios spends: inputs = valid, collaterals = phase-2-invalid; any other value skips the transaction",
        "drep_membership": "DRep registration and retirement certificates from chain-sync (complete since the origin)",
        "voting_power": "cardano-cli query drep-stake-distribution --all-dreps (the node, current epoch) for the totals; Yaci Store /governance-state/dreps (all pages) and /governance/live/dreps/{hash}/stake as a cross-check",
        "anchors": "the local anchor store by hash; else http:// only, for actions that can attach (expiry epoch = end_epoch), at most 1 MiB, 5 s, no redirects; file:// never",
        "accepted_deployment": {"deployment": ctx.deployment, "verifier_script_hash": dep.pop_attest.hash, "circuit_id": dep.circuit_id, "registry_policy": dep.registry_policy, "vk": dep.vk_path},
        "gov_action_lifetime": lifetime,
    });
    let section = LedgerSection { survey: *survey, inputs, actions, anchors, sources, notes };
    write_outputs(&out, &report, &section, &txs, &ledger)?;
    print_summary(&report, &section, &out);
    Ok(())
}

/// The `end_epoch` of `survey`'s definition among the collected transactions (its label-17
/// value must have been verified and must decode), if any.
fn survey_end_epoch(txs: &[(ChainTx, bool, Option<[u8; 32]>)], survey: &SurveyRef) -> Option<u64> {
    let (t, _, _) = txs.iter().find(|(t, _, _)| t.tx_hash == survey.tx_id && t.valid)?;
    match cip179::decode_payload_items(t.metadata_17.as_ref()?).ok()? {
        cip179::PayloadItems::Definitions(defs) => defs.into_iter().nth(survey.index as usize)?.ok().map(|d| d.end_epoch),
        _ => None,
    }
}

/// `cardano-cli conway query drep-stake-distribution --all-dreps`: DRep key or script hash →
/// lovelace (the keys are `drep-keyHash-<hex>` / `drep-scriptHash-<hex>`).
fn node_drep_distribution(ctx: &Ctx) -> Result<BTreeMap<String, u64>> {
    let out = crate::cardano::Cli::new(ctx).run([
        "conway",
        "query",
        "drep-stake-distribution",
        "--all-dreps",
        "--testnet-magic",
        &ctx.net.magic.to_string(),
        "--output-json",
    ])?;
    parse_drep_distribution(&serde_json::from_str(&out)?)
}

/// The JSON of `query drep-stake-distribution`: an object `{"drep-keyHash-<hex>": lovelace}` or
/// a list of `[drep, lovelace]` pairs.
fn parse_drep_distribution(v: &Value) -> Result<BTreeMap<String, u64>> {
    let pairs: Vec<(&str, &Value)> = match v {
        Value::Object(m) => m.iter().map(|(k, n)| (k.as_str(), n)).collect(),
        Value::Array(xs) => xs
            .iter()
            .map(|p| match p.as_array().map(Vec::as_slice) {
                Some([k, n]) => k.as_str().map(|k| (k, n)).ok_or_else(|| anyhow!("drep-stake-distribution: a DRep that is not a string")),
                _ => Err(anyhow!("drep-stake-distribution: expected [drep, lovelace] pairs")),
            })
            .collect::<Result<_>>()?,
        _ => anyhow::bail!("drep-stake-distribution: unexpected JSON {v}"),
    };
    pairs
        .into_iter()
        .map(|(k, n)| {
            let hash = k.rsplit('-').next().unwrap_or(k).to_string();
            let lovelace = n.as_u64().ok_or_else(|| anyhow!("drep-stake-distribution: {k}: not a lovelace amount"))?;
            Ok((hash, lovelace))
        })
        .collect()
}

/// The stake-weighted DRep votes on the linked actions: the latest vote of each DRep (chain
/// order), weighted with the node's DRep stake distribution of the current epoch; Yaci Store's
/// voting power and votes are cross-checks reported with the result.
fn ledger_votes(
    ctx: &Ctx,
    report: &SurveyReport,
    linked: &[ProposalSeen],
    votes: &[VoteSeen],
    lifetime: u64,
    notes: &mut Vec<String>,
) -> Result<Vec<ActionVotes>> {
    let store = crate::yaci::Store::new(ctx);
    let yaci: BTreeMap<String, u64> =
        store.dreps()?.iter().filter_map(|d| Some((d.get("drep_hash")?.as_str()?.to_string(), d.get("voting_power")?.as_u64()?))).collect();
    let node = node_drep_distribution(ctx)?;
    let epoch = crate::cardano::Cli::new(ctx).tip()?.epoch;
    let mut result = Vec::new();
    for p in linked {
        let attached = report.linkage.iter().any(|l| l.action_id == p.action && l.accepted);
        // latest vote per voter, chain order (later votes replace earlier ones in the ledger)
        let mut latest: BTreeMap<(u8, Hash28), &VoteSeen> = BTreeMap::new();
        for v in votes.iter().filter(|v| v.record.gov_action_id == p.action) {
            latest.insert((v.record.voter_tag, v.record.credential_hash), v);
        }
        let mut dreps = Vec::new();
        let mut other_votes = BTreeMap::new();
        for ((tag, _), v) in &latest {
            match v.record.role() {
                Some(Role::DRep) => {
                    let h = v.record.credential_hash.to_hex();
                    dreps.push(DrepVote {
                        drep: v.record.credential().expect("DRep tags are credentials"),
                        vote: v.record.vote,
                        tx: v.tx,
                        slot: v.slot,
                        voting_power_yaci: yaci.get(&h).copied(),
                        live_stake_yaci: store.drep_stake(&h)?,
                        voting_power_node: node.get(&h).copied(),
                    });
                }
                _ => *other_votes.entry(format!("tag{tag}:{}", vote_name(v.record.vote))).or_insert(0) += 1,
            }
        }
        let (totals, complete, sources_agree) = stake_totals(&dreps);
        for d in dreps.iter().filter(|d| d.voting_power_node.is_none()) {
            notes.push(format!(
                "action {}: DRep {} is not in the node's DRep stake distribution of epoch {epoch} (no delegated stake yet, or \
                 registered or delegated to since the last epoch boundary); it counts 0",
                p.action, d.drep
            ));
        }
        if !sources_agree {
            notes.push(format!(
                "action {}: Yaci Store's DRep voting power differs from the node's distribution (the totals use the node's)",
                p.action
            ));
        }
        // cross-check with Yaci Store's view of the votes on the action
        let yaci_voters: std::collections::BTreeSet<String> = store
            .proposal_votes(&p.action.tx_id.to_hex(), p.action.index)?
            .iter()
            .filter(|v| v.get("voter_type").and_then(Value::as_str).is_some_and(|t| t.starts_with("DREP")))
            .filter_map(|v| v.get("voter_hash").and_then(Value::as_str).map(str::to_string))
            .collect();
        let chain_voters: std::collections::BTreeSet<String> = dreps.iter().map(|d| d.drep.hash().to_hex()).collect();
        if yaci_voters != chain_voters {
            notes.push(format!("action {}: Yaci Store lists DRep voters {yaci_voters:?}, chain-sync {chain_voters:?}", p.action));
        }
        result.push(ActionVotes {
            action_id: p.action,
            proposal_epoch: p.epoch,
            expiry_epoch: p.epoch + lifetime,
            attached,
            dreps,
            other_votes,
            totals,
            power_source: format!("node: cardano-cli query drep-stake-distribution, epoch {epoch}"),
            complete,
            sources_agree,
        });
    }
    Ok(result)
}

/// Lovelace and DReps per vote from the node's voting power (a DRep outside the node's
/// distribution counts 0), whether every DRep is in the node's distribution, and whether Yaci
/// Store agrees with the node for every DRep.
fn stake_totals(dreps: &[DrepVote]) -> (BTreeMap<String, VoteTotal>, bool, bool) {
    let mut totals: BTreeMap<String, VoteTotal> = BTreeMap::new();
    for d in dreps {
        let t = totals.entry(vote_name(d.vote).into()).or_default();
        t.dreps += 1;
        t.lovelace += d.voting_power_node.unwrap_or(0);
    }
    (totals, dreps.iter().all(|d| d.voting_power_node.is_some()), dreps.iter().all(|d| d.voting_power_yaci == d.voting_power_node))
}

fn ada(lovelace: u64) -> String {
    format!("{}.{:06}", lovelace / 1_000_000, lovelace % 1_000_000)
}

/// The input-completeness warning, if the inputs are incomplete (Markdown).
fn inputs_markdown(i: &InputCheck) -> String {
    if i.complete {
        return String::new();
    }
    let mut o = format!(
        "> **Incomplete inputs.** {} transactions could not be read and {} label-17 values could not be verified against the \
         auxiliary-data hash of their transaction; they are left out of every count below (fail closed).\n",
        i.skipped_transactions.len(),
        i.metadata_excluded.len()
    );
    for t in &i.skipped_transactions {
        let _ = writeln!(o, ">\n> - skipped `{t}`");
    }
    for m in &i.metadata_excluded {
        let _ = writeln!(o, ">\n> - left out `{}`: {}", m.tx, m.reason);
    }
    o.push('\n');
    o
}

/// The stake-weighted section in Markdown.
pub fn ledger_markdown(s: &LedgerSection) -> String {
    let mut o = String::from("## Stake-weighted DRep votes on the linked Info action (ledger)\n\n");
    o.push_str(&inputs_markdown(&s.inputs));
    if s.actions.is_empty() {
        o.push_str("No governance action links this survey.\n\n");
    }
    for a in &s.actions {
        let _ = writeln!(
            o,
            "- Action `{}`: proposed in epoch {}, expires after epoch {}; survey {}.",
            a.action_id,
            a.proposal_epoch,
            a.expiry_epoch,
            if a.attached { "attached" } else { "NOT attached" }
        );
        let _ = writeln!(
            o,
            "- Voting power: {}{}; Yaci Store `/governance-state/dreps` {}.\n",
            a.power_source,
            if a.complete { "" } else { " (INCOMPLETE: a voting DRep is not in the distribution and counts 0)" },
            if a.sources_agree { "agrees" } else { "DIFFERS (see ledger.json)" }
        );
        o.push_str("| Vote | DReps | Voting power (ADA) |\n|---|---:|---:|\n");
        let total: u64 = a.totals.values().map(|t| t.lovelace).sum();
        for v in ["yes", "no", "abstain"] {
            let t = a.totals.get(v).cloned().unwrap_or_default();
            let share = if total == 0 { String::new() } else { format!(" ({:.1}%)", t.lovelace as f64 * 100.0 / total as f64) };
            let _ = writeln!(o, "| {v} | {} | {}{share} |", t.dreps, ada(t.lovelace));
        }
        o.push_str("\n| DRep | Vote | Tx | Voting power (ADA, node) | Yaci Store (ADA) |\n|---|---|---|---:|---:|\n");
        for d in &a.dreps {
            let _ = writeln!(
                o,
                "| `{}` | {} | `{}` | {} | {} |",
                d.drep,
                vote_name(d.vote),
                &d.tx.to_hex()[..16],
                d.voting_power_node.map(ada).unwrap_or("– (not in the distribution)".into()),
                d.voting_power_yaci.map(ada).unwrap_or("–".into())
            );
        }
        if !a.other_votes.is_empty() {
            let _ = writeln!(o, "\nOther voters: {:?}", a.other_votes);
        }
        o.push('\n');
    }
    if !s.anchors.is_empty() {
        o.push_str("Anchors examined:\n\n");
        for c in &s.anchors {
            let _ = writeln!(o, "- `{}` ({}): {} — {}", c.action_id, c.action, c.url, c.outcome);
        }
        o.push('\n');
    }
    for n in &s.notes {
        let _ = writeln!(o, "> {n}");
    }
    o
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The input-completeness warning, if the inputs are incomplete (HTML).
fn inputs_html(i: &InputCheck) -> String {
    if i.complete {
        return String::new();
    }
    let mut o = format!(
        "<div class=\"note\"><b>Incomplete inputs.</b> {} transactions could not be read and {} label-17 values could not be verified \
         against the auxiliary-data hash of their transaction; they are left out of every count (fail closed).<ul>",
        i.skipped_transactions.len(),
        i.metadata_excluded.len()
    );
    for t in &i.skipped_transactions {
        let _ = write!(o, "<li>skipped <span class=\"mono\">{}</span></li>", esc(t));
    }
    for m in &i.metadata_excluded {
        let _ = write!(o, "<li>left out <span class=\"mono\">{}</span>: {}</li>", m.tx, esc(&m.reason));
    }
    o.push_str("</ul></div>");
    o
}

/// The stake-weighted section in HTML (using the cip179 report's CSS classes).
pub fn ledger_html(s: &LedgerSection) -> String {
    let mut o = String::from("<h2>Stake-weighted DRep votes on the linked Info action (ledger)</h2>");
    o.push_str(&inputs_html(&s.inputs));
    if s.actions.is_empty() {
        o.push_str("<p class=\"sub\">No governance action links this survey.</p>");
    }
    for a in &s.actions {
        let _ = write!(
            o,
            "<p class=\"sub\"><span class=\"badge\"><span class=\"dot {}\"></span>{}</span> <span class=\"mono\">{}</span> · proposed in epoch {}, expires after epoch {} · voting power: {}{} · Yaci Store {}</p>",
            if a.attached { "good" } else { "critical" },
            if a.attached { "attached" } else { "not attached" },
            esc(&a.action_id.to_string()),
            a.proposal_epoch,
            a.expiry_epoch,
            esc(&a.power_source),
            if a.complete { "" } else { " (incomplete: a voting DRep counts 0)" },
            if a.sources_agree { "agrees" } else { "differs" }
        );
        let total: u64 = a.totals.values().map(|t| t.lovelace).sum();
        let max = a.totals.values().map(|t| t.lovelace).max().unwrap_or(0);
        o.push_str("<div class=\"card\"><div class=\"scroll\"><table><thead><tr><th>Vote</th><th>Voting power</th><th class=\"num\">ADA</th><th class=\"num\">Share</th><th class=\"num\">DReps</th></tr></thead><tbody>");
        for v in ["yes", "no", "abstain"] {
            let t = a.totals.get(v).cloned().unwrap_or_default();
            let width = if max == 0 { 0.0 } else { t.lovelace as f64 * 100.0 / max as f64 };
            let share = if total == 0 { "–".to_string() } else { format!("{:.1}%", t.lovelace as f64 * 100.0 / total as f64) };
            let _ = write!(
                o,
                "<tr><td class=\"lbl\">{v}</td><td class=\"barcell\"><div class=\"track\"><div class=\"bar\" style=\"width:{width:.2}%\"></div></div></td><td class=\"num\">{}</td><td class=\"num\">{share}</td><td class=\"num\">{}</td></tr>",
                ada(t.lovelace),
                t.dreps
            );
        }
        o.push_str("</tbody></table></div></div><div class=\"scroll\"><table><thead><tr><th>DRep</th><th>Vote</th><th>Tx</th><th class=\"num\">Voting power (node)</th><th class=\"num\">Yaci Store</th></tr></thead><tbody>");
        for d in &a.dreps {
            let _ = write!(
                o,
                "<tr><td class=\"mono nw\" title=\"{0}\">{1}</td><td>{2}</td><td class=\"mono nw\" title=\"{3}\">{4}</td><td class=\"num\">{5}</td><td class=\"num\">{6}</td></tr>",
                esc(&d.drep.to_string()),
                esc(&d.drep.to_string().chars().take(18).collect::<String>()),
                vote_name(d.vote),
                d.tx,
                &d.tx.to_hex()[..16],
                d.voting_power_node.map(ada).unwrap_or("– (not in the distribution)".into()),
                d.voting_power_yaci.map(ada).unwrap_or("–".into())
            );
        }
        o.push_str("</tbody></table></div>");
    }
    if !s.anchors.is_empty() {
        o.push_str("<h3>Anchors examined</h3><ul>");
        for c in &s.anchors {
            let _ = write!(
                o,
                "<li><span class=\"mono\">{}</span> ({}): <span class=\"mono\">{}</span> — {}</li>",
                esc(&c.action_id.to_string()),
                esc(&c.action),
                esc(&c.url),
                esc(&c.outcome)
            );
        }
        o.push_str("</ul>");
    }
    for n in &s.notes {
        let _ = write!(o, "<div class=\"note\">{}</div>", esc(n));
    }
    o
}

/// Inserts `section` before the first of `markers` found in `doc` (else before `fallback`).
fn insert_before(doc: &str, section: &str, markers: &[&str], fallback: &str) -> String {
    let at = markers.iter().filter_map(|m| doc.find(m)).min().or_else(|| doc.rfind(fallback)).unwrap_or(doc.len());
    format!("{}{section}{}", &doc[..at], &doc[at..])
}

/// The Markdown report: cip179's, with the stake-weighted section after the personhood one.
pub fn combined_markdown(report: &SurveyReport, s: &LedgerSection) -> String {
    insert_before(
        &report.render_markdown(),
        &ledger_markdown(s),
        &["## Excluded responses", "## Audit", "## Ignored transactions", "## Rules applied"],
        "",
    )
}

/// The HTML report: cip179's, with the stake-weighted section after the personhood one.
pub fn combined_html(report: &SurveyReport, s: &LedgerSection) -> String {
    insert_before(
        &report.render_html(),
        &ledger_html(s),
        &["<h2>Excluded responses</h2>", "<h2>Audit</h2>", "<h2>Ignored transactions</h2>", "<h2>Rules applied</h2>"],
        "</main>",
    )
}

fn write_outputs(out: &Path, report: &SurveyReport, section: &LedgerSection, txs: &[ChainTx], ledger: &StaticLedger) -> Result<()> {
    std::fs::write(out.join("report.json"), report.to_json_pretty() + "\n")?;
    pop_core::files::write_json(&out.join("ledger.json"), section, false)?;
    pop_core::files::write_json(&out.join("chain-txs.json"), txs, false)?;
    pop_core::files::write_json(&out.join("ledger-view.json"), ledger, false)?;
    std::fs::write(out.join("report.md"), combined_markdown(report, section))?;
    std::fs::write(out.join("report.html"), combined_html(report, section))?;
    Ok(())
}

/// `pop tally --offline DIR`: re-runs the cip179 tally on the saved inputs of an earlier run
/// (`chain-txs.json`, `ledger-view.json`, the configuration recorded in `report.json`) and
/// checks that the new `SurveyReport` equals the saved one as a value and that its JSON is
/// byte-identical to `report.json`. `ledger.json` (the stake-weighted section, which needs the
/// node) is not recomputed. A report written by a `pop` with another report version is refused
/// first ([`check_report_version`]).
pub fn offline(dir: &Path) -> Result<()> {
    let read = |n: &str| std::fs::read(dir.join(n)).with_context(|| format!("{}/{n}", dir.display()));
    let saved = read("report.json")?;
    check_report_version(&saved, &dir.join("report.json"))?;
    let txs: Vec<ChainTx> = serde_json::from_slice(&read("chain-txs.json")?)?;
    let ledger: StaticLedger = serde_json::from_slice(&read("ledger-view.json")?)?;
    let report: SurveyReport = serde_json::from_slice(&saved)?;
    let personhood = report.personhood.as_ref();
    let config = TallyConfig {
        current_epoch: report.current_epoch,
        label: report.label.clone(),
        generated_at: report.generated_at.clone(),
        accepted_deployment: personhood.and_then(|p| p.accepted_deployment),
    };
    let again = cip179::tally_survey(&txs, &report.survey, &ledger, &config).map_err(|e| anyhow!("tally: {e}"))?;
    anyhow::ensure!(again == report, "re-running the tally on the saved inputs gives a different report");
    anyhow::ensure!(
        (again.to_json_pretty() + "\n").as_bytes() == saved.as_slice(),
        "re-running the tally gives the same report as a value, but report.json is not byte-identical to it"
    );
    println!("reproduced: {} (status {:?}; equal as a value and byte for byte)", dir.join("report.json").display(), report.status);
    Ok(())
}

/// A saved `report.json` (`saved`, read from `path`) must have the report version this `pop`
/// writes ([`cip179::REPORT_VERSION`]). The version changes with the report format and the tally
/// rules (2 → 3 with SPEC v1.2 §8 rule 5), so a run reproduces offline only with a `pop` that
/// writes the version recorded in its report; any other version is refused with that reason,
/// before the inputs are read, instead of "a different report".
fn check_report_version(saved: &[u8], path: &Path) -> Result<()> {
    let report: Value = serde_json::from_slice(saved).with_context(|| path.display().to_string())?;
    let found = report.get("report_version");
    anyhow::ensure!(
        found.and_then(Value::as_u64) == Some(u64::from(cip179::REPORT_VERSION)),
        "{} has {}, but this pop writes report_version {}: a saved run reproduces offline only with the pop version that wrote it",
        path.display(),
        found.map_or_else(|| "no report_version".to_string(), |v| format!("report_version {v}")),
        cip179::REPORT_VERSION
    );
    Ok(())
}

fn print_summary(r: &SurveyReport, s: &LedgerSection, out: &Path) {
    println!("survey: {}", r.survey);
    println!("status: {:?}{}", r.status, r.status_detail.as_ref().map(|d| format!(" ({d})")).unwrap_or_default());
    for role in &r.roles {
        println!("counted_{}: {}", role.role.name(), role.counted);
    }
    if let Some(p) = &r.personhood {
        println!("personhood: {:?}{}", p.status, p.status_detail.as_ref().map(|d| format!(" ({d})")).unwrap_or_default());
        println!("persons: {}", p.persons);
        println!("personhood_counted_responses: {}", p.counted_responses);
        for q in &p.questions {
            if let cip179::QuestionResult::SingleChoice { options, .. } = &q.result {
                let parts: Vec<String> =
                    options.iter().map(|o| format!("{}={}", o.label.clone().unwrap_or_else(|| format!("#{}", o.index)), o.count)).collect();
                println!("personhood_q{}: {} (abstained {})", q.index, parts.join(", "), q.abstained);
            }
        }
    }
    println!("inputs_complete: {}", s.inputs.complete);
    for a in &s.actions {
        let parts: Vec<String> = a.totals.iter().map(|(k, t)| format!("{k}={} ADA ({} DReps)", ada(t.lovelace), t.dreps)).collect();
        println!("drep_votes {}: {}", a.action_id, parts.join(", "));
        println!("drep_power {}: {} (complete: {}, Yaci Store agrees: {})", a.action_id, a.power_source, a.complete, a.sources_agree);
    }
    println!("report: {}", out.join("report.html").display());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deployment::{AttestScript, RegistryScript, Sources};

    /// The deployment of the devnet run of 2026-10-03 (hashes only).
    fn devnet_deployment() -> Deployment {
        let h28 = |s: &str| Hash28::from_hex(s).unwrap();
        Deployment {
            version: 1,
            built_at: String::new(),
            aiken_version: String::new(),
            sources: Sources { onchain_dir: PathBuf::new(), blake2b_256: Hash([0; 32]), files: 0 },
            circuit_id: Hash32::from_hex("36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c").unwrap(),
            vk_path: PathBuf::new(),
            registry_policy: h28("816ba1013f8fab47698c4698e962254ac38a332d0c29368ad58a1d07"),
            issuer_registry: RegistryScript {
                script_file: PathBuf::new(),
                hash: h28("816ba1013f8fab47698c4698e962254ac38a332d0c29368ad58a1d07"),
                address: String::new(),
                size: 0,
            },
            pop_attest: AttestScript {
                script_file: PathBuf::new(),
                hash: h28("9c5d74e91f3898da67424bc58ee04b8a0fc4d09fd2e8864d68de8b3f"),
                template_hash: Hash([0; 28]),
                reward_address: String::new(),
                size: 0,
                params_cbor: [String::new(), String::new()],
            },
            plutus_json: PathBuf::new(),
            network_magic: 42,
            chain: None,
        }
    }

    fn devnet_time() -> ChainTime {
        let eras = json!([{"start": {"time": {"seconds": 0}, "slot": 0, "epoch": 0}, "end": {"time": {"seconds": 4800}, "slot": 4800, "epoch": 16},
            "parameters": {"epochLength": 300, "slotLength": {"milliseconds": 1000}, "safeZone": 3600}}]);
        ChainTime::from_ogmios("2026-10-03T00:58:24Z", &eras).unwrap()
    }

    fn collector<'a>(dep: &'a Deployment, ct: &'a ChainTime) -> Collector<'a> {
        Collector {
            dep,
            ct,
            txs: vec![],
            drep_events: vec![],
            proposals: vec![],
            votes: vec![],
            registry: BTreeMap::new(),
            notes: vec![],
            transactions: 0,
            skipped: vec![],
        }
    }

    /// The first attested vote of the devnet run (Ogmios v7.0.0 chain-sync, block 2847): the
    /// collector turns its pop_attest withdraw redeemer into the attestation record the tally
    /// counts, and Yaci Store's metadata bytes hash to the auxiliary-data hash Ogmios reports.
    #[test]
    fn collects_the_attestation_of_a_real_vote_transaction() {
        let block: Value = serde_json::from_str(include_str!("../testdata/ogmios-vote-block.json")).unwrap();
        let (dep, ct) = (devnet_deployment(), devnet_time());
        let mut c = collector(&dep, &ct);
        c.block(&block).unwrap();
        assert_eq!(c.txs.len(), 1);
        let (t, label17, aux) = &c.txs[0];
        assert!(*label17 && t.valid);
        assert_eq!((t.slot, t.block_height, t.tx_index, t.epoch), (2850, 2847, 0, 9));
        let kh = Hash28::from_hex("5b1f1be4e0f7a8c5d04c7c61ddeb95501a32c60afe5ed6a4fbaec40d").unwrap();
        assert_eq!(t.required_signers, vec![kh]);
        assert_eq!((t.validity_start, t.validity_end), (Some(0), Some(3444)));
        let a = &t.attestations[..];
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].voter_kh, kh);
        assert_eq!(a[0].verifier_script_hash, dep.pop_attest.hash);
        assert_eq!(a[0].issuer_policy, dep.registry_policy);
        assert_eq!(
            a[0].survey(),
            SurveyRef { tx_id: Hash32::from_hex("a9205b007bfcc52833c7dae2bf238ac62199af29144203964f6dee406ca4879a").unwrap(), index: 0 }
        );
        assert_eq!(a[0].issuer_asset.to_hex(), "3016dfbaed12988600c26de4f265d607d6cf291877fc56d9c624df50bcc05ec2");
        assert_eq!(a[0].nullifier.to_hex(), "2944603b89781412e9e44ba6f38fd1f238651d855f5323059a988c121ce9f37d");
        assert_eq!((a[0].today, a[0].entry_index), (20729, 0));
        // Yaci Store /txs/{h}/metadata/cbor of this transaction
        let meta = hex::decode("a111820181a5000501825820a9205b007bfcc52833c7dae2bf238ac62199af29144203964f6dee406ca4879a000204038200581c5b1f1be4e0f7a8c5d04c7c61ddeb95501a32c60afe5ed6a4fbaec40d04828301000083060182820105820004").unwrap();
        assert_eq!(Some(chaindata::aux_data_hash_of_metadata(&meta)), *aux);
        // a tally configured with another verifier collects nothing from it
        let mut other = devnet_deployment();
        other.pop_attest.hash = Hash([1; 28]);
        let mut c = collector(&other, &ct);
        c.block(&block).unwrap();
        assert!(c.txs[0].0.attestations.is_empty(), "only the accepted verifier's redeemers are decoded");
        // without a validity flag the transaction is skipped, never taken as valid
        let mut b = block.clone();
        b["transactions"][0].as_object_mut().unwrap().remove("spends");
        let mut c = collector(&dep, &ct);
        c.block(&b).unwrap();
        assert!(c.txs.is_empty());
        assert_eq!(c.skipped, ["ff4cfb05047b2165d5246da3b3378dba8a2d697be14dc00454e5af20b25d83e9"]);
        assert!(c.notes[0].contains("could not be read and was skipped") && c.notes[0].contains("spends"), "{}", c.notes[0]);
    }

    /// A valid transaction of the demo run 2026-10-03T04:52:04Z (Ogmios v7.0.0, block 1048) with
    /// two script withdrawals: an always-succeeding script (`85a465a4…`) whose redeemer is an
    /// attestation-shaped entry for the Sybil's key with nullifier 12345, and `pop_attest`
    /// (`9c5d74e9…`) with Erin's honest entry for a second key. The rogue reward account sorts
    /// before `pop_attest`'s by bytes (the ledger's order, so its redeemer has index 0) but after
    /// it as a bech32 string (the order in which `serde_json` iterates the withdrawals object):
    /// only the ledger's order attributes the redeemers correctly.
    #[test]
    fn only_the_verifiers_redeemer_of_a_two_withdrawal_transaction_is_collected() {
        let block: Value = serde_json::from_str(include_str!("../testdata/ogmios-two-withdrawals-block.json")).unwrap();
        let w: Vec<&String> = block["transactions"][0]["withdrawals"].as_object().unwrap().keys().collect();
        assert_eq!(w.len(), 2);
        assert!(
            w[0].starts_with("stake_test17zw96a8f"),
            "pop_attest's account comes first as a string: the case that tells the orders apart"
        );
        let (dep, ct) = (devnet_deployment(), devnet_time());
        let mut c = collector(&dep, &ct);
        c.block(&block).unwrap();
        assert_eq!(c.txs.len(), 1);
        let (t, label17, _) = &c.txs[0];
        assert!(t.valid && *label17);
        let a = &t.attestations;
        assert_eq!(a.len(), 1, "the rogue script's redeemer is not an attestation");
        assert_eq!(a[0].voter_kh, Hash28::from_hex("b7025a90bcbde00d5ab1022ef9b3b05f36eaf2e6e0082367aaa0f061").unwrap());
        assert_eq!(a[0].nullifier.to_hex(), "6d642faee3cfb09683e7bdfe87595bf530685a181247863c9ec58e6dc2bd928f", "Erin's nullifier");
        assert_eq!(a[0].verifier_script_hash, dep.pop_attest.hash);
        assert!(c.notes.is_empty() && c.skipped.is_empty());
    }

    /// The phase-2-invalid transaction of the same run (block 1058, `spends: collaterals`): a
    /// `pop_attest` redeemer with Dave's entry for a second key next to Carol's entry, whose key
    /// does not sign, so the script failed. The collector keeps both records on a transaction with
    /// `valid = false`, which the tally ignores (SPEC §8 rule 1).
    #[test]
    fn a_phase_2_invalid_transaction_is_collected_as_invalid() {
        let block: Value = serde_json::from_str(include_str!("../testdata/ogmios-invalid-tx-block.json")).unwrap();
        let (dep, ct) = (devnet_deployment(), devnet_time());
        let mut c = collector(&dep, &ct);
        c.block(&block).unwrap();
        assert_eq!(c.txs.len(), 1);
        let (t, label17, _) = &c.txs[0];
        assert!(!t.valid && *label17);
        let voters: Vec<String> = t.attestations.iter().map(|a| a.voter_kh.to_hex()).collect();
        assert_eq!(
            voters,
            ["237ab2fc5cf5a9eb04a6e806be7772115b6673a7e7e83b5c6d223615", "bc05e69fd08d3fb82e3e45ed1484a509600e5a7b5d70f956a27d2e4a"]
        );
        assert_eq!(t.required_signers, vec![Hash28::from_hex("237ab2fc5cf5a9eb04a6e806be7772115b6673a7e7e83b5c6d223615").unwrap()]);
        // an invalid transaction contributes nothing else to the ledger view
        assert!(c.proposals.is_empty() && c.votes.is_empty() && c.registry.is_empty());
    }

    /// SPEC v1.2 §8 rule 5 through this data source: the status of a registry entry carries
    /// pop-core's verdict on its datum. The honest entry, the twin `(x, −y)` of its key and keys
    /// with a torsion part of order 4 or 8 pass SPEC §6.1 (keys outside the prime-order subgroup
    /// are not refused for that alone); each of the 8 keys of small order, an off-curve key, a
    /// wrong `prf_base` and an out-of-range datum are reported as violations. Then cip179 tallies
    /// a survey listing the twin's entry and refuses one listing a small-order entry.
    #[test]
    fn registry_entry_status_carries_the_spec_6_1_verdict() {
        use pop_core::registry::{small_order_points, Registration};
        use pop_core::{IssuerPublic, IssuerSecret, JubjubAffine, OutputReference};
        use rand::SeedableRng;
        // test-only fixed seed
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x5ec61);
        let issuer = IssuerSecret::generate(&mut rng);
        let seed = OutputReference { transaction_id: [0x5e; 32], output_index: 3 };
        let admin = [0xad; 28];
        let reg = Registration::new(&issuer, seed, &admin, &mut rng).unwrap();
        let (policy, asset) = (Hash([0x70; 28]), Hash(reg.asset_name));
        let status = |d: &IssuerDatum| entry_status(policy, asset, d).unwrap();
        let with_key = |k: &JubjubAffine| IssuerDatum::new(&IssuerPublic::new(*k), &admin, &reg.datum.info);
        let honest = status(&reg.datum);
        assert_eq!((honest.authorized, honest.datum_check, honest.violation()), (Some(true), Some(EntryDatumCheck::Passes), None));
        assert_eq!(honest.ipk_x.to_hex(), hex::encode(pop_core::encoding::fq_to_be32(&issuer.pk.x)));
        let p = issuer.pk;
        let t = small_order_points();
        let twin = JubjubAffine::new_unchecked(p.x, -p.y);
        let mixed4: JubjubAffine = (p + t[2]).into();
        let mixed8: JubjubAffine = (p + t[1]).into();
        for (name, k) in [("twin", twin), ("ipk + T4", mixed4), ("ipk + T8", mixed8)] {
            let s = status(&with_key(&k));
            assert_eq!((s.datum_check, s.violation(), s.authorized), (Some(EntryDatumCheck::Passes), None, Some(false)), "{name}");
            assert!(with_key(&k).issuer_public().is_err(), "{name} fails the stricter off-chain trust check");
        }
        for k in &t {
            let s = status(&with_key(k));
            assert_eq!(s.datum_check, Some(EntryDatumCheck::IpkSmallOrder), "{k}");
            assert!(s.violation().is_some());
        }
        let mut off = reg.datum.clone();
        off.ipk_y = pop_core::encoding::fq_to_biguint(&(p.y + pop_core::encoding::fq_from_dec("1").unwrap()));
        let mut minus_h = reg.datum.clone();
        minus_h.prf_base_x = pop_core::consts::q() - &reg.datum.prf_base_x;
        let mut big = reg.datum.clone();
        big.revocation_root = pop_core::consts::q().clone();
        for (d, expected) in
            [(off, EntryDatumCheck::IpkOffCurve), (minus_h, EntryDatumCheck::PrfBaseNotHIpk), (big, EntryDatumCheck::OutOfRange)]
        {
            assert_eq!(status(&d).datum_check, Some(expected));
        }

        // cip179 with these statuses: a survey listing the twin's entry is tallied, one listing
        // a small-order entry is not
        let survey = SurveyRef { tx_id: Hash([9; 32]), index: 0 };
        let deployment =
            cip179::AcceptedDeployment { verifier_script_hash: Hash([0x50; 28]), circuit_id: Hash([0xc1; 32]), registry_policy: policy };
        let key9 = cip179::PersonhoodPolicy {
            script_hash: deployment.verifier_script_hash,
            circuit_id: deployment.circuit_id,
            issuers: vec![cip179::IssuerRef { registry_policy: policy, asset_name: asset }],
            sybil_model: 0,
        };
        let def = crate::spec::SurveySpec::parse(
            r#"{"title": "t", "eligible_roles": ["keyholder"], "questions": [{"type": "single_choice", "prompt": "q", "options": ["a", "b"]}]}"#,
        )
        .unwrap()
        .to_definition(Credential::Key(Hash([1; 28])), 9, Some(key9))
        .unwrap();
        let mut d = ChainTx::new(survey.tx_id, 100, 99, 0, 3);
        d.required_signers = vec![Hash([1; 28])];
        d.set_metadata_17_cbor(
            cip179::metadata_label_cbor(&cip179::Payload::Definitions(vec![def]).to_metadata_cbor(), 17).unwrap().unwrap(),
        );
        let kh = Hash([0xa1; 28]);
        let resp = crate::package::keyholder_response(survey, kh, vec![cip179::AnswerItem::SingleChoice { question: 0, option: 1 }]);
        let mut v = ChainTx::new(Hash([8; 32]), 200, 199, 0, 4);
        v.required_signers = vec![kh];
        v.set_metadata_17_cbor(
            cip179::metadata_label_cbor(&cip179::Payload::Responses(vec![resp]).to_metadata_cbor(), 17).unwrap().unwrap(),
        );
        v.attestations = vec![AttestationRecord {
            verifier_script_hash: deployment.verifier_script_hash,
            survey_tx_id: survey.tx_id,
            survey_index: 0,
            issuer_policy: policy,
            issuer_asset: asset,
            voter_kh: kh,
            nullifier: Hash([0x01; 32]),
            today: 20_000,
            entry_index: 0,
        }];
        let config = TallyConfig { current_epoch: Some(10), accepted_deployment: Some(deployment), ..TallyConfig::default() };
        let tally = |s: IssuerEntryStatus| {
            let r = cip179::tally_survey(&[d.clone(), v.clone()], &survey, &StaticLedger::default().with_issuer_entry(s), &config).unwrap();
            r.personhood.unwrap()
        };
        let p_twin = tally(status(&with_key(&twin)));
        assert_eq!((p_twin.status, p_twin.counted_responses), (cip179::PersonhoodStatus::Applied, 1));
        let p_small = tally(status(&with_key(&t[1])));
        assert_eq!((p_small.status, p_small.counted_responses), (cip179::PersonhoodStatus::NotApplicable, 0));
        assert!(p_small.status_detail.unwrap().contains("unaccepted deployment: registry entry violates SPEC §6.1"));
    }

    fn drep_vote(h: u8, vote: Vote, yaci: Option<u64>, node: Option<u64>) -> DrepVote {
        DrepVote {
            drep: Credential::Key(Hash([h; 28])),
            vote,
            tx: Hash([h; 32]),
            slot: 10,
            voting_power_yaci: yaci,
            live_stake_yaci: None,
            voting_power_node: node,
        }
    }

    /// The totals sum the node's distribution: Yaci Store's aggregation reads 0 just after an
    /// epoch boundary (the demo run of 2026-10-03T03:48:46Z, tip slot 1201), which must not make
    /// the stake-weighted result 0 / 0.
    #[test]
    fn stake_totals_sum_the_node_distribution() {
        let whale = drep_vote(0x3c, Vote::No, Some(0), Some(8_995_616_726));
        let minnow = drep_vote(0xfc, Vote::Yes, Some(0), Some(295_617_078));
        let (t, complete, agree) = stake_totals(&[whale.clone(), minnow.clone()]);
        assert_eq!((t["no"].lovelace, t["yes"].lovelace, t["no"].dreps), (8_995_616_726, 295_617_078, 1));
        assert!(complete && !agree);
        let (_, _, agree) = stake_totals(&[drep_vote(1, Vote::No, Some(5), Some(5))]);
        assert!(agree);
        // a voting DRep outside the node's distribution counts 0 and makes the result incomplete
        let (t, complete, _) = stake_totals(&[whale, drep_vote(2, Vote::Yes, Some(7), None)]);
        assert_eq!((t["yes"].lovelace, t["yes"].dreps), (0, 1));
        assert!(!complete);
    }

    #[test]
    fn drep_distribution_json() {
        let obj = json!({"drep-keyHash-3c26abdea638214e60ece82d5522798fd4069adeea2c59baee64c69c": 8995616726u64, "drep-scriptHash-aa": 1});
        let m = parse_drep_distribution(&obj).unwrap();
        assert_eq!(m["3c26abdea638214e60ece82d5522798fd4069adeea2c59baee64c69c"], 8_995_616_726);
        assert_eq!(m["aa"], 1);
        let pairs = json!([["drep-keyHash-bb", 2], ["drep-alwaysAbstain", 3]]);
        let m = parse_drep_distribution(&pairs).unwrap();
        assert_eq!((m["bb"], m["alwaysAbstain"]), (2, 3));
        assert!(parse_drep_distribution(&json!({"drep-keyHash-cc": "x"})).is_err());
        assert!(parse_drep_distribution(&json!(7)).is_err());
    }

    /// The survey's end_epoch comes from its verified definition among the collected
    /// transactions; without it no anchor is downloaded.
    #[test]
    fn survey_end_epoch_from_the_collected_definition() {
        let s = SurveyRef { tx_id: Hash([9; 32]), index: 0 };
        let def = cip179::Payload::Definitions(vec![crate::spec::SurveySpec::parse(
            r#"{"title": "t", "eligible_roles": ["keyholder"], "questions": [{"type": "single_choice", "prompt": "q", "options": ["a", "b"]}]}"#,
        )
        .unwrap()
        .to_definition(Credential::Key(Hash([1; 28])), 9, None)
        .unwrap()]);
        let mut t = ChainTx::new(s.tx_id, 100, 99, 0, 3);
        t.set_metadata_17_cbor(cip179::metadata_label_cbor(&def.to_metadata_cbor(), 17).unwrap().unwrap());
        let txs = vec![(t.clone(), true, None)];
        assert_eq!(survey_end_epoch(&txs, &s), Some(9));
        assert_eq!(survey_end_epoch(&txs, &SurveyRef { index: 1, ..s }), None);
        let mut invalid = t;
        invalid.valid = false;
        assert_eq!(survey_end_epoch(&[(invalid, true, None)], &s), None);
        let mut unverified = ChainTx::new(s.tx_id, 100, 99, 0, 3);
        unverified.metadata_17 = None;
        assert_eq!(survey_end_epoch(&[(unverified, true, None)], &s), None);
    }

    #[test]
    fn sections_are_inserted_after_the_personhood_tally() {
        let s = LedgerSection {
            survey: SurveyRef { tx_id: Hash([1; 32]), index: 0 },
            actions: vec![ActionVotes {
                action_id: GovActionId { tx_id: Hash([2; 32]), index: 0 },
                proposal_epoch: 3,
                expiry_epoch: 9,
                attached: true,
                dreps: vec![DrepVote {
                    drep: Credential::Key(Hash([3; 28])),
                    vote: Vote::Yes,
                    tx: Hash([4; 32]),
                    slot: 10,
                    voting_power_yaci: Some(5_000_000),
                    live_stake_yaci: None,
                    voting_power_node: Some(5_000_000),
                }],
                other_votes: BTreeMap::new(),
                totals: [("yes".to_string(), VoteTotal { dreps: 1, lovelace: 5_000_000 })].into_iter().collect(),
                power_source: "node".into(),
                complete: true,
                sources_agree: true,
            }],
            inputs: InputCheck { complete: true, ..Default::default() },
            anchors: vec![],
            sources: json!({}),
            notes: vec!["<b>n</b>".into()],
        };
        let md = ledger_markdown(&s);
        assert!(md.contains("| yes | 1 | 5.000000 (100.0%) |"));
        assert!(!md.contains("Incomplete inputs"));
        let html = ledger_html(&s);
        assert!(html.contains("&lt;b&gt;n&lt;/b&gt;"), "notes are escaped");
        assert!(!html.contains("<b>n</b>"));
        // incomplete inputs are shown at the top of the section, not only as a note
        let mut inc = s.clone();
        inc.inputs = InputCheck {
            complete: false,
            skipped_transactions: vec![],
            metadata_excluded: vec![ExcludedMetadata { tx: Hash([5; 32]), reason: "r<".into() }],
        };
        let md = ledger_markdown(&inc);
        assert!(
            md.starts_with("## Stake-weighted") && md.contains("**Incomplete inputs.** 0 transactions could not be read and 1 label-17")
        );
        assert!(ledger_html(&inc).contains("<b>Incomplete inputs.</b>") && ledger_html(&inc).contains("r&lt;"));
        let doc = "<html><main><h2>Personhood tally (SPEC §8)</h2>x<h2>Audit</h2>y<h2>Rules applied</h2></main>";
        let combined = insert_before(doc, "[S]", &["<h2>Excluded responses</h2>", "<h2>Audit</h2>", "<h2>Rules applied</h2>"], "</main>");
        assert_eq!(combined, "<html><main><h2>Personhood tally (SPEC §8)</h2>x[S]<h2>Audit</h2>y<h2>Rules applied</h2></main>");
        assert_eq!(insert_before("<main>a</main>", "[S]", &["<h2>Audit</h2>"], "</main>"), "<main>a[S]</main>");
    }

    /// `pop tally --offline` refuses a report written by a `pop` with another report version
    /// (the demo runs archived before SPEC v1.2 have `report_version` 2) with that reason, before
    /// it reads the saved inputs.
    #[test]
    fn offline_refuses_a_report_of_another_version() {
        let path = Path::new("run/report.json");
        let current = format!(r#"{{"report_version": {}}}"#, cip179::REPORT_VERSION);
        assert!(check_report_version(current.as_bytes(), path).is_ok());
        let e = check_report_version(br#"{"report_version": 2}"#, path).unwrap_err().to_string();
        let expected = format!("run/report.json has report_version 2, but this pop writes report_version {}:", cip179::REPORT_VERSION);
        assert!(e.starts_with(&expected), "{e}");
        let e = check_report_version(br#"{"report_version": "3"}"#, path).unwrap_err().to_string();
        assert!(e.starts_with(r#"run/report.json has report_version "3", but"#), "{e}");
        let e = check_report_version(br#"{"survey": "x"}"#, path).unwrap_err().to_string();
        assert!(e.starts_with("run/report.json has no report_version, but"), "{e}");
        assert!(check_report_version(b"not json", path).is_err());
        // Through `offline`: a saved run of the current version reproduces; the same run with
        // report_version 2 fails on the version, before the (now missing) chain-txs.json is read.
        let dir = std::env::temp_dir().join(format!("pop-offline-version-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let survey = SurveyRef { tx_id: Hash([7; 32]), index: 0 };
        let config = TallyConfig { current_epoch: Some(3), label: None, generated_at: None, accepted_deployment: None };
        let report = cip179::tally_survey(&[], &survey, &StaticLedger::default(), &config).unwrap();
        std::fs::write(dir.join("chain-txs.json"), "[]").unwrap();
        std::fs::write(dir.join("ledger-view.json"), serde_json::to_vec(&StaticLedger::default()).unwrap()).unwrap();
        std::fs::write(dir.join("report.json"), report.to_json_pretty() + "\n").unwrap();
        let reproduced = offline(&dir).map_err(|e| format!("{e:#}"));
        let mut old: Value = serde_json::from_str(&report.to_json_pretty()).unwrap();
        old["report_version"] = json!(2);
        std::fs::write(dir.join("report.json"), serde_json::to_vec(&old).unwrap()).unwrap();
        std::fs::remove_file(dir.join("chain-txs.json")).unwrap();
        let refused = offline(&dir).map_err(|e| format!("{e:#}"));
        std::fs::remove_dir_all(&dir).unwrap();
        reproduced.unwrap();
        let e = refused.unwrap_err();
        assert!(e.contains("report.json has report_version 2, but this pop writes report_version"), "{e}");
    }
}
