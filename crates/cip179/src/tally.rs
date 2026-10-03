//! The tally: CIP-179 v5 validation and latest-valid-wins counting, plus the personhood
//! eligibility rule of SPEC §8.
//!
//! [`ChainIndex::new`] orders the input transactions and decodes every label-17 payload of a
//! valid transaction item by item; [`ChainIndex::tally`] then evaluates one survey:
//!
//! 1. **Definition** (README "Survey Definition", "Epoch Semantics"): it must decode and pass
//!    [`validate_definition`]; its transaction must prove the `owner` credential by mechanism A;
//!    `end_epoch` must exceed the defining transaction's epoch. Otherwise the survey is
//!    untalliable.
//! 2. **Cancellation** ("Survey Cancellation"): a cancellation takes effect iff its transaction
//!    proves the owner credential (mechanism A), is not after `end_epoch` and comes after the
//!    definition in chain order `(slot, tx_index)`; the earliest such one is recorded. A
//!    cancelled survey is not tallied.
//! 3. **Linkage** ("Governance Action Linkage"): actions supplied by the [`LedgerView`] are
//!    attached iff their expiry epoch equals `end_epoch`.
//! 4. **Responses**, each independently ("Survey Response", "Credential proof", "Role
//!    validation", "Validation phases", "Epoch Semantics"): `survey_ref` must not name the
//!    response's own transaction; the response must lie in the survey's window (see below) and
//!    in an epoch `≤ end_epoch`; pass [`validate_response`]; prove its credential by mechanism B
//!    (accepted links only) or A; and, for roles 0–3, hold its role at inclusion and at the
//!    snapshot epoch.
//! 5. **Deduplication** ("Deduplication"): among valid responses, the latest per
//!    `(survey_ref, role, credential)` in chain order `(slot, tx_index, response_index)` wins.
//! 6. **Personhood** (SPEC §8), for a definition with key 9. The rule runs only if key 9 is
//!    well formed, Keyholder is eligible, `sybil_model` is 0, the policy names the
//!    [`AcceptedDeployment`](crate::AcceptedDeployment) of the [`TallyConfig`] (verifier script
//!    hash, `circuit_id`, and registry policy of every `issuer_ref`), and no listed registry
//!    entry is known to violate SPEC §6.1 ([`LedgerView::issuer_entry`],
//!    [`IssuerEntryStatus::violation`](crate::IssuerEntryStatus::violation); SPEC §8 rule 5);
//!    without a configured deployment it never runs (fail closed). Otherwise the report says
//!    why and shows no personhood tally. Attestations are filtered by validity, position (strictly after the
//!    definition in chain order `(slot, tx_index)`), verifier, accepted issuer, `epoch ≤
//!    end_epoch` and nullifier range. No order relative to the response is imposed: an
//!    attestation in a later transaction than the response binds too. Nor must the issuer
//!    entry still exist: attestations made before an entry was closed keep counting. The
//!    latest attestation per nullifier binds its `voter`; a counted Keyholder response
//!    `[0, kh]` counts for the personhood tally iff `kh` is bound. Each listed issuer entry's
//!    authorization ([`LedgerView::issuer_entry`]) is reported, with a warning for an
//!    unauthorized or unknown one, and never affects counting.
//!
//! **Window.** CIP-179 v5 does not say whether a response may precede its definition (the
//! defining transaction's id is known before it is included); it only forbids a response that
//! names its own transaction. Following the reference implementation (Tessera `cip-179`,
//! ruleset rule "window") a response counts only if its block is the definition's block or
//! later (`slot ≥ definition slot`). Cancellations are stricter, because v5 says each "MUST
//! resolve to a previously published survey definition": a cancellation earlier in the
//! definition's own block does not take effect. Tessera applies the block-granular window to
//! cancellations too (`cip-179@0.6.0`, `src/tally/artifact.ts`, rules `window` and
//! `cancellation`: "order inside that block does not matter"), so the two implementations
//! differ in that one case. Personhood attestations follow the strict chain-order rule too
//! (SPEC §8.2). See the report's `rules`.
//!
//! **Current epoch.** The chain has reached at least the epoch of every input transaction, so a
//! configured [`TallyConfig::current_epoch`] below the latest input epoch is stale; the tally
//! then uses the latest input epoch and says so in the report's notes.
//!
//! Transactions with `is_valid = false` are ignored throughout (SPEC §8.1); the report lists
//! those relevant to the survey, as well as valid transactions whose label-17 data could not be
//! decoded or attributed.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;

use crate::aggregate::tally_questions;
use crate::chain::{
    is_canonical_field_element, AttestationRecord, ChainTx, GovActionId, LedgerView, Membership,
    TallyConfig,
};
use crate::codec::{decode_payload_items, peek_response_survey_ref};
use crate::metadatum::Metadatum;
use crate::model::*;
use crate::proof::{mechanism_a, prove_response_credential};
use crate::report::*;
use crate::validate::{
    check_record_encoding, has_errors, validate_definition, validate_response, Problem,
    ProblemCode, Severity,
};

/// Inconsistent input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TallyError {
    /// Two [`ChainTx`] with the same hash.
    DuplicateTransaction(Hash32),
    /// Two transactions at the same `(slot, tx_index)`.
    DuplicatePosition {
        /// Slot.
        slot: u64,
        /// Index in block.
        tx_index: u32,
    },
}

impl fmt::Display for TallyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TallyError::DuplicateTransaction(h) => {
                write!(f, "transaction {h} appears twice in the input")
            }
            TallyError::DuplicatePosition { slot, tx_index } => {
                write!(f, "two transactions at slot {slot}, index {tx_index}")
            }
        }
    }
}

impl std::error::Error for TallyError {}

struct DefRecord<'a> {
    tx: &'a ChainTx,
    def: Result<SurveyDefinition, DecodeError>,
    /// Wire-encoding warnings of the item ([`check_record_encoding`]).
    encoding: Vec<Problem>,
}

struct RespRecord<'a> {
    tx: &'a ChainTx,
    index: u32,
    decoded: Result<SurveyResponse, DecodeError>,
    /// The referenced survey (decoded, or peeked from a malformed item).
    survey: Option<SurveyRef>,
    /// Wire-encoding warnings of the item ([`check_record_encoding`]).
    encoding: Vec<Problem>,
}

impl RespRecord<'_> {
    fn id(&self) -> ResponseId {
        ResponseId {
            tx_hash: self.tx.tx_hash,
            response_index: self.index,
        }
    }
}

struct CancelRecord<'a> {
    tx: &'a ChainTx,
    index: u32,
    target: SurveyRef,
}

/// Decoded label-17 records of a set of transactions, in chain order.
pub struct ChainIndex<'a> {
    txs: Vec<&'a ChainTx>,
    definitions: BTreeMap<SurveyRef, DefRecord<'a>>,
    definition_order: Vec<SurveyRef>,
    responses: Vec<RespRecord<'a>>,
    cancellations: Vec<CancelRecord<'a>>,
    /// Valid transactions whose label-17 envelope (or an unattributable item) does not decode.
    malformed: Vec<(&'a ChainTx, String)>,
}

fn position(tx: &ChainTx) -> TxPosition {
    TxPosition {
        tx_hash: tx.tx_hash,
        slot: tx.slot,
        block_height: tx.block_height,
        tx_index: tx.tx_index,
        epoch: tx.epoch,
    }
}

impl<'a> ChainIndex<'a> {
    /// Indexes `txs` (any order). Fails on duplicate transactions or positions.
    pub fn new(txs: &'a [ChainTx]) -> Result<ChainIndex<'a>, TallyError> {
        let mut hashes = HashSet::new();
        let mut positions = HashSet::new();
        for tx in txs {
            if !hashes.insert(tx.tx_hash) {
                return Err(TallyError::DuplicateTransaction(tx.tx_hash));
            }
            if !positions.insert(tx.position()) {
                return Err(TallyError::DuplicatePosition {
                    slot: tx.slot,
                    tx_index: tx.tx_index,
                });
            }
        }
        let mut sorted: Vec<&ChainTx> = txs.iter().collect();
        sorted.sort_by_key(|t| t.position());

        let mut index = ChainIndex {
            txs: sorted.clone(),
            definitions: BTreeMap::new(),
            definition_order: Vec::new(),
            responses: Vec::new(),
            cancellations: Vec::new(),
            malformed: Vec::new(),
        };
        for tx in sorted {
            if !tx.valid {
                continue;
            }
            let Some(m) = &tx.metadata_17 else {
                if let Some(u) = &tx.metadata_17_undecodable {
                    index.malformed.push((
                        tx,
                        format!("label-17 metadata does not decode: {}", u.error),
                    ));
                }
                continue;
            };
            let items = match decode_payload_items(m) {
                Ok(items) => items,
                Err(e) => {
                    index
                        .malformed
                        .push((tx, format!("label-17 payload envelope: {e}")));
                    continue;
                }
            };
            let raw_items = m
                .as_list()
                .and_then(|xs| xs.get(1))
                .and_then(Metadatum::as_list)
                .unwrap_or(&[]);
            match items {
                PayloadItems::Definitions(defs) => {
                    for (i, def) in defs.into_iter().enumerate() {
                        let Ok(survey_index) = u16::try_from(i) else {
                            break;
                        };
                        let r = SurveyRef {
                            tx_id: tx.tx_hash,
                            index: survey_index,
                        };
                        let encoding = raw_items.get(i).map_or(vec![], check_record_encoding);
                        index.definitions.insert(r, DefRecord { tx, def, encoding });
                        index.definition_order.push(r);
                    }
                }
                PayloadItems::Responses(resps) => {
                    for (i, decoded) in resps.into_iter().enumerate() {
                        let survey = match &decoded {
                            Ok(r) => Some(r.survey_ref),
                            Err(_) => raw_items.get(i).and_then(peek_response_survey_ref),
                        };
                        if survey.is_none() {
                            if let Err(e) = &decoded {
                                index.malformed.push((
                                    tx,
                                    format!("response {i} names no decodable survey: {e}"),
                                ));
                            }
                        }
                        let encoding = raw_items.get(i).map_or(vec![], check_record_encoding);
                        index.responses.push(RespRecord {
                            tx,
                            index: i as u32,
                            decoded,
                            survey,
                            encoding,
                        });
                    }
                }
                PayloadItems::Cancellations(cs) => {
                    for (i, c) in cs.into_iter().enumerate() {
                        match c {
                            Ok(target) => index.cancellations.push(CancelRecord {
                                tx,
                                index: i as u32,
                                target,
                            }),
                            Err(e) => index.malformed.push((tx, format!("cancellation {i}: {e}"))),
                        }
                    }
                }
            }
        }
        Ok(index)
    }

    /// Every survey reference with a definition item in a valid transaction, in chain order
    /// (malformed definitions included).
    pub fn surveys(&self) -> &[SurveyRef] {
        &self.definition_order
    }

    /// Valid transactions whose label-17 data could not be attributed to a survey, with reasons.
    pub fn malformed_records(&self) -> Vec<(TxPosition, String)> {
        self.malformed
            .iter()
            .map(|(tx, e)| (position(tx), e.clone()))
            .collect()
    }

    /// Ignored transactions (invalid ones, malformed or undecodable payloads) that concern
    /// `survey`.
    fn ignored_for(&self, survey: &SurveyRef) -> Vec<IgnoredTx> {
        let mut out = Vec::new();
        for tx in &self.txs {
            let mentions_attestation = tx.attestations.iter().any(|a| &a.survey() == survey);
            if !tx.valid && (mentions_attestation || label17_mentions(tx, survey)) {
                out.push(IgnoredTx {
                    tx: position(tx),
                    reason: "is_valid = false: label-17 metadata and redeemers of a failed transaction are ignored (SPEC §8.1)".into(),
                });
            }
        }
        for (tx, e) in &self.malformed {
            if label17_mentions(tx, survey) {
                out.push(IgnoredTx {
                    tx: position(tx),
                    reason: e.clone(),
                });
            }
        }
        out
    }

    /// Tallies one survey.
    pub fn tally(
        &self,
        survey: &SurveyRef,
        ledger: &dyn LedgerView,
        config: &TallyConfig,
    ) -> SurveyReport {
        SurveyTally {
            index: self,
            survey: *survey,
            ledger,
            config,
        }
        .run()
    }

    /// Tallies every survey defined in the input, in chain order.
    pub fn tally_all(&self, ledger: &dyn LedgerView, config: &TallyConfig) -> Vec<SurveyReport> {
        self.definition_order
            .iter()
            .map(|s| self.tally(s, ledger, config))
            .collect()
    }
}

/// Best effort: does a transaction's label-17 data mention `survey`? Decoded data: see
/// [`payload_mentions`]. Data that does not decode: the transaction is the survey's own, or the
/// raw CBOR contains the survey's transaction id as a definite 32-byte string
/// (`0x58 0x20 ‖ tx_id`, the encoding of `survey_ref`'s first element). Used only to attribute
/// ignored transactions in reports.
fn label17_mentions(tx: &ChainTx, survey: &SurveyRef) -> bool {
    if let Some(m) = &tx.metadata_17 {
        return payload_mentions(m, survey, &tx.tx_hash);
    }
    let Some(u) = &tx.metadata_17_undecodable else {
        return false;
    };
    if tx.tx_hash == survey.tx_id {
        return true;
    }
    let mut needle = vec![0x58, 0x20];
    needle.extend_from_slice(&survey.tx_id.0);
    u.cbor.windows(needle.len()).any(|w| w == needle.as_slice())
}

/// Best effort: does a label-17 value mention `survey` (as its definition, a response target or a
/// cancellation target)? Used only to attribute ignored transactions in reports.
fn payload_mentions(m: &Metadatum, survey: &SurveyRef, tx_hash: &Hash32) -> bool {
    let Some(xs) = m.as_list() else { return false };
    let (Some(tag), Some(items)) = (
        xs.first().and_then(Metadatum::as_u64),
        xs.get(1).and_then(Metadatum::as_list),
    ) else {
        return false;
    };
    match tag {
        0 => tx_hash == &survey.tx_id && (survey.index as usize) < items.len(),
        1 => items
            .iter()
            .any(|i| peek_response_survey_ref(i).as_ref() == Some(survey)),
        2 => items
            .iter()
            .any(|i| SurveyRef::from_metadatum(i).ok().as_ref() == Some(survey)),
        _ => false,
    }
}

/// Convenience: index `txs` and tally one survey.
pub fn tally_survey(
    txs: &[ChainTx],
    survey: &SurveyRef,
    ledger: &dyn LedgerView,
    config: &TallyConfig,
) -> Result<SurveyReport, TallyError> {
    Ok(ChainIndex::new(txs)?.tally(survey, ledger, config))
}

/// Convenience: index `txs` and tally every survey they define.
pub fn tally_all(
    txs: &[ChainTx],
    ledger: &dyn LedgerView,
    config: &TallyConfig,
) -> Result<Vec<SurveyReport>, TallyError> {
    Ok(ChainIndex::new(txs)?.tally_all(ledger, config))
}

/// The counting rules, as stated in every report.
pub fn ruleset() -> Vec<String> {
    let payload = format!(
        "payload: label-17 metadata of transactions with is_valid = true only; a batched payload is decoded item by item, each item keeping its on-chain position as survey_index / response_index (CIP-179 'Multiple responses MAY be batched ... each is validated independently'); label-17 data nested deeper than this implementation's limit ({} levels; not a CIP-179 rule) is listed as ignored, never counted",
        crate::cbor::MAX_DEPTH
    );
    let rest = [
        "definition: decodes, passes semantic validation (spec_version 5, non-empty eligible_roles, at least one question, in-bounds constraints), its transaction proves the owner credential by mechanism A, and end_epoch > the defining transaction's epoch (README 'Survey Definition', 'Epoch Semantics')",
        "cancellation: takes effect iff the cancelling transaction proves the owner credential by mechanism A, comes after the definition in chain order (slot, tx_index), since each cancellation 'MUST resolve to a previously published survey definition', and its epoch <= end_epoch; a cancelled survey is not tallied (README 'Survey Cancellation')",
        "linkage: a governance action supplied by the ledger view is attached iff its expiry epoch (proposal epoch + govActionLifetime) equals end_epoch (README 'Governance Action Linkage')",
        "window: a response counts only if its transaction is in the definition's block or a later one (slot >= definition slot), an interpretation shared with the reference implementation (Tessera cip-179 'window'); v5 itself only forbids a response naming its own transaction. Cancellations follow the stricter chain-order rule above, and so do personhood attestations (below)",
        "status: Final once the current epoch is past end_epoch (end_epoch is inclusive), Provisional before; the current epoch is taken to be at least the epoch of the latest input transaction",
        "response: survey_ref resolves and is not the response's own transaction; epoch <= end_epoch; passes answer validation (eligible role, matching spec_version and submission mode, unique question indices, matching tags, per-type constraints, required questions answered)",
        "credential: mechanism B (a voting_procedures entry by the same credential, on an attached linked action, with the voter-tag role equal to the claimed role) or mechanism A (key hash in required_signers, or a witnessed / resolved native script satisfied by required_signers); a non-binding vote never invalidates",
        "role: DRep, SPO, CC and Stakeholder membership is validated against the ledger view at the response epoch and at the snapshot epoch (end_epoch once closed; the current epoch while open); unknown membership is not validated; Keyholder needs no ledger state",
        "dedup: among valid responses, the latest per (survey_ref, role, credential) in chain order (slot, tx_index, response_index) is counted",
        "encoding: record map keys that are not unsigned integers, or not in ascending order, are reported as warnings and never invalidate (README 'Encoding Conventions')",
        "personhood deployment (SPEC §8, downstream of CIP-179): key 9 is applied only if it is well formed, Keyholder is eligible, sybil_model is 0, and it names the accepted deployment configured for this tally: script_hash = the accepted verifier (pop_attest applied to (R, VK)), circuit_id = circuit_id(VK), and every issuer_ref has registry policy id R, where the operator derives the three hashes from a trusted verifying key VK, the published pop_attest template and the hash R of the published issuer_registry. Otherwise, and whenever no deployment is configured (fail closed), personhood is not applicable and no personhood tally is shown; the CIP-179 tally is unaffected",
        "personhood attestations (SPEC §8.2): an attestation is a pop_attest withdraw-redeemer entry of a valid transaction that comes after the survey definition in chain order (slot, tx_index), names the survey, the accepted verifier and a listed issuer entry, and is in an epoch <= end_epoch; it may come before or after the response. The entry need not exist at tally time: attestations made under an entry that was closed later keep counting (a closed entry's NFT is burned, so it cannot back new ones)",
        "personhood binding (SPEC §8.3-8.4): for each nullifier the latest attestation in chain order (slot, tx_index, entry_index) binds its voter key; a counted Keyholder response [0, kh] counts in the personhood tally iff kh is bound, so each nullifier contributes at most one counted response",
        "sybil_model 0 (SPEC §3.1, §7): the accepted issuers jointly certify at most one PRF key per person, and renewals re-certify the same P_U (so the same K and the same nullifiers); under it a nullifier stands for one person. Issuer mis-issuance, and a person holding credentials with different PRF keys from two accepted issuers, are outside the model",
        "issuer entries (SPEC §8.5): for each listed registry entry the report shows whether its datum's info carries a valid authorization signature by its issuer key, as checked by the data source (authorized, unauthorized or unknown). An unauthorized or unknown entry still counts, because the registry enforces prf_base = H(ipk) at registration, but carries a warning: survey creators SHOULD list only authorized entries",
        "registry entries and SPEC §6.1 (SPEC §8.5): if any listed registry entry is known to violate the Register rules of SPEC §6.1 (datum integers in [0, q) and a 28-byte admin, ipk on Jubjub and not of small order, prf_base = H(ipk)), as checked by the data source, or because its ipk_x is 0 (the identity or the point of order 2 if on the curve; under the identity anyone can forge issuer signatures), the registry holding it is not the reference one: personhood is not applicable (unaccepted deployment: registry entry violates SPEC §6.1) and nothing is counted. Small order is not prime order: keys outside the prime-order subgroup that are not of small order, such as the twin (x, -y) of an honest key, satisfy SPEC §6.1 and count. An entry the data source did not check counts as for any listed entry",
    ];
    std::iter::once(payload)
        .chain(rest.iter().map(|s| s.to_string()))
        .collect()
}

struct SurveyTally<'i, 'a> {
    index: &'i ChainIndex<'a>,
    survey: SurveyRef,
    ledger: &'i dyn LedgerView,
    config: &'i TallyConfig,
}

/// A response that passed every check.
struct Candidate<'i, 'a> {
    rec: &'i RespRecord<'a>,
    resp: &'i SurveyResponse,
}

fn problem(code: ProblemCode, message: String) -> Problem {
    Problem {
        code,
        severity: Severity::Error,
        location: None,
        message,
    }
}

fn question_summary(i: usize, q: &Question) -> QuestionSummary {
    let opts = q.kind.options();
    let n = opts.map(OptionsOrCount::len);
    let constraints = match &q.kind {
        QuestionKind::Custom { method_schema } => {
            format!(
                "answer per method schema {} (blake2b-256 {})",
                method_schema.uri.joined(),
                method_schema.hash
            )
        }
        QuestionKind::SingleChoice { .. } => format!("choose 1 of {}", n.unwrap_or(0)),
        QuestionKind::MultiSelect {
            min_selections,
            max_selections,
            ..
        } => {
            format!(
                "choose {min_selections} to {max_selections} of {}",
                n.unwrap_or(0)
            )
        }
        QuestionKind::Ranking {
            min_ranked,
            max_ranked,
            ..
        } => format!("rank {min_ranked} to {max_ranked} of {}", n.unwrap_or(0)),
        QuestionKind::NumericRange { constraints: c } => match c.step {
            Some(s) => format!("integer in [{}, {}], step {s}", c.min, c.max),
            None => format!("integer in [{}, {}]", c.min, c.max),
        },
        QuestionKind::PointsAllocation { budget, .. } => {
            format!("distribute {budget} points over {} options", n.unwrap_or(0))
        }
        QuestionKind::Rating {
            scale, require_all, ..
        } => {
            let scale = match scale {
                RatingScale::Numeric(c) => match c.step {
                    Some(s) => format!("[{}, {}] step {s}", c.min, c.max),
                    None => format!("[{}, {}]", c.min, c.max),
                },
                RatingScale::Labels(l) => format!("labels {}", l.join(" < ")),
                RatingScale::Count(c) => format!("{c} levels (0..{})", c.saturating_sub(1)),
            };
            format!(
                "rate options on {scale}{}",
                if *require_all {
                    "; every option must be rated"
                } else {
                    ""
                }
            )
        }
    };
    QuestionSummary {
        index: i as u64,
        kind: q.kind.type_name().to_string(),
        prompt: q.prompt.joined(),
        required: q.required,
        options: match opts {
            Some(OptionsOrCount::Options(labels)) => Some(labels.clone()),
            _ => None,
        },
        option_count: n,
        constraints,
    }
}

fn definition_summary(def: &SurveyDefinition) -> DefinitionSummary {
    DefinitionSummary {
        title: def.title.joined(),
        description: def.description.joined(),
        owner: def.owner,
        end_epoch: def.end_epoch,
        eligible_roles: def.eligible_roles.clone(),
        submission_mode: def.submission_mode.clone(),
        content_anchor: def.content_anchor.clone(),
        questions: def
            .questions
            .iter()
            .enumerate()
            .map(|(i, q)| question_summary(i, q))
            .collect(),
        personhood_policy: def.personhood_policy().cloned(),
        personhood_policy_error: match &def.personhood_policy {
            Some(PersonhoodPolicyEntry::Malformed { error, .. }) => Some(error.clone()),
            _ => None,
        },
    }
}

impl<'i, 'a> SurveyTally<'i, 'a> {
    fn base_report(&self) -> SurveyReport {
        SurveyReport {
            report_version: REPORT_VERSION,
            cip179_spec_version: SPEC_VERSION,
            survey: self.survey,
            label: self.config.label.clone(),
            generated_at: self.config.generated_at.clone(),
            current_epoch: self.config.current_epoch,
            status: SurveyStatus::NotFound,
            status_detail: None,
            definition: None,
            definition_tx: None,
            definition_problems: vec![],
            snapshot_epoch: None,
            cancellation: CancellationReport::default(),
            linkage: vec![],
            roles: vec![],
            personhood: None,
            exclusion_summary: BTreeMap::new(),
            excluded: vec![],
            audit: vec![],
            ignored_transactions: self.index.ignored_for(&self.survey),
            notes: vec![],
            rules: ruleset(),
        }
    }

    fn responses(&self) -> impl Iterator<Item = &'i RespRecord<'a>> + '_ {
        let survey = self.survey;
        self.index
            .responses
            .iter()
            .filter(move |r| r.survey == Some(survey))
    }

    fn audit_entry(rec: &RespRecord<'_>) -> AuditEntry {
        let (role, credential) = match &rec.decoded {
            Ok(r) => (Some(r.role), Some(r.credential)),
            Err(_) => (None, None),
        };
        AuditEntry {
            id: rec.id(),
            slot: rec.tx.slot,
            tx_index: rec.tx.tx_index,
            epoch: rec.tx.epoch,
            role,
            credential,
            counted: false,
            reason: None,
            proof: None,
            personhood: None,
            warnings: rec.encoding.clone(),
        }
    }

    /// Lists every response with the survey-level reason (survey not talliable).
    fn exclude_all(&self, rep: &mut SurveyReport, reason: ExclusionReason) {
        for rec in self.responses() {
            let mut e = Self::audit_entry(rec);
            e.reason = Some(match &rec.decoded {
                Err(err) => ExclusionReason::Malformed {
                    error: err.to_string(),
                },
                Ok(_) => reason.clone(),
            });
            rep.audit.push(e);
        }
    }

    fn finish(rep: &mut SurveyReport) {
        rep.excluded = rep.audit.iter().filter(|e| !e.counted).cloned().collect();
        rep.exclusion_summary.clear();
        for e in &rep.excluded {
            if let Some(r) = &e.reason {
                *rep.exclusion_summary
                    .entry(r.code().to_string())
                    .or_insert(0) += 1;
            }
        }
    }

    fn run(&self) -> SurveyReport {
        let mut rep = self.base_report();
        let Some(rec) = self.index.definitions.get(&self.survey) else {
            rep.status = SurveyStatus::NotFound;
            rep.status_detail =
                Some("no definition at this survey reference in any valid transaction".into());
            self.exclude_all(&mut rep, ExclusionReason::SurveyNotFound);
            Self::finish(&mut rep);
            return rep;
        };
        rep.definition_tx = Some(position(rec.tx));
        let def = match &rec.def {
            Err(e) => {
                rep.status = SurveyStatus::Malformed;
                rep.status_detail = Some(e.to_string());
                self.exclude_all(&mut rep, ExclusionReason::SurveyNotTalliable);
                Self::finish(&mut rep);
                return rep;
            }
            Ok(def) => def,
        };
        rep.definition = Some(definition_summary(def));

        // 1. Definition rules.
        let mut problems = validate_definition(def);
        problems.extend(rec.encoding.iter().cloned());
        if let Err(f) = mechanism_a(&def.owner, rec.tx, self.ledger) {
            problems.push(problem(
                ProblemCode::OwnerUnproven,
                format!(
                    "the defining transaction does not prove the owner credential {}: {f}",
                    def.owner
                ),
            ));
        }
        if def.end_epoch <= rec.tx.epoch {
            problems.push(problem(
                ProblemCode::EndEpochNotAfterInclusion,
                format!(
                    "end_epoch {} is not greater than the definition's epoch {}",
                    def.end_epoch, rec.tx.epoch
                ),
            ));
        }
        let untalliable = has_errors(&problems);
        rep.definition_problems = problems;

        // 2. Cancellation (reported even for an untalliable survey).
        self.cancellations(rec.tx, def, &mut rep);

        if untalliable {
            rep.status = SurveyStatus::Untalliable;
            rep.status_detail =
                Some("the definition violates a CIP-179 MUST rule; see definition_problems".into());
            self.exclude_all(&mut rep, ExclusionReason::SurveyNotTalliable);
            Self::finish(&mut rep);
            return rep;
        }
        if let Some(c) = &rep.cancellation.effective {
            rep.status = SurveyStatus::Cancelled;
            rep.status_detail = Some(format!(
                "cancelled by {} (cancellation {})",
                c.tx.tx_hash, c.item_index
            ));
            self.exclude_all(&mut rep, ExclusionReason::SurveyCancelled);
            Self::finish(&mut rep);
            return rep;
        }

        // 3. Linkage.
        let accepted_actions = self.linkage(def, &mut rep);

        // Current epoch: the chain has reached at least the epoch of every input transaction, so
        // a configured epoch below that is stale (it would put the phase-2 snapshot before a
        // response's own inclusion epoch).
        let latest_input_epoch = self.index.txs.iter().map(|t| t.epoch).max();
        let current = match (self.config.current_epoch, latest_input_epoch) {
            (Some(c), Some(latest)) if c < latest => {
                rep.notes.push(format!(
                    "The configured current epoch {c} is earlier than epoch {latest} of the latest input transaction; the tally uses {latest}."
                ));
                Some(latest)
            }
            (c, _) => c,
        };
        // Snapshot epoch for validation phase 2. end_epoch is inclusive: a tally during
        // end_epoch is provisional.
        let final_ = current.is_some_and(|c| c > def.end_epoch);
        let snapshot = if final_ {
            def.end_epoch
        } else {
            current.map_or(def.end_epoch, |c| c.min(def.end_epoch))
        };
        rep.snapshot_epoch = Some(snapshot);
        rep.status = if final_ {
            SurveyStatus::Final
        } else {
            SurveyStatus::Provisional
        };
        if !final_ {
            rep.notes.push(match current {
                Some(c) => format!(
                    "Provisional: the current epoch {c} is not past end_epoch {}; responses may still arrive and roles were re-verified at epoch {snapshot}.",
                    def.end_epoch
                ),
                None => format!(
                    "Provisional: the current epoch is unknown; roles were re-verified at end_epoch {}.",
                    def.end_epoch
                ),
            });
        }

        // 4.–5. Responses and deduplication.
        let counted = self.responses_pass(rec.tx, def, &accepted_actions, snapshot, &mut rep);

        // Per-role tallies.
        let roles: BTreeSet<Role> = def.eligible_roles.iter().copied().collect();
        for role in roles {
            let resps: Vec<&SurveyResponse> = counted
                .iter()
                .filter(|c| c.resp.role == role)
                .map(|c| c.resp)
                .collect();
            rep.roles.push(RoleTally {
                role,
                counted: resps.len() as u64,
                sealed: def.is_sealed(),
                questions: if def.is_sealed() {
                    vec![]
                } else {
                    tally_questions(def, &resps)
                },
            });
        }
        if def.is_sealed() {
            rep.notes.push(
                "Sealed survey: answers are tlock ciphertexts and are not decrypted here; per-question results are unavailable, and latest-wins deduplication is provisional until reveal (a later ballot that fails to decrypt could hide an earlier valid one)."
                    .into(),
            );
        }
        if def.is_external() {
            rep.notes.push("External-content mode: option labels live in the anchored presentation document; results use option indices.".into());
        }

        // 6. Personhood.
        if def.personhood_policy.is_some() {
            rep.personhood = Some(self.personhood(rec.tx, def, &counted, &mut rep));
        }

        Self::finish(&mut rep);
        rep
    }

    fn cancellations(&self, def_tx: &ChainTx, def: &SurveyDefinition, rep: &mut SurveyReport) {
        for c in self
            .index
            .cancellations
            .iter()
            .filter(|c| c.target == self.survey)
        {
            // README "Survey Cancellation": each MUST resolve to a *previously published*
            // definition, so chain order (slot, tx_index) decides, also inside one block. (Two
            // transactions never share a position, and one transaction carries one payload type.)
            let reason = if c.tx.position() < def_tx.position() {
                Some(format!(
                    "precedes the definition in chain order (slot {}, index {} before slot {}, index {}); a cancellation must resolve to a previously published definition",
                    c.tx.slot, c.tx.tx_index, def_tx.slot, def_tx.tx_index
                ))
            } else if c.tx.epoch > def.end_epoch {
                Some(format!(
                    "submitted in epoch {} after end_epoch {}",
                    c.tx.epoch, def.end_epoch
                ))
            } else {
                mechanism_a(&def.owner, c.tx, self.ledger)
                    .err()
                    .map(|f| format!("does not prove the owner credential {}: {f}", def.owner))
            };
            let entry = CancellationEntry {
                tx: position(c.tx),
                item_index: c.index,
                effective: reason.is_none(),
                reason,
            };
            if entry.effective && rep.cancellation.effective.is_none() {
                rep.cancellation.effective = Some(entry.clone());
            }
            rep.cancellation.claims.push(entry);
        }
    }

    fn linkage(&self, def: &SurveyDefinition, rep: &mut SurveyReport) -> Vec<GovActionId> {
        let mut accepted = Vec::new();
        let mut seen = BTreeSet::new();
        for a in self.ledger.linked_actions(&self.survey) {
            if !seen.insert(a.action_id) {
                continue;
            }
            let ok = a.expiry_epoch == def.end_epoch;
            if ok {
                accepted.push(a.action_id);
            }
            rep.linkage.push(LinkageEntry {
                action_id: a.action_id,
                expiry_epoch: a.expiry_epoch,
                accepted: ok,
                reason: (!ok).then(|| {
                    format!(
                        "end_epoch {} differs from the action's expiry epoch {}; not attached",
                        def.end_epoch, a.expiry_epoch
                    )
                }),
            });
        }
        accepted
    }

    fn role_check(
        &self,
        role: Role,
        cred: &Credential,
        epoch: u64,
        snapshot: u64,
    ) -> Option<ExclusionReason> {
        if role == Role::Keyholder {
            return None;
        }
        for (phase, e) in [
            (ValidationPhase::Inclusion, epoch),
            (ValidationPhase::Snapshot, snapshot),
        ] {
            let m = self.ledger.role_membership(role, cred, e);
            if m != Membership::Member {
                return Some(ExclusionReason::RoleNotValidated {
                    phase,
                    epoch: e,
                    membership: m,
                });
            }
        }
        None
    }

    fn responses_pass(
        &self,
        def_tx: &ChainTx,
        def: &SurveyDefinition,
        accepted_actions: &[GovActionId],
        snapshot: u64,
        rep: &mut SurveyReport,
    ) -> Vec<Candidate<'i, 'a>> {
        let mut entries: Vec<AuditEntry> = Vec::new();
        let mut candidates: Vec<(usize, Candidate<'i, 'a>)> = Vec::new();
        for rec in self.responses() {
            let mut e = Self::audit_entry(rec);
            let resp = match &rec.decoded {
                Err(err) => {
                    e.reason = Some(ExclusionReason::Malformed {
                        error: err.to_string(),
                    });
                    entries.push(e);
                    continue;
                }
                Ok(r) => r,
            };
            let reason = if resp.survey_ref.tx_id == rec.tx.tx_hash {
                Some(ExclusionReason::OwnTransaction)
            } else if rec.tx.slot < def_tx.slot {
                Some(ExclusionReason::BeforeSurvey {
                    definition_slot: def_tx.slot,
                })
            } else if rec.tx.epoch > def.end_epoch {
                Some(ExclusionReason::AfterEndEpoch {
                    epoch: rec.tx.epoch,
                    end_epoch: def.end_epoch,
                })
            } else {
                let mut problems = validate_response(def, resp);
                e.warnings.extend(
                    problems
                        .iter()
                        .filter(|p| p.severity == Severity::Warning)
                        .cloned(),
                );
                if has_errors(&problems) {
                    problems.sort_by_key(|p| p.severity);
                    Some(ExclusionReason::Invalid { problems })
                } else {
                    match prove_response_credential(
                        resp.role,
                        &resp.credential,
                        rec.tx,
                        accepted_actions,
                        self.ledger,
                    ) {
                        Err(failure) => Some(ExclusionReason::CredentialUnproven { failure }),
                        Ok(proof) => {
                            e.proof = Some(proof);
                            self.role_check(resp.role, &resp.credential, rec.tx.epoch, snapshot)
                        }
                    }
                }
            };
            match reason {
                Some(r) => e.reason = Some(r),
                None => candidates.push((entries.len(), Candidate { rec, resp })),
            }
            entries.push(e);
        }

        // Latest valid response per (role, credential); candidates are in chain order.
        let mut latest: HashMap<(Role, Credential), usize> = HashMap::new();
        for (ci, (_, c)) in candidates.iter().enumerate() {
            latest.insert((c.resp.role, c.resp.credential), ci);
        }
        let mut counted = Vec::new();
        let mut winners: Vec<Option<ResponseId>> = vec![None; candidates.len()];
        for (ci, (_, c)) in candidates.iter().enumerate() {
            let w = latest[&(c.resp.role, c.resp.credential)];
            if w != ci {
                winners[ci] = Some(candidates[w].1.rec.id());
            }
        }
        for (ci, (ei, c)) in candidates.into_iter().enumerate() {
            match winners[ci] {
                Some(by) => entries[ei].reason = Some(ExclusionReason::Superseded { by }),
                None => {
                    entries[ei].counted = true;
                    counted.push(c);
                }
            }
        }
        rep.audit = entries;
        counted
    }

    /// Why key 9 cannot be applied (in [`NotApplicableReason`] order), or the policy.
    fn applicable_policy<'d>(
        &self,
        def: &'d SurveyDefinition,
    ) -> Result<&'d PersonhoodPolicy, NotApplicableReason> {
        let policy = match &def.personhood_policy {
            Some(PersonhoodPolicyEntry::Policy(p)) => p,
            Some(PersonhoodPolicyEntry::Malformed { error, .. }) => {
                return Err(NotApplicableReason::PolicyMalformed {
                    error: error.clone(),
                })
            }
            None => unreachable!("called only with key 9"),
        };
        if !def.eligible_roles.contains(&Role::Keyholder) {
            return Err(NotApplicableReason::KeyholderNotEligible);
        }
        if policy.sybil_model != SYBIL_MODEL_JOINT_UNIQUE {
            return Err(NotApplicableReason::UnsupportedSybilModel {
                sybil_model: policy.sybil_model,
            });
        }
        // SPEC §8 "Accepted deployment": fail closed without one.
        let Some(deployment) = &self.config.accepted_deployment else {
            return Err(NotApplicableReason::NoAcceptedDeployment);
        };
        // SPEC §8 rule 5: a listed entry that violates SPEC §6.1 is not from the reference
        // registry, so the deployment is not accepted either.
        let mut mismatches = deployment.mismatches(policy);
        mismatches.extend(self.registry_entry_mismatches(policy));
        if !mismatches.is_empty() {
            return Err(NotApplicableReason::UnacceptedDeployment { mismatches });
        }
        Ok(policy)
    }

    /// The listed registry entries (each once, in policy order) whose status shows a violation
    /// of SPEC §6.1 ([`IssuerEntryStatus::violation`](crate::IssuerEntryStatus::violation)). A
    /// status naming another entry than the one asked for is disregarded.
    fn registry_entry_mismatches(&self, policy: &PersonhoodPolicy) -> Vec<DeploymentMismatch> {
        let mut seen = BTreeSet::new();
        policy
            .issuers
            .iter()
            .filter(|issuer| seen.insert(**issuer))
            .filter_map(|issuer| {
                let status = self
                    .ledger
                    .issuer_entry(issuer)
                    .filter(|s| &s.issuer() == issuer)?;
                Some(DeploymentMismatch::RegistryEntry {
                    issuer: *issuer,
                    violation: status.violation()?,
                })
            })
            .collect()
    }

    fn personhood(
        &self,
        def_tx: &ChainTx,
        def: &SurveyDefinition,
        counted: &[Candidate<'i, 'a>],
        rep: &mut SurveyReport,
    ) -> PersonhoodReport {
        let mut pr = PersonhoodReport {
            status: PersonhoodStatus::NotApplicable,
            reason: None,
            status_detail: None,
            accepted_deployment: self.config.accepted_deployment,
            policy: def.personhood_policy().cloned(),
            attestations_seen: 0,
            attestations_accepted: 0,
            persons: 0,
            eligible_keys: vec![],
            counted_responses: 0,
            per_issuer: vec![],
            sealed: def.is_sealed(),
            questions: vec![],
            attestation_audit: vec![],
            warnings: vec![],
        };
        let policy = match self.applicable_policy(def) {
            Ok(p) => p,
            Err(reason) => {
                pr.status_detail = Some(format!(
                    "personhood not applicable: {reason}; no personhood tally is shown"
                ));
                pr.reason = Some(reason);
                return pr;
            }
        };
        pr.status = PersonhoodStatus::Applied;
        let issuers: BTreeSet<IssuerRef> = policy.issuers.iter().copied().collect();

        // SPEC §8.2: attestations naming this survey, in chain order (slot, tx_index, entry_index).
        let mut all: Vec<(&ChainTx, &AttestationRecord)> = Vec::new();
        for tx in &self.index.txs {
            let mut entries: Vec<&AttestationRecord> = tx
                .attestations
                .iter()
                .filter(|a| a.survey() == self.survey)
                .collect();
            entries.sort_by_key(|a| a.entry_index);
            all.extend(entries.into_iter().map(|a| (*tx, a)));
        }
        pr.attestations_seen = all.len() as u64;
        let mut audit: Vec<AttestationAudit> = Vec::new();
        let mut accepted: Vec<usize> = Vec::new();
        for (tx, a) in &all {
            let ignore = if !tx.valid {
                Some(AttestationIgnoreReason::TransactionInvalid)
            } else if tx.position() <= def_tx.position() {
                // Strictly after the definition, also inside its block (SPEC §8.2).
                Some(AttestationIgnoreReason::NotAfterDefinition)
            } else if a.verifier_script_hash != policy.script_hash {
                Some(AttestationIgnoreReason::WrongVerifier)
            } else if !issuers.contains(&a.issuer()) {
                Some(AttestationIgnoreReason::IssuerNotInPolicy)
            } else if tx.epoch > def.end_epoch {
                Some(AttestationIgnoreReason::AfterEndEpoch)
            } else if !is_canonical_field_element(&a.nullifier) {
                Some(AttestationIgnoreReason::NonCanonicalNullifier)
            } else {
                None
            };
            let status = match ignore {
                Some(reason) => AttestationStatus::Ignored { reason },
                None => {
                    accepted.push(audit.len());
                    AttestationStatus::Binding
                }
            };
            audit.push(AttestationAudit {
                tx: position(tx),
                entry_index: a.entry_index,
                nullifier: a.nullifier,
                voter_kh: a.voter_kh,
                issuer: a.issuer(),
                verifier_script_hash: a.verifier_script_hash,
                today: a.today,
                status,
            });
        }
        pr.attestations_accepted = accepted.len() as u64;

        // SPEC §8.3: the latest accepted attestation per nullifier binds its voter.
        let mut latest: BTreeMap<Hash32, usize> = BTreeMap::new();
        for &i in &accepted {
            latest.insert(audit[i].nullifier, i);
        }
        for &i in &accepted {
            let w = latest[&audit[i].nullifier];
            if w != i {
                let (by_tx, by_entry) = (audit[w].tx.tx_hash, audit[w].entry_index);
                audit[i].status = AttestationStatus::Superseded { by_tx, by_entry };
            }
        }
        pr.persons = latest.len() as u64;
        // Eligible keys: kh -> (nullifiers, index of the latest binding attestation).
        let mut eligible: BTreeMap<Hash28, (Vec<Hash32>, usize)> = BTreeMap::new();
        for (n, &i) in &latest {
            let e = eligible.entry(audit[i].voter_kh).or_insert((vec![], i));
            e.0.push(*n);
            if i > e.1 {
                e.1 = i;
            }
        }
        let ever_attested: BTreeSet<Hash28> = accepted.iter().map(|&i| audit[i].voter_kh).collect();

        // SPEC §8.4: counted Keyholder responses with an eligible key.
        let mut counted_ids: BTreeMap<Hash28, ResponseId> = BTreeMap::new();
        let mut person_resps: Vec<&SurveyResponse> = Vec::new();
        for c in counted.iter().filter(|c| c.resp.role == Role::Keyholder) {
            let verdict = match c.resp.credential {
                Credential::Script(_) => PersonhoodVerdict::ScriptCredential,
                Credential::Key(kh) => match eligible.get(&kh) {
                    Some((nullifiers, w)) => {
                        counted_ids.insert(kh, c.rec.id());
                        person_resps.push(c.resp);
                        PersonhoodVerdict::Counted {
                            nullifiers: nullifiers.clone(),
                            issuer: audit[*w].issuer,
                        }
                    }
                    None if ever_attested.contains(&kh) => PersonhoodVerdict::AttestationSuperseded,
                    None => PersonhoodVerdict::NotAttested,
                },
            };
            if let Some(e) = rep.audit.iter_mut().find(|e| e.id == c.rec.id()) {
                e.personhood = Some(verdict);
            }
        }
        pr.counted_responses = person_resps.len() as u64;
        pr.eligible_keys = eligible
            .iter()
            .map(|(kh, (nullifiers, w))| EligibleKey {
                voter_kh: *kh,
                nullifiers: nullifiers.clone(),
                issuer: audit[*w].issuer,
                counted_response: counted_ids.get(kh).copied(),
            })
            .collect();

        // Per-issuer breakdown (a key bound under several issuers is attributed to the issuer of
        // its latest binding attestation), with each entry's authorization (SPEC §8.5), which
        // never affects counting.
        for issuer in &policy.issuers {
            if pr.per_issuer.iter().any(|b| &b.issuer == issuer) {
                continue;
            }
            let status = self
                .ledger
                .issuer_entry(issuer)
                .filter(|s| &s.issuer() == issuer);
            let authorization = match status.and_then(|s| s.authorized) {
                Some(true) => EntryAuthorization::Authorized,
                Some(false) => EntryAuthorization::Unauthorized,
                None => EntryAuthorization::Unknown,
            };
            match authorization {
                EntryAuthorization::Authorized => {}
                EntryAuthorization::Unauthorized => pr.warnings.push(format!(
                    "issuer entry {issuer} is unauthorized: its datum's info holds no valid authorization signature by its issuer key (SPEC §3.1). Its attestations still count, because the registry enforces prf_base = H(ipk) (SPEC §6.1), but the issuer does not vouch for its admin, who can close the entry and so stop new attestations under it. Survey creators SHOULD list only authorized entries (SPEC §8)."
                )),
                EntryAuthorization::Unknown => pr.warnings.push(format!(
                    "the authorization of issuer entry {issuer} is unknown: the data source did not check its info signature (SPEC §3.1). Its attestations count as for any listed entry."
                )),
            }
            // An entry with ipk_x = 0 or another known violation of SPEC §6.1 never gets here:
            // it made the deployment unaccepted (applicable_policy).
            pr.per_issuer.push(IssuerBreakdown {
                issuer: *issuer,
                authorization,
                ipk_x: status.map(|s| s.ipk_x),
                datum_check: status.and_then(|s| s.datum_check),
                attestations: accepted
                    .iter()
                    .filter(|&&i| &audit[i].issuer == issuer)
                    .count() as u64,
                persons: latest
                    .values()
                    .filter(|&&i| &audit[i].issuer == issuer)
                    .count() as u64,
                eligible_keys: pr
                    .eligible_keys
                    .iter()
                    .filter(|k| &k.issuer == issuer)
                    .count() as u64,
                counted_responses: pr
                    .eligible_keys
                    .iter()
                    .filter(|k| &k.issuer == issuer && k.counted_response.is_some())
                    .count() as u64,
            });
        }
        if !def.is_sealed() {
            pr.questions = tally_questions(def, &person_resps);
        }
        pr.attestation_audit = audit;
        pr.status_detail = Some(
            "SPEC §8 eligibility rule, downstream of CIP-179: at most one counted Keyholder response per attested key and one key per nullifier. A nullifier stands for one PRF key; under sybil_model 0 the accepted issuers jointly certify at most one PRF key per person (renewals re-certify the same P_U), so it stands for one person. Not a result produced or sanctioned by CIP-179."
                .into(),
        );
        pr
    }
}
