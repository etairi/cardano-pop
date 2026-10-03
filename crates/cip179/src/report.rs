//! The tally output: [`SurveyReport`] (serde, stable field names) with
//! [`SurveyReport::render_markdown`] and [`SurveyReport::render_html`] (see [`crate::render`]).
//!
//! The report follows CIP-179 "Tool Output Requirements": per-role participation tallies with
//! per-question abstain counts as primary output, and an audit list with role, credential,
//! counted/excluded status and exclusion reason. The personhood section is the downstream
//! eligibility rule of SPEC §8; the report says so and discloses its policy (CIP-179: "downstream
//! weighting MUST disclose its policy and snapshot basis").

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::chain::{AcceptedDeployment, EntryDatumCheck, GovActionId, Membership};
use crate::metadatum::Metadatum;
use crate::model::{
    ContentAnchor, Credential, Hash28, Hash32, IssuerRef, PersonhoodPolicy, Role, SubmissionMode,
    SurveyRef,
};
use crate::proof::{ProofFailure, ProofMethod};
use crate::validate::Problem;

/// Version of the report schema. Version 2 (SPEC v1.1 §8) added to the personhood section the
/// `reason`, `accepted_deployment` and `warnings` fields, the per-issuer `authorization` and
/// `ipk_x`, and the attestation ignore reason `not_after_definition`. Version 3 (SPEC v1.2 §8
/// rule 5) added the deployment mismatch `registry_entry` (a listed registry entry violates SPEC
/// §6.1) and the per-issuer `datum_check`, and dropped the warning for an entry with
/// `ipk_x = 0`, which now makes the deployment unaccepted.
pub const REPORT_VERSION: u32 = 3;

/// Overall state of a survey.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurveyStatus {
    /// No definition at the survey reference in any valid transaction.
    NotFound,
    /// A definition item exists at the reference but does not decode.
    Malformed,
    /// The definition violates a MUST rule (see `definition_problems`); nothing is tallied.
    Untalliable,
    /// An owner-proven cancellation took effect; responses MUST NOT be tallied.
    Cancelled,
    /// Talliable, but `end_epoch` has not passed (or the current epoch is unknown).
    Provisional,
    /// Talliable and closed: the current epoch is past `end_epoch`.
    Final,
}

impl SurveyStatus {
    /// Are responses tallied in this state?
    pub fn is_talliable(self) -> bool {
        matches!(self, SurveyStatus::Provisional | SurveyStatus::Final)
    }
}

/// Where a transaction sits in the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxPosition {
    /// Transaction id.
    pub tx_hash: Hash32,
    /// Slot.
    pub slot: u64,
    /// Block height.
    pub block_height: u64,
    /// Index in block.
    pub tx_index: u32,
    /// Epoch.
    pub epoch: u64,
}

/// Rendering-oriented summary of a question.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionSummary {
    /// Question index.
    pub index: u64,
    /// Type name (`single-choice`, …).
    pub kind: String,
    /// Prompt (joined chunks).
    pub prompt: String,
    /// `required` flag.
    pub required: bool,
    /// Inline option labels, if any.
    pub options: Option<Vec<String>>,
    /// Number of options, for option-bearing questions.
    pub option_count: Option<u64>,
    /// Type-specific constraints in words.
    pub constraints: String,
}

/// Summary of the survey definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefinitionSummary {
    /// Title (joined chunks).
    pub title: String,
    /// Description (joined chunks).
    pub description: String,
    /// Owner credential.
    pub owner: Credential,
    /// `end_epoch`.
    pub end_epoch: u64,
    /// Eligible roles.
    pub eligible_roles: Vec<Role>,
    /// Submission mode.
    pub submission_mode: SubmissionMode,
    /// External presentation anchor (external-content mode).
    pub content_anchor: Option<ContentAnchor>,
    /// Questions.
    pub questions: Vec<QuestionSummary>,
    /// Key 9 policy, if well-formed.
    pub personhood_policy: Option<PersonhoodPolicy>,
    /// Decoding error of a malformed key 9.
    pub personhood_policy_error: Option<String>,
}

/// One cancellation record naming the survey.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancellationEntry {
    /// Cancelling transaction.
    pub tx: TxPosition,
    /// Position in the cancellations array.
    pub item_index: u32,
    /// Did it take effect?
    pub effective: bool,
    /// Why not, if it did not.
    pub reason: Option<String>,
}

/// Cancellation state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancellationReport {
    /// The earliest effective cancellation, if any.
    pub effective: Option<CancellationEntry>,
    /// Every cancellation record naming the survey.
    pub claims: Vec<CancellationEntry>,
}

/// One governance action claiming to link the survey.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkageEntry {
    /// The action.
    pub action_id: GovActionId,
    /// Its expiry epoch.
    pub expiry_epoch: u64,
    /// Attached (epoch-aligned)?
    pub accepted: bool,
    /// Why not, if not.
    pub reason: Option<String>,
}

/// Count of one option.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptionCount {
    /// Option index.
    pub index: u64,
    /// Inline label, if any.
    pub label: Option<String>,
    /// Count.
    pub count: u64,
}

/// A distinct full ranking ballot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankingBallot {
    /// Option indices, most preferred first.
    pub ranking: Vec<u64>,
    /// Number of responses with exactly this ballot.
    pub count: u64,
}

/// Count of one numeric value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueCount {
    /// The value (decimal string).
    #[serde(with = "crate::serde_util::i128_string")]
    pub value: i128,
    /// Count.
    pub count: u64,
}

/// Points of one option.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OptionPoints {
    /// Option index.
    pub index: u64,
    /// Inline label, if any.
    pub label: Option<String>,
    /// Sum of points (decimal string).
    #[serde(with = "crate::serde_util::u128_string")]
    pub total: u128,
    /// Responses that listed the option explicitly.
    pub allocators: u64,
    /// `total / answered` (unlisted options receive 0 from an answering responder).
    pub mean: Option<f64>,
}

/// Ratings of one option.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OptionRating {
    /// Option index.
    pub index: u64,
    /// Inline label, if any.
    pub label: Option<String>,
    /// Responses that rated the option.
    pub raters: u64,
    /// Sum of ratings (decimal string).
    #[serde(with = "crate::serde_util::i128_string")]
    pub sum: i128,
    /// `sum / raters`.
    pub mean: Option<f64>,
}

/// A distinct custom answer value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomValue {
    /// The value (cardano-cli detailed-schema JSON). A value nested more than about 60 levels
    /// deep is written fine but exceeds `serde_json`'s default recursion limit when the report
    /// is read back (see [`crate::json`]).
    pub value: Metadatum,
    /// Count.
    pub count: u64,
}

/// Aggregate of one question.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum QuestionResult {
    /// Single-choice: responses per option.
    SingleChoice {
        /// Per option.
        options: Vec<OptionCount>,
        /// Only answered options are listed (too many options to list densely).
        sparse: bool,
    },
    /// Multi-select: selections per option.
    MultiSelect {
        /// Per option.
        options: Vec<OptionCount>,
        /// Present, empty answers ("none selected"), distinct from abstain.
        none_selected: u64,
        /// Sparse listing.
        sparse: bool,
    },
    /// Ranking: first preferences and full ballots.
    Ranking {
        /// First preferences per option.
        first_preferences: Vec<OptionCount>,
        /// Distinct ballots, most frequent first.
        ballots: Vec<RankingBallot>,
        /// Sparse listing of first preferences.
        sparse: bool,
    },
    /// Numeric range: distribution statistics.
    Numeric {
        /// Minimum answer.
        #[serde(with = "crate::serde_util::opt_i128_string")]
        min: Option<i128>,
        /// Maximum answer.
        #[serde(with = "crate::serde_util::opt_i128_string")]
        max: Option<i128>,
        /// Sum of answers.
        #[serde(with = "crate::serde_util::i128_string")]
        sum: i128,
        /// Mean (display precision).
        mean: Option<f64>,
        /// Exact median (decimal string, `.5` for an even count with an odd middle sum).
        median: Option<String>,
        /// Histogram, values ascending.
        values: Vec<ValueCount>,
    },
    /// Points allocation: totals per option.
    Points {
        /// Budget.
        budget: u64,
        /// Per option.
        options: Vec<OptionPoints>,
        /// Sparse listing.
        sparse: bool,
    },
    /// Rating: sums and means per option.
    Rating {
        /// Per option.
        options: Vec<OptionRating>,
        /// Sparse listing.
        sparse: bool,
    },
    /// Custom: distinct values (interpretation is the method schema's).
    Custom {
        /// Distinct values, most frequent first.
        values: Vec<CustomValue>,
    },
}

/// Tally of one question.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QuestionTally {
    /// Question index.
    pub index: u64,
    /// Type name.
    pub kind: String,
    /// Prompt.
    pub prompt: String,
    /// Counted responses that answered it.
    pub answered: u64,
    /// Counted responses that omitted it (abstain).
    pub abstained: u64,
    /// Aggregate.
    pub result: QuestionResult,
}

/// Tally of one role.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RoleTally {
    /// Role.
    pub role: Role,
    /// Counted responses (after validation and latest-wins deduplication).
    pub counted: u64,
    /// Sealed survey: per-question results unavailable.
    pub sealed: bool,
    /// Per question (empty when sealed).
    pub questions: Vec<QuestionTally>,
}

/// Identity of a response record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ResponseId {
    /// Transaction.
    pub tx_hash: Hash32,
    /// Position in the responses array.
    pub response_index: u32,
}

impl fmt::Display for ResponseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.tx_hash, self.response_index)
    }
}

/// Validation phase of CIP-179 "Validation phases".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationPhase {
    /// Phase 1: at inclusion.
    Inclusion,
    /// Phase 2: at the `end_epoch` snapshot.
    Snapshot,
}

/// Why a response is not counted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum ExclusionReason {
    /// The item does not decode.
    Malformed {
        /// Decoding error.
        error: String,
    },
    /// The survey reference resolves to no definition.
    SurveyNotFound,
    /// The survey is malformed or violates a MUST rule.
    SurveyNotTalliable,
    /// The survey was cancelled.
    SurveyCancelled,
    /// `survey_ref` names the response's own transaction ("MUST NOT").
    OwnTransaction,
    /// In a block before the one that published the definition (window rule).
    BeforeSurvey {
        /// Slot of the definition.
        definition_slot: u64,
    },
    /// `response_epoch > end_epoch`.
    AfterEndEpoch {
        /// Response epoch.
        epoch: u64,
        /// `end_epoch`.
        end_epoch: u64,
    },
    /// Fails validation against the definition.
    Invalid {
        /// The problems (errors first).
        problems: Vec<Problem>,
    },
    /// Neither mechanism A nor B proves the credential.
    CredentialUnproven {
        /// Mechanism-A failure.
        failure: ProofFailure,
    },
    /// Role membership not validated against ledger state.
    RoleNotValidated {
        /// Phase.
        phase: ValidationPhase,
        /// Epoch asked.
        epoch: u64,
        /// Answer.
        membership: Membership,
    },
    /// Replaced by a later valid response of the same (survey, role, credential).
    Superseded {
        /// The response that wins.
        by: ResponseId,
    },
}

impl ExclusionReason {
    /// Stable code (same as the serde tag).
    pub fn code(&self) -> &'static str {
        match self {
            ExclusionReason::Malformed { .. } => "malformed",
            ExclusionReason::SurveyNotFound => "survey_not_found",
            ExclusionReason::SurveyNotTalliable => "survey_not_talliable",
            ExclusionReason::SurveyCancelled => "survey_cancelled",
            ExclusionReason::OwnTransaction => "own_transaction",
            ExclusionReason::BeforeSurvey { .. } => "before_survey",
            ExclusionReason::AfterEndEpoch { .. } => "after_end_epoch",
            ExclusionReason::Invalid { .. } => "invalid",
            ExclusionReason::CredentialUnproven { .. } => "credential_unproven",
            ExclusionReason::RoleNotValidated { .. } => "role_not_validated",
            ExclusionReason::Superseded { .. } => "superseded",
        }
    }
}

impl fmt::Display for ExclusionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExclusionReason::Malformed { error } => write!(f, "malformed: {error}"),
            ExclusionReason::SurveyNotFound => write!(f, "survey not found"),
            ExclusionReason::SurveyNotTalliable => write!(f, "survey not talliable"),
            ExclusionReason::SurveyCancelled => write!(f, "survey cancelled"),
            ExclusionReason::OwnTransaction => {
                write!(f, "survey_ref names the response's own transaction")
            }
            ExclusionReason::BeforeSurvey { definition_slot } => {
                write!(
                    f,
                    "in a block before the definition (slot {definition_slot})"
                )
            }
            ExclusionReason::AfterEndEpoch { epoch, end_epoch } => {
                write!(f, "epoch {epoch} > end_epoch {end_epoch}")
            }
            ExclusionReason::Invalid { problems } => {
                let msgs: Vec<String> = problems.iter().map(|p| p.to_string()).collect();
                write!(f, "invalid: {}", msgs.join("; "))
            }
            ExclusionReason::CredentialUnproven { failure } => {
                write!(f, "credential unproven: {failure}")
            }
            ExclusionReason::RoleNotValidated {
                phase,
                epoch,
                membership,
            } => {
                let phase = match phase {
                    ValidationPhase::Inclusion => "inclusion",
                    ValidationPhase::Snapshot => "snapshot",
                };
                let m = match membership {
                    Membership::Member => "member",
                    Membership::NotMember => "not a member",
                    Membership::Unknown => "unknown",
                };
                write!(f, "role not validated at {phase} (epoch {epoch}): {m}")
            }
            ExclusionReason::Superseded { by } => write!(f, "superseded by {by}"),
        }
    }
}

/// Personhood verdict of a Keyholder response counted under CIP-179 (SPEC §8.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum PersonhoodVerdict {
    /// Counted: `[0, kh]` with `kh` an eligible key.
    Counted {
        /// Nullifiers whose latest attestation binds `kh`.
        nullifiers: Vec<Hash32>,
        /// Issuer of the latest of those attestations.
        issuer: IssuerRef,
    },
    /// No accepted attestation names the key.
    NotAttested,
    /// Accepted attestations named the key, but each such nullifier later bound another key.
    AttestationSuperseded,
    /// A script credential; personhood counts only `[0, kh]`.
    ScriptCredential,
}

impl fmt::Display for PersonhoodVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PersonhoodVerdict::Counted { nullifiers, .. } => {
                write!(f, "counted ({} nullifier(s))", nullifiers.len())
            }
            PersonhoodVerdict::NotAttested => write!(f, "not attested"),
            PersonhoodVerdict::AttestationSuperseded => write!(f, "attestation superseded"),
            PersonhoodVerdict::ScriptCredential => write!(f, "script credential"),
        }
    }
}

/// One response record naming the survey.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Response identity.
    pub id: ResponseId,
    /// Slot.
    pub slot: u64,
    /// Index in block.
    pub tx_index: u32,
    /// Epoch.
    pub epoch: u64,
    /// Claimed role (absent if malformed).
    pub role: Option<Role>,
    /// Claimed credential (absent if malformed).
    pub credential: Option<Credential>,
    /// Counted in the CIP-179 tally?
    pub counted: bool,
    /// Exclusion reason, if not counted.
    pub reason: Option<ExclusionReason>,
    /// How the credential was proven, if it was.
    pub proof: Option<ProofMethod>,
    /// Personhood verdict (counted Keyholder responses of a survey with an applicable key 9).
    pub personhood: Option<PersonhoodVerdict>,
    /// Findings that never affect counting: wire-encoding conformance
    /// ([`crate::validate::check_record_encoding`]) and warning-severity validation problems.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<Problem>,
}

/// Why an attestation does not count (SPEC §8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationIgnoreReason {
    /// The transaction has `is_valid = false`.
    TransactionInvalid,
    /// The transaction does not come after the survey's definition in chain order
    /// `(slot, tx_index)`: an earlier block, earlier in the definition's block, or the defining
    /// transaction itself.
    NotAfterDefinition,
    /// Withdrawal from a script other than the policy's `script_hash`.
    WrongVerifier,
    /// `(registry_policy, issuer)` not in the policy's issuers.
    IssuerNotInPolicy,
    /// Transaction epoch after `end_epoch`.
    AfterEndEpoch,
    /// Nullifier `≥ q` (cannot come from a valid `pop_attest` transaction; data-source check).
    NonCanonicalNullifier,
}

impl fmt::Display for AttestationIgnoreReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            AttestationIgnoreReason::TransactionInvalid => "transaction is_valid = false",
            AttestationIgnoreReason::NotAfterDefinition => {
                "transaction is not after the survey definition in chain order"
            }
            AttestationIgnoreReason::WrongVerifier => {
                "verifier script hash differs from the policy's"
            }
            AttestationIgnoreReason::IssuerNotInPolicy => "issuer not accepted by the policy",
            AttestationIgnoreReason::AfterEndEpoch => "transaction epoch after end_epoch",
            AttestationIgnoreReason::NonCanonicalNullifier => {
                "nullifier is not a canonical field element"
            }
        };
        write!(f, "{s}")
    }
}

/// Fate of one attestation naming the survey.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AttestationStatus {
    /// Latest accepted attestation of its nullifier: binds `voter_kh`.
    Binding,
    /// Accepted, but a later attestation of the same nullifier binds instead.
    Superseded {
        /// Transaction of the later attestation.
        by_tx: Hash32,
        /// Its entry index.
        by_entry: u32,
    },
    /// Not an attestation under SPEC §8.2.
    Ignored {
        /// Why.
        reason: AttestationIgnoreReason,
    },
}

/// One `Attestation` entry naming the survey.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationAudit {
    /// Carrying transaction.
    pub tx: TxPosition,
    /// Entry index in the redeemer list.
    pub entry_index: u32,
    /// Nullifier (`BE32`).
    pub nullifier: Hash32,
    /// Attested key.
    pub voter_kh: Hash28,
    /// Issuer.
    pub issuer: IssuerRef,
    /// Verifier script hash.
    pub verifier_script_hash: Hash28,
    /// Day number.
    pub today: u32,
    /// Outcome.
    pub status: AttestationStatus,
}

/// An eligible key (SPEC §8.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibleKey {
    /// The key hash.
    pub voter_kh: Hash28,
    /// Nullifiers whose latest attestation binds it.
    pub nullifiers: Vec<Hash32>,
    /// Issuer of the latest of those attestations.
    pub issuer: IssuerRef,
    /// The counted Keyholder response of this key, if any.
    pub counted_response: Option<ResponseId>,
}

/// Authorization of a registry entry by its issuer key (SPEC §3.1, §8 rule 5), as established
/// by the data source ([`crate::IssuerEntryStatus`]). It is reported, never used for counting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryAuthorization {
    /// The datum's `info` holds a valid authorization signature by the entry's `ipk`.
    Authorized,
    /// Checked, and it does not.
    Unauthorized,
    /// Not checked, or no status was supplied for the entry.
    Unknown,
}

impl fmt::Display for EntryAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EntryAuthorization::Authorized => "authorized",
            EntryAuthorization::Unauthorized => "unauthorized",
            EntryAuthorization::Unknown => "unknown",
        })
    }
}

/// Per-issuer figures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerBreakdown {
    /// Issuer.
    pub issuer: IssuerRef,
    /// Authorization of the entry by its issuer key (SPEC §8 rule 5).
    pub authorization: EntryAuthorization,
    /// `BE32(ipk_x)` of the entry, when the data source supplied a status.
    pub ipk_x: Option<Hash32>,
    /// The data source's check of the entry's datum against SPEC §6.1 (SPEC §8 rule 5), when it
    /// made one. In a report where personhood was applied it can only be
    /// [`EntryDatumCheck::Passes`]: a violation makes the deployment unaccepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datum_check: Option<EntryDatumCheck>,
    /// Accepted attestations under this issuer.
    pub attestations: u64,
    /// Nullifiers whose binding attestation is under this issuer.
    pub persons: u64,
    /// Eligible keys attributed to this issuer.
    pub eligible_keys: u64,
    /// Counted personhood responses attributed to this issuer.
    pub counted_responses: u64,
}

/// Whether the SPEC §8 rule ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonhoodStatus {
    /// The rule ran.
    Applied,
    /// The rule could not run (see `reason` and `status_detail`).
    NotApplicable,
}

/// One way a key-9 policy differs from the accepted deployment (SPEC §8; see
/// [`AcceptedDeployment::mismatches`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "item", rename_all = "snake_case")]
pub enum DeploymentMismatch {
    /// The policy's `script_hash` is not the accepted verifier.
    VerifierScriptHash {
        /// The accepted verifier's script hash.
        expected: Hash28,
        /// The policy's.
        found: Hash28,
    },
    /// The policy's `circuit_id` is not the accepted verifying key's.
    CircuitId {
        /// The accepted `circuit_id`.
        expected: Hash32,
        /// The policy's.
        found: Hash32,
    },
    /// An `issuer_ref` names a registry policy other than the accepted one.
    RegistryPolicy {
        /// The accepted registry policy id `R`.
        expected: Hash28,
        /// The offending `issuer_ref`.
        issuer: IssuerRef,
    },
    /// A listed registry entry is known to violate the `Register` rules of SPEC §6.1, so the
    /// registry holding it is not the reference one (SPEC §8 rule 5;
    /// [`crate::IssuerEntryStatus::violation`]).
    RegistryEntry {
        /// The entry.
        issuer: IssuerRef,
        /// The violated rule.
        violation: EntryViolation,
    },
}

/// The SPEC §6.1 rule a listed registry entry violates ([`DeploymentMismatch::RegistryEntry`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryViolation {
    /// The data source found an integer of the datum outside `[0, q)`, or an `admin` that is not
    /// 28 bytes.
    OutOfRange,
    /// The data source found that `(ipk_x, ipk_y)` is not a point of Jubjub.
    IpkOffCurve,
    /// The data source found `ipk` of small order (`[8]·ipk = O`).
    IpkSmallOrder,
    /// The data source found `prf_base ≠ H(ipk)`.
    PrfBaseNotHIpk,
    /// The entry's `ipk_x` is 0 (no data-source verdict needed): on the curve that is the
    /// identity or `(0, −1)`, both of small order; off the curve it violates the curve rule.
    IpkXZero,
}

impl fmt::Display for EntryViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EntryViolation::OutOfRange => {
                "a datum integer is outside [0, q) or admin is not 28 bytes"
            }
            EntryViolation::IpkOffCurve => "ipk is not a point of Jubjub",
            EntryViolation::IpkSmallOrder => "ipk is of small order",
            EntryViolation::PrfBaseNotHIpk => "prf_base is not H(ipk)",
            EntryViolation::IpkXZero => {
                "ipk_x = 0 (the identity or (0, -1), both of small order, unless ipk is off the curve)"
            }
        })
    }
}

impl fmt::Display for DeploymentMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeploymentMismatch::VerifierScriptHash { expected, found } => write!(
                f,
                "verifier script hash {found} is not the accepted verifier {expected}"
            ),
            DeploymentMismatch::CircuitId { expected, found } => write!(
                f,
                "circuit_id {found} is not the accepted verifying key's {expected}"
            ),
            DeploymentMismatch::RegistryPolicy { expected, issuer } => write!(
                f,
                "issuer {issuer} is not under the accepted registry policy {expected}"
            ),
            DeploymentMismatch::RegistryEntry { issuer, violation } => {
                write!(f, "registry entry {issuer} violates SPEC §6.1: {violation}")
            }
        }
    }
}

/// Why the SPEC §8 rule did not run for a survey with key 9. Checked in this order; the first
/// that applies is reported.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum NotApplicableReason {
    /// Key 9 does not match the SPEC §7 CDDL.
    PolicyMalformed {
        /// Decoding error.
        error: String,
    },
    /// `eligible_roles` lacks Keyholder (4), so key 9 is not meaningful (SPEC §7).
    KeyholderNotEligible,
    /// A `sybil_model` other than 0, the only one SPEC §7 defines.
    UnsupportedSybilModel {
        /// The policy's sybil model.
        sybil_model: u64,
    },
    /// The tally was run without an [`AcceptedDeployment`] (fail closed).
    NoAcceptedDeployment,
    /// The policy does not name the accepted deployment, or a listed registry entry violates
    /// SPEC §6.1 (SPEC §8, rule 5).
    UnacceptedDeployment {
        /// Every difference, in [`AcceptedDeployment::mismatches`] order.
        mismatches: Vec<DeploymentMismatch>,
    },
}

impl NotApplicableReason {
    /// Stable code (same as the serde tag).
    pub fn code(&self) -> &'static str {
        match self {
            NotApplicableReason::PolicyMalformed { .. } => "policy_malformed",
            NotApplicableReason::KeyholderNotEligible => "keyholder_not_eligible",
            NotApplicableReason::UnsupportedSybilModel { .. } => "unsupported_sybil_model",
            NotApplicableReason::NoAcceptedDeployment => "no_accepted_deployment",
            NotApplicableReason::UnacceptedDeployment { .. } => "unaccepted_deployment",
        }
    }
}

impl fmt::Display for NotApplicableReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NotApplicableReason::PolicyMalformed { error } => {
                write!(f, "key 9 is malformed ({error})")
            }
            NotApplicableReason::KeyholderNotEligible => write!(
                f,
                "key 9 is meaningful only if eligible_roles contains 4 (Keyholder) (SPEC §7)"
            ),
            NotApplicableReason::UnsupportedSybilModel { sybil_model } => write!(
                f,
                "sybil_model {sybil_model} is not defined by SPEC §7 (only 0)"
            ),
            NotApplicableReason::NoAcceptedDeployment => {
                write!(f, "no accepted deployment configured")
            }
            NotApplicableReason::UnacceptedDeployment { mismatches } => {
                // Which items differ; the values are in `mismatches`.
                let count =
                    |p: fn(&DeploymentMismatch) -> bool| mismatches.iter().filter(|m| p(m)).count();
                let mut items = Vec::new();
                if count(|m| matches!(m, DeploymentMismatch::VerifierScriptHash { .. })) > 0 {
                    items.push("verifier script hash".to_string());
                }
                if count(|m| matches!(m, DeploymentMismatch::CircuitId { .. })) > 0 {
                    items.push("circuit_id".to_string());
                }
                let foreign = count(|m| matches!(m, DeploymentMismatch::RegistryPolicy { .. }));
                if foreign > 0 {
                    items.push(format!("registry policy of {foreign} issuer_ref(s)"));
                }
                f.write_str("unaccepted deployment")?;
                if !items.is_empty() {
                    write!(f, " (differs in: {})", items.join(", "))?;
                }
                match count(|m| matches!(m, DeploymentMismatch::RegistryEntry { .. })) {
                    0 => Ok(()),
                    1 => f.write_str(": registry entry violates SPEC §6.1"),
                    n => write!(f, ": {n} registry entries violate SPEC §6.1"),
                }
            }
        }
    }
}

/// The personhood tally of SPEC §8.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PersonhoodReport {
    /// Applied or not.
    pub status: PersonhoodStatus,
    /// Why not, when not applicable.
    pub reason: Option<NotApplicableReason>,
    /// The reason in words ("personhood not applicable: …"), or the rule's caveats.
    pub status_detail: Option<String>,
    /// The deployment the tally was configured with (disclosed whether or not it matched).
    pub accepted_deployment: Option<AcceptedDeployment>,
    /// The policy (key 9), if well-formed.
    pub policy: Option<PersonhoodPolicy>,
    /// Attestation entries naming the survey (any verifier, issuer or validity).
    pub attestations_seen: u64,
    /// Entries passing SPEC §8.2.
    pub attestations_accepted: u64,
    /// Distinct nullifiers with an accepted attestation (persons, under sybil model 0).
    pub persons: u64,
    /// Eligible keys (SPEC §8.3).
    pub eligible_keys: Vec<EligibleKey>,
    /// Keyholder responses counted under the rule (at most one per eligible key).
    pub counted_responses: u64,
    /// Per-issuer breakdown.
    pub per_issuer: Vec<IssuerBreakdown>,
    /// Sealed survey: per-question results unavailable.
    pub sealed: bool,
    /// Results over the counted responses.
    pub questions: Vec<QuestionTally>,
    /// Every attestation entry naming the survey.
    pub attestation_audit: Vec<AttestationAudit>,
    /// Findings that never affect counting: listed issuer entries that are unauthorized, or
    /// whose authorization is unknown (SPEC §8 rule 5). (A listed entry that violates SPEC §6.1
    /// is no warning: it makes the deployment unaccepted.)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// A transaction the tally ignored, with the reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoredTx {
    /// The transaction.
    pub tx: TxPosition,
    /// Why.
    pub reason: String,
}

/// Report of one survey.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SurveyReport {
    /// [`REPORT_VERSION`].
    pub report_version: u32,
    /// CIP-179 `spec_version` implemented (5).
    pub cip179_spec_version: u64,
    /// The survey.
    pub survey: SurveyRef,
    /// Caller label.
    pub label: Option<String>,
    /// Caller timestamp.
    pub generated_at: Option<String>,
    /// Current epoch as given.
    pub current_epoch: Option<u64>,
    /// Status.
    pub status: SurveyStatus,
    /// Detail of the status (decoding error, cancellation, …).
    pub status_detail: Option<String>,
    /// Definition summary.
    pub definition: Option<DefinitionSummary>,
    /// Defining transaction.
    pub definition_tx: Option<TxPosition>,
    /// Definition problems (validation, owner proof, epoch rule).
    pub definition_problems: Vec<Problem>,
    /// Epoch at which role membership was re-verified (phase 2).
    pub snapshot_epoch: Option<u64>,
    /// Cancellation.
    pub cancellation: CancellationReport,
    /// Governance linkage.
    pub linkage: Vec<LinkageEntry>,
    /// Per-role tallies (CIP-179 v5).
    pub roles: Vec<RoleTally>,
    /// SPEC §8 personhood tally, when the definition carries key 9.
    pub personhood: Option<PersonhoodReport>,
    /// Number of excluded responses per reason code.
    pub exclusion_summary: BTreeMap<String, u64>,
    /// Excluded responses.
    pub excluded: Vec<AuditEntry>,
    /// Every response record naming the survey, in chain order.
    pub audit: Vec<AuditEntry>,
    /// Ignored transactions relevant to the survey.
    pub ignored_transactions: Vec<IgnoredTx>,
    /// Caveats.
    pub notes: Vec<String>,
    /// Counting rules applied.
    pub rules: Vec<String>,
}

impl SurveyReport {
    /// The report as pretty JSON.
    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).expect("report serialises")
    }

    /// The tally of `role`, if the role is eligible.
    pub fn role(&self, role: Role) -> Option<&RoleTally> {
        self.roles.iter().find(|r| r.role == role)
    }

    /// The audit entry of a response.
    pub fn audit_entry(&self, id: &ResponseId) -> Option<&AuditEntry> {
        self.audit.iter().find(|e| &e.id == id)
    }
}
