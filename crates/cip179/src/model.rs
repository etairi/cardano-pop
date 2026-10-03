//! Typed model of CIP-179 v5 payloads (`docs/references/CIP-0179-v5/README.md`, "CDDL Schema"),
//! plus the OPTIONAL survey-definition key 9 `personhood_policy` of SPEC §7.
//!
//! The model is lossless for well-formed payloads: chunk boundaries of `chunked_text` /
//! `chunked_bytes`, the inline-labels vs option-count form, the optional numeric `step` and
//! unknown map keys are kept, so decode → encode reproduces the original metadatum (for maps in
//! canonical key order). One normalisation is deliberate: an explicit trailing `required = 0`
//! flag decodes as `false` and is re-encoded by omission, which is the encoding CIP-179 asks
//! encoders to use. Conversions to and from [`crate::Metadatum`] live in [`crate::codec`];
//! semantic rules live in [`crate::validate`].

use std::fmt;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::metadatum::{Metadatum, MAX_BOUNDED_LEN};

/// `spec_version` defined by CIP-179 v5.
pub const SPEC_VERSION: u64 = 5;

// ---------------------------------------------------------------------------------------------
// Hashes
// ---------------------------------------------------------------------------------------------

/// A fixed-size byte string (hash, transaction id, …), shown and serialised as lowercase hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash<const N: usize>(pub [u8; N]);

/// 28-byte hash: `addr_keyhash`, `script_hash`, policy id.
pub type Hash28 = Hash<28>;
/// 32-byte hash: `tx_id`, `blake2b_256`, asset name of a registry NFT, nullifier (`BE32`).
pub type Hash32 = Hash<32>;

impl<const N: usize> Hash<N> {
    /// From a slice of exactly `N` bytes.
    pub fn from_slice(b: &[u8]) -> Option<Self> {
        <[u8; N]>::try_from(b).ok().map(Hash)
    }

    /// From `2N` hex digits (either case).
    pub fn from_hex(s: &str) -> Result<Self, String> {
        let b = hex::decode(s).map_err(|e| format!("invalid hex: {e}"))?;
        Self::from_slice(&b).ok_or_else(|| format!("expected {N} bytes, got {}", b.len()))
    }

    /// Lowercase hex.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> fmt::Debug for Hash<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl<const N: usize> fmt::Display for Hash<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl<const N: usize> Serialize for Hash<N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de, const N: usize> Deserialize<'de> for Hash<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Hash::from_hex(&s).map_err(D::Error::custom)
    }
}

// ---------------------------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------------------------

/// `survey_ref = [tx_id, uint .size 2]`: the defining transaction and the definition's position
/// in its payload array.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SurveyRef {
    /// Transaction carrying the definitions payload.
    pub tx_id: Hash32,
    /// Index into that payload's definitions array.
    pub index: u16,
}

impl fmt::Display for SurveyRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.tx_id, self.index)
    }
}

/// `credential = [0, addr_keyhash // 1, script_hash]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", content = "hash", rename_all = "snake_case")]
pub enum Credential {
    /// Tag 0: key hash.
    Key(Hash28),
    /// Tag 1: script hash (native or Plutus; the hash does not say which).
    Script(Hash28),
}

impl Credential {
    /// The 28-byte hash.
    pub fn hash(&self) -> &Hash28 {
        match self {
            Credential::Key(h) | Credential::Script(h) => h,
        }
    }

    /// CDDL tag (0 key, 1 script).
    pub fn tag(&self) -> u64 {
        match self {
            Credential::Key(_) => 0,
            Credential::Script(_) => 1,
        }
    }

    /// Is this a key credential?
    pub fn is_key(&self) -> bool {
        matches!(self, Credential::Key(_))
    }
}

impl fmt::Display for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Credential::Key(h) => write!(f, "key:{h}"),
            Credential::Script(h) => write!(f, "script:{h}"),
        }
    }
}

/// `role = 0 / 1 / 2 / 3 / 4` (CIP-179 "Eligible roles"). Persons respond as
/// [`Role::Keyholder`] (SPEC §7); there is no separate person role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// 0: registered DRep credential.
    #[serde(rename = "drep")]
    DRep,
    /// 1: cold credential of a registered pool operator.
    Spo,
    /// 2: hot credential of an active Constitutional Committee member.
    Cc,
    /// 3: stake credential with delegated stake.
    Stakeholder,
    /// 4: control of a payment/spending credential.
    Keyholder,
}

impl Role {
    /// All roles in tag order.
    pub const ALL: [Role; 5] = [
        Role::DRep,
        Role::Spo,
        Role::Cc,
        Role::Stakeholder,
        Role::Keyholder,
    ];

    /// The role with CDDL value `v`.
    pub fn from_u64(v: u64) -> Option<Role> {
        Role::ALL.get(usize::try_from(v).ok()?).copied()
    }

    /// CDDL value.
    pub fn as_u64(self) -> u64 {
        self as u64
    }

    /// Display name as in the CIP-179 README.
    pub fn name(self) -> &'static str {
        match self {
            Role::DRep => "DRep",
            Role::Spo => "SPO",
            Role::Cc => "CC",
            Role::Stakeholder => "Stakeholder",
            Role::Keyholder => "Keyholder",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.name(), self.as_u64())
    }
}

/// `chunked_text = bounded_text / [+ bounded_text]`, keeping the wire form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChunkedText {
    /// A single `bounded_text`.
    Single(String),
    /// A non-empty array of `bounded_text` chunks to concatenate (CIP-20 style).
    Chunks(Vec<String>),
}

impl ChunkedText {
    /// Encodes `s` as a single string when it fits in 64 UTF-8 bytes, otherwise as chunks of at
    /// most 64 bytes split on character boundaries.
    pub fn new(s: &str) -> Self {
        if s.len() <= MAX_BOUNDED_LEN {
            return ChunkedText::Single(s.to_string());
        }
        let mut chunks = Vec::new();
        let mut cur = String::new();
        for c in s.chars() {
            if cur.len() + c.len_utf8() > MAX_BOUNDED_LEN {
                chunks.push(std::mem::take(&mut cur));
            }
            cur.push(c);
        }
        chunks.push(cur);
        ChunkedText::Chunks(chunks)
    }

    /// The concatenated text.
    pub fn joined(&self) -> String {
        match self {
            ChunkedText::Single(s) => s.clone(),
            ChunkedText::Chunks(cs) => cs.concat(),
        }
    }

    /// Is the concatenated text empty?
    pub fn is_empty(&self) -> bool {
        match self {
            ChunkedText::Single(s) => s.is_empty(),
            ChunkedText::Chunks(cs) => cs.iter().all(String::is_empty),
        }
    }

    /// The pieces as they appear on the wire.
    pub fn pieces(&self) -> Vec<&str> {
        match self {
            ChunkedText::Single(s) => vec![s.as_str()],
            ChunkedText::Chunks(cs) => cs.iter().map(String::as_str).collect(),
        }
    }
}

impl From<&str> for ChunkedText {
    fn from(s: &str) -> Self {
        ChunkedText::new(s)
    }
}

/// `chunked_bytes = (bytes .size (0..64)) / [+ bytes .size (0..64)]`, keeping the wire form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkedBytes {
    /// A single byte string.
    Single(Vec<u8>),
    /// A non-empty array of byte strings to concatenate.
    Chunks(Vec<Vec<u8>>),
}

impl ChunkedBytes {
    /// Encodes `b` as a single string when it fits in 64 bytes, otherwise as 64-byte chunks.
    pub fn new(b: &[u8]) -> Self {
        if b.len() <= MAX_BOUNDED_LEN {
            ChunkedBytes::Single(b.to_vec())
        } else {
            ChunkedBytes::Chunks(b.chunks(MAX_BOUNDED_LEN).map(<[u8]>::to_vec).collect())
        }
    }

    /// The concatenated bytes.
    pub fn joined(&self) -> Vec<u8> {
        match self {
            ChunkedBytes::Single(b) => b.clone(),
            ChunkedBytes::Chunks(cs) => cs.concat(),
        }
    }
}

/// `content_anchor = [chunked_text, blake2b_256]`: an off-chain document (URI) and the
/// BLAKE2b-256 of its raw bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentAnchor {
    /// The URI, possibly chunked.
    pub uri: ChunkedText,
    /// BLAKE2b-256 of the document's raw bytes.
    pub hash: Hash32,
}

impl ContentAnchor {
    /// Does `document` hash to the anchor hash (CIP-179 "External Survey Definitions": "Its
    /// blake2b-256 hash MUST equal the anchor hash")?
    pub fn verify(&self, document: &[u8]) -> bool {
        crate::hashing::blake2b_256(document) == self.hash.0
    }
}

// ---------------------------------------------------------------------------------------------
// Survey definition
// ---------------------------------------------------------------------------------------------

/// `submission_mode`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SubmissionMode {
    /// `[0]`: responses carry plaintext answers.
    Public,
    /// `[1, drand_chain_hash, round, padding_size]`: responses carry a Drand `tlock` ciphertext.
    Sealed {
        /// Drand chain hash.
        chain_hash: Hash32,
        /// Drand round after which answers can be decrypted (`pos_uint`).
        round: u64,
        /// Minimum padded plaintext length (`pos_uint`).
        padding_size: u64,
    },
}

/// `options_or_count = options / option_count`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionsOrCount {
    /// Inline labels (`[2* bounded_text]`).
    Options(Vec<String>),
    /// Option count (`uint .ge 2`), external-content mode only.
    Count(u64),
}

impl OptionsOrCount {
    /// Number of options.
    pub fn len(&self) -> u64 {
        match self {
            OptionsOrCount::Options(labels) => labels.len() as u64,
            OptionsOrCount::Count(n) => *n,
        }
    }

    /// Is the option set empty?
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The inline label of option `i`, if labels are inline.
    pub fn label(&self, i: u64) -> Option<&str> {
        match self {
            OptionsOrCount::Options(labels) => {
                labels.get(usize::try_from(i).ok()?).map(String::as_str)
            }
            OptionsOrCount::Count(_) => None,
        }
    }
}

/// `numeric_constraints = [int, int, ? pos_uint]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NumericConstraints {
    /// `min_value`.
    #[serde(with = "crate::serde_util::i128_string")]
    pub min: i128,
    /// `max_value` (≥ `min_value`).
    #[serde(with = "crate::serde_util::i128_string")]
    pub max: i128,
    /// Optional `step` (> 0).
    pub step: Option<u64>,
}

impl NumericConstraints {
    /// Does `v` satisfy the constraints (`min ≤ v ≤ max` and [`Self::on_step_grid`])?
    pub fn admits(&self, v: i128) -> bool {
        v >= self.min && v <= self.max && self.on_step_grid(v)
    }

    /// Is `v` on the step grid? CIP-179 "Numeric-range (tag 4)": "when `step` is present,
    /// `(value - min_value) mod step == 0`", so the grid is anchored at `min_value` (with
    /// `min = 1, step = 2` it is 1, 3, 5, …). Without a step every integer is on it; a zero step
    /// (invalid, reported by validation) admits nothing. Computed as `v ≡ min (mod step)` with
    /// Euclidean remainders, which is exact and cannot overflow for any `i128` operands (`v - min`
    /// could, for hand-built constraints outside the metadata integer range).
    pub fn on_step_grid(&self, v: i128) -> bool {
        match self.step {
            None => true,
            Some(0) => false,
            Some(step) => {
                let step = i128::from(step);
                v.rem_euclid(step) == self.min.rem_euclid(step)
            }
        }
    }
}

/// `rating_scale = numeric_constraints / options_or_count`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RatingScale {
    /// Numeric grid, presented as numbers.
    Numeric(NumericConstraints),
    /// Ordered labels, worst to best; ratings are 0-based label indices.
    Labels(Vec<String>),
    /// Level count (external-content mode); ratings are `0..count`.
    Count(u64),
}

impl RatingScale {
    /// Is `r` a valid rating on this scale (CIP-179 "Rating (tag 6)")?
    pub fn admits(&self, r: i128) -> bool {
        match self {
            RatingScale::Numeric(c) => c.admits(r),
            RatingScale::Labels(labels) => r >= 0 && r < labels.len() as i128,
            RatingScale::Count(n) => r >= 0 && r < *n as i128,
        }
    }
}

/// The type-specific part of a question (`survey_question`, tags 0–6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum QuestionKind {
    /// Tag 0: answer format defined by the anchored method schema.
    Custom {
        /// Method schema anchor.
        method_schema: ContentAnchor,
    },
    /// Tag 1: exactly one option.
    SingleChoice {
        /// Options.
        options: OptionsOrCount,
    },
    /// Tag 2: between `min_selections` and `max_selections` options.
    MultiSelect {
        /// Options.
        options: OptionsOrCount,
        /// `min_selections` (may be 0).
        min_selections: u64,
        /// `max_selections` (`pos_uint`).
        max_selections: u64,
    },
    /// Tag 3: between `min_ranked` and `max_ranked` options in preference order.
    Ranking {
        /// Options.
        options: OptionsOrCount,
        /// `min_ranked` (`pos_uint`).
        min_ranked: u64,
        /// `max_ranked` (`pos_uint`).
        max_ranked: u64,
    },
    /// Tag 4: an integer satisfying the constraints.
    NumericRange {
        /// Constraints.
        constraints: NumericConstraints,
    },
    /// Tag 5: distribute exactly `budget` points.
    PointsAllocation {
        /// Options.
        options: OptionsOrCount,
        /// `budget` (`pos_uint`).
        budget: u64,
    },
    /// Tag 6: rate options on a scale.
    Rating {
        /// Options.
        options: OptionsOrCount,
        /// Scale.
        scale: RatingScale,
        /// `require_all`: a present answer must rate every option.
        require_all: bool,
    },
}

impl QuestionKind {
    /// The CDDL tag shared by the question and its answers.
    pub fn tag(&self) -> u64 {
        match self {
            QuestionKind::Custom { .. } => 0,
            QuestionKind::SingleChoice { .. } => 1,
            QuestionKind::MultiSelect { .. } => 2,
            QuestionKind::Ranking { .. } => 3,
            QuestionKind::NumericRange { .. } => 4,
            QuestionKind::PointsAllocation { .. } => 5,
            QuestionKind::Rating { .. } => 6,
        }
    }

    /// Human-readable type name.
    pub fn type_name(&self) -> &'static str {
        type_name_of_tag(self.tag())
    }

    /// The options of an option-bearing question.
    pub fn options(&self) -> Option<&OptionsOrCount> {
        match self {
            QuestionKind::SingleChoice { options }
            | QuestionKind::MultiSelect { options, .. }
            | QuestionKind::Ranking { options, .. }
            | QuestionKind::PointsAllocation { options, .. }
            | QuestionKind::Rating { options, .. } => Some(options),
            QuestionKind::Custom { .. } | QuestionKind::NumericRange { .. } => None,
        }
    }
}

/// Type name of a question/answer tag.
pub fn type_name_of_tag(tag: u64) -> &'static str {
    match tag {
        0 => "custom",
        1 => "single-choice",
        2 => "multi-select",
        3 => "ranking",
        4 => "numeric-range",
        5 => "points-allocation",
        6 => "rating",
        _ => "unknown",
    }
}

/// A survey question: `[tag, prompt, …type fields…, ? required]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Question {
    /// Prompt (may be empty in external-content mode).
    pub prompt: ChunkedText,
    /// Type and type-specific fields.
    pub kind: QuestionKind,
    /// Trailing `required` flag: a response MUST NOT omit the question.
    pub required: bool,
}

/// One accepted issuer of a personhood policy: `issuer_ref = [bytes .size 28, bytes .size 32]`
/// (SPEC §7), the registry policy id and the issuer NFT asset name (SPEC §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IssuerRef {
    /// Policy id of the `issuer_registry` script.
    pub registry_policy: Hash28,
    /// Asset name of the issuer's registry NFT.
    pub asset_name: Hash32,
}

impl fmt::Display for IssuerRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.registry_policy, self.asset_name)
    }
}

/// The survey-definition key 9 of SPEC §7:
///
/// ```cddl
/// personhood_policy = [ script_hash, bytes .size 32, [+ issuer_ref], uint ]
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonhoodPolicy {
    /// Script hash of the `pop_attest` verifier (SPEC §6.2).
    pub script_hash: Hash28,
    /// `circuit_id` of the verifying key the verifier embeds (SPEC §2.3).
    pub circuit_id: Hash32,
    /// Accepted issuers (non-empty).
    pub issuers: Vec<IssuerRef>,
    /// Sybil model; 0 ([`SYBIL_MODEL_JOINT_UNIQUE`]) = the accepted issuers jointly certify at
    /// most one PRF key per person, renewals re-certifying the same `P_U`.
    pub sybil_model: u64,
}

/// The only sybil model defined by SPEC §7: the accepted issuers jointly certify at most one
/// PRF key per person (SPEC §3.1). An issuer records `P_U = [K]·H(ipk)` per real-world
/// identifier; a renewal re-certifies the same `P_U` (hence the same `K` and the same
/// nullifiers) and a different `P_U` for a known identifier is refused; entries of a rotated
/// issuer key are listed together only if the issuer proved the same `K`. Since a nullifier is
/// a function of `K` and the survey, under this model a nullifier stands for one person.
pub const SYBIL_MODEL_JOINT_UNIQUE: u64 = 0;

/// Key 9 as found in a definition: well-formed, or malformed (kept raw). A malformed key 9 does
/// not make the CIP-179 definition malformed, because tools unaware of key 9 ignore it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PersonhoodPolicyEntry {
    /// A well-formed policy.
    Policy(PersonhoodPolicy),
    /// A value under key 9 that does not match the CDDL.
    Malformed {
        /// The raw value.
        raw: Metadatum,
        /// Why it does not decode.
        error: String,
    },
}

/// `survey_definition` (keys 0–8 of CIP-179 v5, key 9 of SPEC §7, other keys preserved).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurveyDefinition {
    /// Key 0: `spec_version`.
    pub spec_version: u64,
    /// Key 1: owner (authorises cancellation).
    pub owner: Credential,
    /// Key 2: title.
    pub title: ChunkedText,
    /// Key 3: description.
    pub description: ChunkedText,
    /// Key 4: roles permitted to respond.
    pub eligible_roles: Vec<Role>,
    /// Key 5: `end_epoch` (inclusive cutoff).
    pub end_epoch: u64,
    /// Key 6: submission mode.
    pub submission_mode: SubmissionMode,
    /// Key 7: questions.
    pub questions: Vec<Question>,
    /// Key 8: external presentation document (external-content mode).
    pub content_anchor: Option<ContentAnchor>,
    /// Key 9 (SPEC §7): accepted personhood issuers.
    pub personhood_policy: Option<PersonhoodPolicyEntry>,
    /// Entries with other keys (reserved for future versions; ignored, but re-encoded).
    pub unknown_entries: Vec<(Metadatum, Metadatum)>,
}

impl SurveyDefinition {
    /// External-content mode (key 8 present)?
    pub fn is_external(&self) -> bool {
        self.content_anchor.is_some()
    }

    /// Is the survey sealed?
    pub fn is_sealed(&self) -> bool {
        matches!(self.submission_mode, SubmissionMode::Sealed { .. })
    }

    /// The well-formed key-9 policy, if any.
    pub fn personhood_policy(&self) -> Option<&PersonhoodPolicy> {
        match &self.personhood_policy {
            Some(PersonhoodPolicyEntry::Policy(p)) => Some(p),
            _ => None,
        }
    }

    /// Key 9 "is meaningful only if eligible_roles contains 4 (Keyholder)" (SPEC §7): the
    /// well-formed policy when that holds.
    pub fn effective_personhood_policy(&self) -> Option<&PersonhoodPolicy> {
        self.personhood_policy()
            .filter(|_| self.eligible_roles.contains(&Role::Keyholder))
    }
}

// ---------------------------------------------------------------------------------------------
// Survey response
// ---------------------------------------------------------------------------------------------

/// `answer_item`: `[tag, question_index, value]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnswerItem {
    /// Tag 0: a free-form metadatum.
    Custom {
        /// Question index.
        question: u64,
        /// The value, interpreted by the method schema.
        value: Metadatum,
    },
    /// Tag 1: one option index.
    SingleChoice {
        /// Question index.
        question: u64,
        /// Selected option.
        option: u64,
    },
    /// Tag 2: option indices (may be empty: "none selected").
    MultiSelect {
        /// Question index.
        question: u64,
        /// Selected options.
        options: Vec<u64>,
    },
    /// Tag 3: option indices, most preferred first (non-empty).
    Ranking {
        /// Question index.
        question: u64,
        /// Ranked options.
        ranking: Vec<u64>,
    },
    /// Tag 4: an integer.
    Numeric {
        /// Question index.
        question: u64,
        /// The value.
        value: i128,
    },
    /// Tag 5: `(option_index, points)` pairs (non-empty).
    Points {
        /// Question index.
        question: u64,
        /// Allocations.
        allocations: Vec<(u64, u64)>,
    },
    /// Tag 6: `(option_index, rating)` pairs (non-empty).
    Rating {
        /// Question index.
        question: u64,
        /// Ratings.
        ratings: Vec<(u64, i128)>,
    },
}

impl AnswerItem {
    /// The CDDL tag.
    pub fn tag(&self) -> u64 {
        match self {
            AnswerItem::Custom { .. } => 0,
            AnswerItem::SingleChoice { .. } => 1,
            AnswerItem::MultiSelect { .. } => 2,
            AnswerItem::Ranking { .. } => 3,
            AnswerItem::Numeric { .. } => 4,
            AnswerItem::Points { .. } => 5,
            AnswerItem::Rating { .. } => 6,
        }
    }

    /// The question index (position in the definition's questions array).
    pub fn question(&self) -> u64 {
        match self {
            AnswerItem::Custom { question, .. }
            | AnswerItem::SingleChoice { question, .. }
            | AnswerItem::MultiSelect { question, .. }
            | AnswerItem::Ranking { question, .. }
            | AnswerItem::Numeric { question, .. }
            | AnswerItem::Points { question, .. }
            | AnswerItem::Rating { question, .. } => *question,
        }
    }
}

/// `response_answers = [+ answer_item] / chunked_bytes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponseAnswers {
    /// Public survey: plaintext answers.
    Public(Vec<AnswerItem>),
    /// Sealed survey: raw de-armored tlock ciphertext (not decrypted by this crate).
    Sealed(ChunkedBytes),
}

/// `survey_response` (keys 0–5, other keys preserved).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurveyResponse {
    /// Key 0: `spec_version`.
    pub spec_version: u64,
    /// Key 1: the survey.
    pub survey_ref: SurveyRef,
    /// Key 2: claimed role.
    pub role: Role,
    /// Key 3: responder credential.
    pub credential: Credential,
    /// Key 4: answers.
    pub answers: ResponseAnswers,
    /// Key 5: optional voter rationale.
    pub rationale: Option<ContentAnchor>,
    /// Entries with other keys (ignored, but re-encoded).
    pub unknown_entries: Vec<(Metadatum, Metadatum)>,
}

// ---------------------------------------------------------------------------------------------
// Payload
// ---------------------------------------------------------------------------------------------

/// `cip_179_payload`: one of the three batched record types.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    /// Tag 0: survey definitions.
    Definitions(Vec<SurveyDefinition>),
    /// Tag 1: survey responses.
    Responses(Vec<SurveyResponse>),
    /// Tag 2: survey cancellations (`survey_cancellation = survey_ref`).
    Cancellations(Vec<SurveyRef>),
}

/// A typed-decoding failure at a path inside the metadatum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodeError {
    /// Path such as `payload.responses[0].answers[1][2]`.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for DecodeError {}

/// A payload decoded item by item: the envelope (`[tag, [+ item]]`) decoded, and each item
/// either decoded or not. Positions are the on-chain positions (`survey_index` for definitions,
/// `response_index` for responses), so a malformed item never renumbers its siblings
/// (CIP-179: batched records are validated independently).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PayloadItems {
    /// Tag 0.
    Definitions(Vec<Result<SurveyDefinition, DecodeError>>),
    /// Tag 1.
    Responses(Vec<Result<SurveyResponse, DecodeError>>),
    /// Tag 2.
    Cancellations(Vec<Result<SurveyRef, DecodeError>>),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_text_splits_on_char_boundaries() {
        assert_eq!(
            ChunkedText::new("short"),
            ChunkedText::Single("short".into())
        );
        let long: String = std::iter::repeat_n('\u{6c34}', 30).collect(); // 90 bytes
        let ct = ChunkedText::new(&long);
        match &ct {
            ChunkedText::Chunks(cs) => {
                assert!(cs.iter().all(|c| c.len() <= 64));
                assert_eq!(cs[0].len(), 63); // 21 three-byte characters
            }
            _ => panic!("expected chunks"),
        }
        assert_eq!(ct.joined(), long);
        assert!(ChunkedText::Chunks(vec![String::new()]).is_empty());
    }

    #[test]
    fn chunked_bytes() {
        let b = vec![7u8; 150];
        let cb = ChunkedBytes::new(&b);
        assert!(matches!(&cb, ChunkedBytes::Chunks(cs) if cs.len() == 3 && cs[2].len() == 22));
        assert_eq!(cb.joined(), b);
    }

    #[test]
    fn numeric_and_rating_admission() {
        let c = NumericConstraints {
            min: 10,
            max: 1000,
            step: Some(5),
        };
        assert!(c.admits(325));
        assert!(!c.admits(326));
        assert!(!c.admits(1005));
        assert!(!c.admits(5));
        let neg = NumericConstraints {
            min: -7,
            max: 7,
            step: Some(7),
        };
        assert!(neg.admits(-7) && neg.admits(0) && neg.admits(7) && !neg.admits(1));
        // The grid is anchored at min_value, not at 0: with [1, 9, 2] the grid is 1, 3, …, 9.
        let odd = NumericConstraints {
            min: 1,
            max: 9,
            step: Some(2),
        };
        assert!(odd.admits(1) && odd.admits(3) && odd.admits(9));
        assert!(!odd.admits(4) && !odd.admits(0) && !odd.admits(10));
        assert!(RatingScale::Numeric(odd).admits(5) && !RatingScale::Numeric(odd).admits(6));
        // Hand-built constraints outside the metadata range: exact, no overflow.
        // (2^127 - 1) - (-2^127) = 2^128 - 1 ≡ 0 (mod 3); 2^128 - 2 ≡ 2 (mod 3).
        let extreme = NumericConstraints {
            min: i128::MIN,
            max: i128::MAX,
            step: Some(3),
        };
        assert!(extreme.on_step_grid(i128::MAX));
        assert!(!extreme.on_step_grid(i128::MAX - 1));
        assert!(RatingScale::Labels(vec!["bad".into(), "good".into()]).admits(1));
        assert!(!RatingScale::Labels(vec!["bad".into(), "good".into()]).admits(2));
        assert!(!RatingScale::Count(3).admits(-1));
    }

    #[test]
    fn hash_hex_and_serde() {
        let h = Hash28::from_hex(&"ab".repeat(28)).unwrap();
        assert_eq!(h.to_hex(), "ab".repeat(28));
        assert!(Hash28::from_hex(&"ab".repeat(27)).is_err());
        let json = serde_json::to_string(&Credential::Key(h)).unwrap();
        assert_eq!(
            json,
            format!("{{\"type\":\"key\",\"hash\":\"{}\"}}", "ab".repeat(28))
        );
        assert_eq!(
            serde_json::from_str::<Credential>(&json).unwrap(),
            Credential::Key(h)
        );
        assert_eq!(serde_json::to_string(&Role::DRep).unwrap(), "\"drep\"");
        assert_eq!(
            serde_json::to_string(&Role::Keyholder).unwrap(),
            "\"keyholder\""
        );
        assert_eq!(Role::from_u64(4), Some(Role::Keyholder));
        assert_eq!(Role::from_u64(5), None);
    }
}
