//! Semantic validation: the CIP-179 v5 rules the CDDL cannot express, checked on a decoded
//! definition and on a response against its definition.
//!
//! Every rule cites the README section it implements. Problems carry a stable
//! [`ProblemCode`] and a [`Severity`]: `Error` for a MUST violation (the record is invalid and is
//! not tallied) and `Warning` for a SHOULD violation or an anomaly that does not invalidate.
//! Rules that need chain or ledger data (owner proof, epochs, credential proof, role
//! membership, cancellation, deduplication) are applied by [`crate::tally`].

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::metadatum::{MetaInt, Metadatum, MAX_BOUNDED_LEN};
use crate::model::*;

/// How serious a [`Problem`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// A MUST violation: the record is invalid.
    Error,
    /// A SHOULD violation or anomaly: reported, never disqualifying.
    Warning,
}

/// Stable identifiers of validation problems.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProblemCode {
    // --- definition ---
    /// `spec_version` is not 5 (this implementation tallies v5 semantics only).
    SpecVersionUnsupported,
    /// `eligible_roles` is empty (`[+ role]`).
    EligibleRolesEmpty,
    /// `eligible_roles` repeats a role ("entries SHOULD be unique").
    EligibleRolesDuplicate,
    /// No questions (`[+ survey_question]`).
    NoQuestions,
    /// Sealed `round` is 0 (`pos_uint`).
    SealedRoundZero,
    /// Sealed `padding_size` is 0 (`pos_uint`).
    SealedPaddingZero,
    /// Title, description or a prompt is empty outside external-content mode (only external
    /// mode says they "MAY be empty").
    EmptyTextOutsideExternalMode,
    /// A `bounded_text` label or text chunk exceeds 64 UTF-8 bytes.
    TextTooLong,
    /// Fewer than 2 inline option labels (`[2* bounded_text]`).
    TooFewOptions,
    /// Option count below 2 (`uint .ge 2`).
    OptionCountTooLow,
    /// Option-count form outside external-content mode.
    OptionCountRequiresExternal,
    /// `max_value < min_value`.
    NumericMaxLessThanMin,
    /// `step` is 0 (`pos_uint`).
    StepNotPositive,
    /// A rating label list with fewer than 2 levels.
    RatingTooFewLabels,
    /// A rating level count below 2.
    RatingCountTooLow,
    /// Rating level-count form outside external-content mode.
    RatingCountRequiresExternal,
    /// `min_selections > max_selections`.
    MinSelectionsGtMax,
    /// `max_selections` is 0 (`pos_uint`).
    MaxSelectionsZero,
    /// `max_selections` exceeds the number of options.
    MaxSelectionsGtOptions,
    /// `min_ranked` is 0 (`pos_uint`).
    MinRankedZero,
    /// `min_ranked > max_ranked`.
    MinRankedGtMax,
    /// `max_ranked` exceeds the number of options.
    MaxRankedGtOptions,
    /// `budget` is 0 (`pos_uint`).
    BudgetNotPositive,
    /// An integer outside the metadata range `[-2^64, 2^64 - 1]` (hand-built records only).
    IntegerOutOfRange,
    /// Key 9 present but not matching the SPEC §7 CDDL.
    PersonhoodPolicyMalformed,
    /// Key 9 present while `eligible_roles` lacks Keyholder (SPEC §7: then not meaningful).
    PersonhoodPolicyIgnored,
    /// Key 9 with a `sybil_model` other than 0 (the only model SPEC §7 defines).
    PersonhoodSybilModelUnsupported,
    /// Key 9 lists an issuer twice.
    PersonhoodIssuerDuplicate,
    /// The defining transaction does not prove the `owner` credential by mechanism A
    /// (CIP-179 "Survey Definition"; checked by the tally).
    OwnerUnproven,
    /// `end_epoch` is not greater than the epoch of the defining transaction (CIP-179 "Epoch
    /// Semantics"; checked by the tally).
    EndEpochNotAfterInclusion,
    // --- response ---
    /// Response `spec_version` differs from the survey's ("MUST match").
    ResponseSpecVersionMismatch,
    /// Claimed role not in `eligible_roles`.
    RoleNotEligible,
    /// Plaintext answers to a sealed survey.
    SealedAnswersRequired,
    /// Ciphertext answers to a public survey.
    PublicAnswersRequired,
    /// Empty sealed ciphertext. The CDDL admits a 0-byte string, but it is not a tlock
    /// ciphertext ("Sealed responses"), so it can never reveal valid answers; counting it before
    /// the reveal would let it supersede an earlier valid sealed response.
    SealedCiphertextEmpty,
    /// A sealed ciphertext in the AGE/PEM armored form ("Sealed responses": the raw, de-armored
    /// tlock bytes, "never the AGE/PEM armored ... wrapper").
    SealedCiphertextArmored,
    /// No answer items (`[+ answer_item]`).
    AnswersEmpty,
    /// Two answers to the same question ("indices MUST be unique").
    DuplicateQuestionIndex,
    /// Answer to a question index the survey does not have.
    QuestionIndexOutOfRange,
    /// Answer tag differs from the question tag ("MUST match").
    AnswerTypeMismatch,
    /// A `required` question is not answered ("MUST NOT omit").
    RequiredQuestionOmitted,
    /// An option index outside `0..number_of_options`.
    OptionIndexOutOfRange,
    /// An option index repeated within one answer.
    DuplicateOptionIndex,
    /// Multi-select answer size outside `[min_selections, max_selections]`.
    SelectionCountOutOfRange,
    /// Ranking answer size outside `[min_ranked, max_ranked]`.
    RankedCountOutOfRange,
    /// Numeric answer outside `[min_value, max_value]`.
    NumericOutOfRange,
    /// Numeric answer not on the `step` grid.
    NumericStepMismatch,
    /// Points do not sum exactly to `budget`.
    PointsSumMismatch,
    /// A rating not valid for the scale.
    RatingInvalid,
    /// `require_all` rating that does not rate every option.
    RatingRequireAllIncomplete,
    // --- encoding (definitions and responses) ---
    /// A record map key that is not an unsigned integer ("Encoding Conventions": map keys are
    /// integers). A warning: the entry is ignored like any unrecognized key.
    NonIntegerKey,
    /// Record map keys out of ascending order ("Deterministic maps": encoders MUST emit integer
    /// keys in ascending numeric order). A warning: decoding does not depend on the order.
    /// Visible only on the wire form ([`check_record_encoding`]).
    KeysNotAscending,
}

/// One validation finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// Stable code.
    pub code: ProblemCode,
    /// Error or warning.
    pub severity: Severity,
    /// Where (e.g. `questions[2]`, `answers[0]`), if applicable.
    pub location: Option<String>,
    /// English description.
    pub message: String,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sev = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        match &self.location {
            Some(loc) => write!(f, "{sev}: {loc}: {}", self.message),
            None => write!(f, "{sev}: {}", self.message),
        }
    }
}

/// Does the list contain an error-severity problem?
pub fn has_errors(problems: &[Problem]) -> bool {
    problems.iter().any(|p| p.severity == Severity::Error)
}

struct Out(Vec<Problem>);

impl Out {
    fn error(&mut self, code: ProblemCode, location: Option<String>, message: impl Into<String>) {
        self.0.push(Problem {
            code,
            severity: Severity::Error,
            location,
            message: message.into(),
        });
    }

    fn warning(&mut self, code: ProblemCode, location: Option<String>, message: impl Into<String>) {
        self.0.push(Problem {
            code,
            severity: Severity::Warning,
            location,
            message: message.into(),
        });
    }
}

fn in_metadata_range(v: i128) -> bool {
    MetaInt::new(v).is_some()
}

/// Start of the AGE/PEM armor that CIP-179 "Sealed responses" forbids.
const AGE_ARMOR_BEGIN: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";

/// Short display of a map key for messages (text keys are quoted and escaped).
fn describe_key(k: &Metadatum) -> String {
    match k {
        Metadatum::Int(i) => i.to_string(),
        Metadatum::Text(s) => format!("{s:?}"),
        other => format!("a {}", other.kind_name()),
    }
}

/// CIP-179 "Encoding Conventions": map keys are integers. Unrecognized entries are ignored by
/// decoders, so a non-uint key is reported as a warning only.
fn check_unknown_keys(entries: &[(Metadatum, Metadatum)], out: &mut Out) {
    for (k, _) in entries {
        if k.as_u64().is_none() {
            out.warning(
                ProblemCode::NonIntegerKey,
                None,
                format!(
                    "map key {} is not an unsigned integer (CIP-179 'Encoding Conventions': map keys are integers); the entry is ignored",
                    describe_key(k)
                ),
            );
        }
    }
}

/// Encoding conformance of the wire form of a `survey_definition` or `survey_response` map,
/// which the typed model does not keep: keys out of ascending order (CIP-179 "Deterministic
/// maps": encoders MUST emit integer keys in ascending numeric order, no duplicates). Keys are
/// compared by the bytewise order of their deterministic encodings, which for unsigned integers
/// is numeric order. A warning, since decoding does not depend on the order; duplicate keys
/// already fail decoding. Anything other than a map yields nothing (decoding reports it).
pub fn check_record_encoding(m: &Metadatum) -> Vec<Problem> {
    let mut out = Out(Vec::new());
    if let Some(entries) = m.as_map() {
        let keys: Vec<Vec<u8>> = entries.iter().map(|(k, _)| k.to_cbor()).collect();
        if keys.windows(2).any(|w| w[0] > w[1]) {
            out.warning(
                ProblemCode::KeysNotAscending,
                None,
                "map keys are not in ascending order (CIP-179 'Deterministic maps': encoders MUST emit ascending keys); the order does not affect decoding",
            );
        }
    }
    out.0
}

fn check_chunked_text(t: &ChunkedText, loc: &str, out: &mut Out) {
    for (i, piece) in t.pieces().iter().enumerate() {
        if piece.len() > MAX_BOUNDED_LEN {
            out.error(
                ProblemCode::TextTooLong,
                Some(loc.to_string()),
                format!(
                    "text chunk {i} has {} UTF-8 bytes (limit {MAX_BOUNDED_LEN})",
                    piece.len()
                ),
            );
        }
    }
}

fn check_labels(labels: &[String], loc: &str, out: &mut Out) {
    for (i, l) in labels.iter().enumerate() {
        if l.len() > MAX_BOUNDED_LEN {
            out.error(
                ProblemCode::TextTooLong,
                Some(loc.to_string()),
                format!(
                    "label {i} has {} UTF-8 bytes (limit {MAX_BOUNDED_LEN})",
                    l.len()
                ),
            );
        }
    }
}

/// CIP-179 "Question Types": inline labels (≥ 2) or, in external-content mode, a count (≥ 2).
fn check_options(o: &OptionsOrCount, external: bool, loc: &str, out: &mut Out) {
    match o {
        OptionsOrCount::Options(labels) => {
            if labels.len() < 2 {
                out.error(
                    ProblemCode::TooFewOptions,
                    Some(loc.into()),
                    format!("{} inline option(s); at least 2 required", labels.len()),
                );
            }
            check_labels(labels, loc, out);
        }
        OptionsOrCount::Count(n) => {
            if *n < 2 {
                out.error(
                    ProblemCode::OptionCountTooLow,
                    Some(loc.into()),
                    format!("option count {n}; at least 2 required"),
                );
            }
            if !external {
                out.error(
                    ProblemCode::OptionCountRequiresExternal,
                    Some(loc.into()),
                    "the option-count form requires external-content mode (key 8)",
                );
            }
        }
    }
}

/// CIP-179 "Numeric-range (tag 4)": `min_value <= max_value`; optional `step` positive.
fn check_numeric(c: &NumericConstraints, loc: &str, out: &mut Out) {
    if c.max < c.min {
        out.error(
            ProblemCode::NumericMaxLessThanMin,
            Some(loc.into()),
            format!("max_value {} < min_value {}", c.max, c.min),
        );
    }
    if c.step == Some(0) {
        out.error(
            ProblemCode::StepNotPositive,
            Some(loc.into()),
            "step must be > 0",
        );
    }
    if !in_metadata_range(c.min) || !in_metadata_range(c.max) {
        out.error(
            ProblemCode::IntegerOutOfRange,
            Some(loc.into()),
            "bound outside [-2^64, 2^64-1]",
        );
    }
}

fn check_question(q: &Question, external: bool, loc: &str, out: &mut Out) {
    check_chunked_text(&q.prompt, loc, out);
    if !external && q.prompt.is_empty() {
        out.warning(
            ProblemCode::EmptyTextOutsideExternalMode,
            Some(loc.into()),
            "empty prompt; CIP-179 allows empty prompts in external-content mode",
        );
    }
    match &q.kind {
        QuestionKind::Custom { method_schema } => check_chunked_text(&method_schema.uri, loc, out),
        QuestionKind::SingleChoice { options } => check_options(options, external, loc, out),
        QuestionKind::MultiSelect {
            options,
            min_selections,
            max_selections,
        } => {
            // "0 <= min_selections <= max_selections <= number_of_options, max_selections >= 1".
            check_options(options, external, loc, out);
            if max_selections == &0 {
                out.error(
                    ProblemCode::MaxSelectionsZero,
                    Some(loc.into()),
                    "max_selections must be >= 1",
                );
            }
            if min_selections > max_selections {
                out.error(
                    ProblemCode::MinSelectionsGtMax,
                    Some(loc.into()),
                    format!("min_selections {min_selections} > max_selections {max_selections}"),
                );
            }
            if *max_selections > options.len() {
                out.error(
                    ProblemCode::MaxSelectionsGtOptions,
                    Some(loc.into()),
                    format!(
                        "max_selections {max_selections} > number of options {}",
                        options.len()
                    ),
                );
            }
        }
        QuestionKind::Ranking {
            options,
            min_ranked,
            max_ranked,
        } => {
            // "1 <= min_ranked <= max_ranked <= number_of_options".
            check_options(options, external, loc, out);
            if *min_ranked == 0 {
                out.error(
                    ProblemCode::MinRankedZero,
                    Some(loc.into()),
                    "min_ranked must be >= 1",
                );
            }
            if min_ranked > max_ranked {
                out.error(
                    ProblemCode::MinRankedGtMax,
                    Some(loc.into()),
                    format!("min_ranked {min_ranked} > max_ranked {max_ranked}"),
                );
            }
            if *max_ranked > options.len() {
                out.error(
                    ProblemCode::MaxRankedGtOptions,
                    Some(loc.into()),
                    format!(
                        "max_ranked {max_ranked} > number of options {}",
                        options.len()
                    ),
                );
            }
        }
        QuestionKind::NumericRange { constraints } => check_numeric(constraints, loc, out),
        QuestionKind::PointsAllocation { options, budget } => {
            check_options(options, external, loc, out);
            if *budget == 0 {
                out.error(
                    ProblemCode::BudgetNotPositive,
                    Some(loc.into()),
                    "budget must be > 0",
                );
            }
        }
        QuestionKind::Rating { options, scale, .. } => {
            check_options(options, external, loc, out);
            match scale {
                RatingScale::Numeric(c) => check_numeric(c, &format!("{loc}.scale"), out),
                RatingScale::Labels(labels) => {
                    if labels.len() < 2 {
                        out.error(
                            ProblemCode::RatingTooFewLabels,
                            Some(loc.into()),
                            "rating scale needs at least 2 labels",
                        );
                    }
                    check_labels(labels, &format!("{loc}.scale"), out);
                }
                RatingScale::Count(n) => {
                    if *n < 2 {
                        out.error(
                            ProblemCode::RatingCountTooLow,
                            Some(loc.into()),
                            format!("rating level count {n}; at least 2 required"),
                        );
                    }
                    if !external {
                        out.error(
                            ProblemCode::RatingCountRequiresExternal,
                            Some(loc.into()),
                            "the rating level-count form requires external-content mode (key 8)",
                        );
                    }
                }
            }
        }
    }
}

/// Validates a definition on its own (CIP-179 "Survey Definition", "Question Types", "External
/// Survey Definitions"; SPEC §7 for key 9). Chain-dependent definition rules (owner proof,
/// `end_epoch` after the inclusion epoch) are checked by the tally.
pub fn validate_definition(def: &SurveyDefinition) -> Vec<Problem> {
    let mut out = Out(Vec::new());
    if def.spec_version != SPEC_VERSION {
        out.error(
            ProblemCode::SpecVersionUnsupported,
            None,
            format!(
                "spec_version {} (this implementation tallies v{SPEC_VERSION})",
                def.spec_version
            ),
        );
    }
    if def.eligible_roles.is_empty() {
        out.error(
            ProblemCode::EligibleRolesEmpty,
            None,
            "eligible_roles must be non-empty",
        );
    }
    let distinct: BTreeSet<Role> = def.eligible_roles.iter().copied().collect();
    if distinct.len() != def.eligible_roles.len() {
        out.warning(
            ProblemCode::EligibleRolesDuplicate,
            None,
            "eligible_roles entries SHOULD be unique",
        );
    }
    if def.questions.is_empty() {
        out.error(
            ProblemCode::NoQuestions,
            None,
            "a survey needs at least one question",
        );
    }
    if let SubmissionMode::Sealed {
        round,
        padding_size,
        ..
    } = def.submission_mode
    {
        if round == 0 {
            out.error(
                ProblemCode::SealedRoundZero,
                Some("submission_mode".into()),
                "sealed round must be > 0",
            );
        }
        if padding_size == 0 {
            out.error(
                ProblemCode::SealedPaddingZero,
                Some("submission_mode".into()),
                "sealed padding_size must be > 0",
            );
        }
    }
    let external = def.is_external();
    check_chunked_text(&def.title, "title", &mut out);
    check_chunked_text(&def.description, "description", &mut out);
    if let Some(a) = &def.content_anchor {
        check_chunked_text(&a.uri, "content_anchor", &mut out);
    }
    if !external {
        for (name, t) in [("title", &def.title), ("description", &def.description)] {
            if t.is_empty() {
                out.warning(
                    ProblemCode::EmptyTextOutsideExternalMode,
                    Some(name.into()),
                    format!(
                        "empty {name}; CIP-179 allows an empty {name} in external-content mode"
                    ),
                );
            }
        }
    }
    for (i, q) in def.questions.iter().enumerate() {
        check_question(q, external, &format!("questions[{i}]"), &mut out);
    }
    check_unknown_keys(&def.unknown_entries, &mut out);
    match &def.personhood_policy {
        None => {}
        Some(PersonhoodPolicyEntry::Malformed { error, .. }) => out.warning(
            ProblemCode::PersonhoodPolicyMalformed,
            Some("personhood_policy".into()),
            format!(
                "key 9 does not match the SPEC §7 CDDL ({error}); the personhood rule cannot apply"
            ),
        ),
        Some(PersonhoodPolicyEntry::Policy(p)) => {
            if !def.eligible_roles.contains(&Role::Keyholder) {
                out.warning(
                    ProblemCode::PersonhoodPolicyIgnored,
                    Some("personhood_policy".into()),
                    "key 9 is meaningful only if eligible_roles contains 4 (Keyholder); ignored",
                );
            }
            if p.sybil_model != SYBIL_MODEL_JOINT_UNIQUE {
                out.warning(
                    ProblemCode::PersonhoodSybilModelUnsupported,
                    Some("personhood_policy".into()),
                    format!(
                        "sybil_model {} is not defined (SPEC §7 defines 0)",
                        p.sybil_model
                    ),
                );
            }
            let distinct: BTreeSet<&IssuerRef> = p.issuers.iter().collect();
            if distinct.len() != p.issuers.len() {
                out.warning(
                    ProblemCode::PersonhoodIssuerDuplicate,
                    Some("personhood_policy".into()),
                    "an issuer is listed twice",
                );
            }
        }
    }
    out.0
}

/// Validates a response against its survey's definition (CIP-179 "Survey Response", "Abstain
/// semantics", "Question Types", "Sealed responses"). Survey-reference resolution, epochs,
/// credential proof, role membership and deduplication are checked by the tally.
pub fn validate_response(def: &SurveyDefinition, resp: &SurveyResponse) -> Vec<Problem> {
    let mut out = Out(Vec::new());
    if resp.spec_version != def.spec_version {
        out.error(
            ProblemCode::ResponseSpecVersionMismatch,
            None,
            format!(
                "response spec_version {} differs from the survey's {}",
                resp.spec_version, def.spec_version
            ),
        );
    }
    if !def.eligible_roles.contains(&resp.role) {
        out.error(
            ProblemCode::RoleNotEligible,
            None,
            format!("role {} is not in eligible_roles", resp.role),
        );
    }
    if let Some(r) = &resp.rationale {
        check_chunked_text(&r.uri, "rationale", &mut out);
    }
    check_unknown_keys(&resp.unknown_entries, &mut out);
    match (&def.submission_mode, &resp.answers) {
        (SubmissionMode::Sealed { .. }, ResponseAnswers::Public(_)) => {
            out.error(
                ProblemCode::SealedAnswersRequired,
                None,
                "a sealed survey requires a tlock ciphertext",
            );
        }
        (SubmissionMode::Public, ResponseAnswers::Sealed(_)) => {
            out.error(
                ProblemCode::PublicAnswersRequired,
                None,
                "a public survey requires plaintext answers",
            );
        }
        (SubmissionMode::Sealed { .. }, ResponseAnswers::Sealed(c)) => {
            // Only the shape can be checked before the round publishes; decryption and the
            // answer rules apply after the reveal (`decode_sealed_plaintext`, `validate_answers`).
            let bytes = c.joined();
            if bytes.is_empty() {
                out.error(
                    ProblemCode::SealedCiphertextEmpty,
                    None,
                    "empty ciphertext: not a tlock ciphertext, so it can never reveal answers",
                );
            } else if bytes.trim_ascii_start().starts_with(AGE_ARMOR_BEGIN) {
                out.error(
                    ProblemCode::SealedCiphertextArmored,
                    None,
                    "AGE/PEM armored ciphertext; CIP-179 'Sealed responses' requires the raw, de-armored tlock bytes",
                );
            }
        }
        (SubmissionMode::Public, ResponseAnswers::Public(items)) => {
            out.0.extend(validate_answers(def, items));
        }
    }
    out.0
}

/// Validates plaintext answers against a definition: the answer rules of
/// [`validate_response`] without the submission-mode check (usable for revealed sealed answers).
pub fn validate_answers(def: &SurveyDefinition, items: &[AnswerItem]) -> Vec<Problem> {
    let mut out = Out(Vec::new());
    if items.is_empty() {
        out.error(
            ProblemCode::AnswersEmpty,
            None,
            "a public response must carry at least one answer",
        );
    }
    let mut seen = BTreeSet::new();
    for (i, a) in items.iter().enumerate() {
        let loc = format!("answers[{i}]");
        if !seen.insert(a.question()) {
            out.error(
                ProblemCode::DuplicateQuestionIndex,
                Some(loc.clone()),
                format!("question {} answered more than once", a.question()),
            );
        }
        let Some(q) = usize::try_from(a.question())
            .ok()
            .and_then(|qi| def.questions.get(qi))
        else {
            out.error(
                ProblemCode::QuestionIndexOutOfRange,
                Some(loc),
                format!(
                    "question index {} out of range (survey has {})",
                    a.question(),
                    def.questions.len()
                ),
            );
            continue;
        };
        check_answer(a, q, &loc, &mut out);
    }
    // CIP-179 "Abstain semantics": omitting a required question invalidates the response.
    for (qi, q) in def.questions.iter().enumerate() {
        if q.required && !seen.contains(&(qi as u64)) {
            out.error(
                ProblemCode::RequiredQuestionOmitted,
                Some(format!("questions[{qi}]")),
                "required question not answered",
            );
        }
    }
    out.0
}

fn duplicates(xs: impl IntoIterator<Item = u64>) -> bool {
    let mut seen = BTreeSet::new();
    xs.into_iter().any(|x| !seen.insert(x))
}

fn check_indices(indices: &[u64], n: u64, loc: &str, out: &mut Out) {
    if duplicates(indices.iter().copied()) {
        out.error(
            ProblemCode::DuplicateOptionIndex,
            Some(loc.into()),
            "option indices must be unique",
        );
    }
    if let Some(bad) = indices.iter().find(|&&x| x >= n) {
        out.error(
            ProblemCode::OptionIndexOutOfRange,
            Some(loc.into()),
            format!("option index {bad} out of range ({n} options)"),
        );
    }
}

fn check_answer(a: &AnswerItem, q: &Question, loc: &str, out: &mut Out) {
    if a.tag() != q.kind.tag() {
        out.error(
            ProblemCode::AnswerTypeMismatch,
            Some(loc.into()),
            format!(
                "answer type {} does not match question type {}",
                type_name_of_tag(a.tag()),
                q.kind.type_name()
            ),
        );
        return;
    }
    match (a, &q.kind) {
        // Custom answers are interpreted by the anchored method schema, off-chain.
        (AnswerItem::Custom { .. }, QuestionKind::Custom { .. }) => {}
        (AnswerItem::SingleChoice { option, .. }, QuestionKind::SingleChoice { options }) => {
            check_indices(&[*option], options.len(), loc, out);
        }
        (
            AnswerItem::MultiSelect { options: sel, .. },
            QuestionKind::MultiSelect {
                options,
                min_selections,
                max_selections,
            },
        ) => {
            check_indices(sel, options.len(), loc, out);
            let k = sel.len() as u64;
            if k < *min_selections || k > *max_selections {
                out.error(
                    ProblemCode::SelectionCountOutOfRange,
                    Some(loc.into()),
                    format!("{k} selection(s), expected {min_selections}..={max_selections}"),
                );
            }
        }
        (
            AnswerItem::Ranking { ranking, .. },
            QuestionKind::Ranking {
                options,
                min_ranked,
                max_ranked,
            },
        ) => {
            check_indices(ranking, options.len(), loc, out);
            let k = ranking.len() as u64;
            if k < *min_ranked || k > *max_ranked {
                out.error(
                    ProblemCode::RankedCountOutOfRange,
                    Some(loc.into()),
                    format!("{k} ranked option(s), expected {min_ranked}..={max_ranked}"),
                );
            }
        }
        (AnswerItem::Numeric { value, .. }, QuestionKind::NumericRange { constraints }) => {
            if !in_metadata_range(*value) {
                out.error(
                    ProblemCode::IntegerOutOfRange,
                    Some(loc.into()),
                    "value outside [-2^64, 2^64-1]",
                );
            } else if *value < constraints.min || *value > constraints.max {
                out.error(
                    ProblemCode::NumericOutOfRange,
                    Some(loc.into()),
                    format!(
                        "value {value} outside [{}, {}]",
                        constraints.min, constraints.max
                    ),
                );
            } else if let Some(step) = constraints.step.filter(|s| *s > 0) {
                if !constraints.on_step_grid(*value) {
                    out.error(
                        ProblemCode::NumericStepMismatch,
                        Some(loc.into()),
                        format!(
                            "value {value} is not min_value {} plus a multiple of step {step}",
                            constraints.min
                        ),
                    );
                }
            }
        }
        (
            AnswerItem::Points { allocations, .. },
            QuestionKind::PointsAllocation { options, budget },
        ) => {
            let idx: Vec<u64> = allocations.iter().map(|(o, _)| *o).collect();
            check_indices(&idx, options.len(), loc, out);
            let sum: u128 = allocations.iter().map(|(_, p)| *p as u128).sum();
            if sum != *budget as u128 {
                out.error(
                    ProblemCode::PointsSumMismatch,
                    Some(loc.into()),
                    format!("points sum to {sum}, budget is {budget}"),
                );
            }
        }
        (
            AnswerItem::Rating { ratings, .. },
            QuestionKind::Rating {
                options,
                scale,
                require_all,
            },
        ) => {
            let idx: Vec<u64> = ratings.iter().map(|(o, _)| *o).collect();
            check_indices(&idx, options.len(), loc, out);
            for (o, r) in ratings {
                if !in_metadata_range(*r) || !scale.admits(*r) {
                    out.error(
                        ProblemCode::RatingInvalid,
                        Some(loc.into()),
                        format!("rating {r} for option {o} is not on the scale"),
                    );
                }
            }
            // v5 `require_all`: a present answer MUST rate every option (one pair per option,
            // indices unique and in range — those two are checked above).
            if *require_all && ratings.len() as u64 != options.len() {
                out.error(
                    ProblemCode::RatingRequireAllIncomplete,
                    Some(loc.into()),
                    format!(
                        "require_all: {} of {} options rated",
                        ratings.len(),
                        options.len()
                    ),
                );
            }
        }
        _ => unreachable!("tags matched above"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(ps: &[Problem]) -> Vec<ProblemCode> {
        ps.iter().map(|p| p.code).collect()
    }

    fn opts(n: usize) -> OptionsOrCount {
        OptionsOrCount::Options((0..n).map(|i| format!("o{i}")).collect())
    }

    fn q(kind: QuestionKind) -> Question {
        Question {
            prompt: "p".into(),
            kind,
            required: false,
        }
    }

    fn def(questions: Vec<Question>) -> SurveyDefinition {
        SurveyDefinition {
            spec_version: 5,
            owner: Credential::Key(Hash([1; 28])),
            title: "t".into(),
            description: "d".into(),
            eligible_roles: vec![Role::DRep, Role::Keyholder],
            end_epoch: 10,
            submission_mode: SubmissionMode::Public,
            questions,
            content_anchor: None,
            personhood_policy: None,
            unknown_entries: vec![],
        }
    }

    fn resp(answers: Vec<AnswerItem>) -> SurveyResponse {
        SurveyResponse {
            spec_version: 5,
            survey_ref: SurveyRef {
                tx_id: Hash([2; 32]),
                index: 0,
            },
            role: Role::Keyholder,
            credential: Credential::Key(Hash([3; 28])),
            answers: ResponseAnswers::Public(answers),
            rationale: None,
            unknown_entries: vec![],
        }
    }

    #[test]
    fn definition_rules() {
        let mut d = def(vec![
            q(QuestionKind::SingleChoice { options: opts(1) }),
            q(QuestionKind::SingleChoice {
                options: OptionsOrCount::Count(4),
            }),
            q(QuestionKind::MultiSelect {
                options: opts(3),
                min_selections: 2,
                max_selections: 1,
            }),
            q(QuestionKind::MultiSelect {
                options: opts(3),
                min_selections: 0,
                max_selections: 0,
            }),
            q(QuestionKind::MultiSelect {
                options: opts(3),
                min_selections: 0,
                max_selections: 4,
            }),
            q(QuestionKind::Ranking {
                options: opts(3),
                min_ranked: 0,
                max_ranked: 4,
            }),
            q(QuestionKind::NumericRange {
                constraints: NumericConstraints {
                    min: 5,
                    max: 1,
                    step: Some(0),
                },
            }),
            q(QuestionKind::PointsAllocation {
                options: opts(2),
                budget: 0,
            }),
            q(QuestionKind::Rating {
                options: opts(2),
                scale: RatingScale::Labels(vec!["x".into()]),
                require_all: false,
            }),
            q(QuestionKind::Rating {
                options: opts(2),
                scale: RatingScale::Count(1),
                require_all: false,
            }),
        ]);
        d.eligible_roles = vec![Role::DRep, Role::DRep];
        d.spec_version = 4;
        d.title = ChunkedText::Single(String::new());
        let ps = validate_definition(&d);
        let cs = codes(&ps);
        for c in [
            ProblemCode::SpecVersionUnsupported,
            ProblemCode::TooFewOptions,
            ProblemCode::OptionCountRequiresExternal,
            ProblemCode::MinSelectionsGtMax,
            ProblemCode::MaxSelectionsZero,
            ProblemCode::MaxSelectionsGtOptions,
            ProblemCode::MinRankedZero,
            ProblemCode::MaxRankedGtOptions,
            ProblemCode::NumericMaxLessThanMin,
            ProblemCode::StepNotPositive,
            ProblemCode::BudgetNotPositive,
            ProblemCode::RatingTooFewLabels,
            ProblemCode::RatingCountTooLow,
            ProblemCode::RatingCountRequiresExternal,
        ] {
            assert!(cs.contains(&c), "missing {c:?} in {cs:?}");
        }
        // Warnings do not count as errors.
        let warn: Vec<_> = ps
            .iter()
            .filter(|p| p.severity == Severity::Warning)
            .map(|p| p.code)
            .collect();
        assert!(warn.contains(&ProblemCode::EligibleRolesDuplicate));
        assert!(warn.contains(&ProblemCode::EmptyTextOutsideExternalMode));
        assert!(has_errors(&ps));
    }

    #[test]
    fn external_mode_allows_counts_and_empty_text() {
        let mut d = def(vec![q(QuestionKind::Rating {
            options: OptionsOrCount::Count(4),
            scale: RatingScale::Count(5),
            require_all: true,
        })]);
        d.title = ChunkedText::Single(String::new());
        d.content_anchor = Some(ContentAnchor {
            uri: "ipfs://x".into(),
            hash: Hash([0xaa; 32]),
        });
        assert_eq!(validate_definition(&d), vec![]);
    }

    #[test]
    fn empty_roles_and_questions_and_sealed_zeroes() {
        let mut d = def(vec![]);
        d.eligible_roles.clear();
        d.submission_mode = SubmissionMode::Sealed {
            chain_hash: Hash([0; 32]),
            round: 0,
            padding_size: 0,
        };
        let cs = codes(&validate_definition(&d));
        assert!(cs.contains(&ProblemCode::EligibleRolesEmpty));
        assert!(cs.contains(&ProblemCode::NoQuestions));
        assert!(cs.contains(&ProblemCode::SealedRoundZero));
        assert!(cs.contains(&ProblemCode::SealedPaddingZero));
    }

    #[test]
    fn personhood_policy_warnings() {
        let mut d = def(vec![q(QuestionKind::SingleChoice { options: opts(2) })]);
        let issuer = IssuerRef {
            registry_policy: Hash([7; 28]),
            asset_name: Hash([8; 32]),
        };
        d.personhood_policy = Some(PersonhoodPolicyEntry::Policy(PersonhoodPolicy {
            script_hash: Hash([5; 28]),
            circuit_id: Hash([6; 32]),
            issuers: vec![issuer, issuer],
            sybil_model: 3,
        }));
        d.eligible_roles = vec![Role::DRep];
        let ps = validate_definition(&d);
        assert!(!has_errors(&ps));
        let cs = codes(&ps);
        assert!(cs.contains(&ProblemCode::PersonhoodPolicyIgnored));
        assert!(cs.contains(&ProblemCode::PersonhoodSybilModelUnsupported));
        assert!(cs.contains(&ProblemCode::PersonhoodIssuerDuplicate));
        assert!(d.effective_personhood_policy().is_none());
        d.eligible_roles = vec![Role::Keyholder];
        assert!(d.effective_personhood_policy().is_some());
    }

    #[test]
    fn response_rules() {
        let mut d = def(vec![
            q(QuestionKind::SingleChoice { options: opts(3) }),
            q(QuestionKind::MultiSelect {
                options: opts(4),
                min_selections: 1,
                max_selections: 2,
            }),
            q(QuestionKind::Ranking {
                options: opts(3),
                min_ranked: 2,
                max_ranked: 3,
            }),
            q(QuestionKind::NumericRange {
                constraints: NumericConstraints {
                    min: 10,
                    max: 1000,
                    step: Some(5),
                },
            }),
            q(QuestionKind::PointsAllocation {
                options: opts(2),
                budget: 100,
            }),
            q(QuestionKind::Rating {
                options: opts(2),
                scale: RatingScale::Numeric(NumericConstraints {
                    min: 1,
                    max: 5,
                    step: None,
                }),
                require_all: true,
            }),
        ]);
        d.questions[0].required = true;
        let valid = resp(vec![
            AnswerItem::SingleChoice {
                question: 0,
                option: 2,
            },
            AnswerItem::MultiSelect {
                question: 1,
                options: vec![0, 3],
            },
            AnswerItem::Ranking {
                question: 2,
                ranking: vec![2, 0],
            },
            AnswerItem::Numeric {
                question: 3,
                value: 325,
            },
            AnswerItem::Points {
                question: 4,
                allocations: vec![(0, 30), (1, 70)],
            },
            AnswerItem::Rating {
                question: 5,
                ratings: vec![(1, 5), (0, 1)],
            },
        ]);
        assert_eq!(validate_response(&d, &valid), vec![]);

        let cases: Vec<(AnswerItem, ProblemCode)> = vec![
            (
                AnswerItem::SingleChoice {
                    question: 0,
                    option: 3,
                },
                ProblemCode::OptionIndexOutOfRange,
            ),
            (
                AnswerItem::MultiSelect {
                    question: 1,
                    options: vec![],
                },
                ProblemCode::SelectionCountOutOfRange,
            ),
            (
                AnswerItem::MultiSelect {
                    question: 1,
                    options: vec![1, 1],
                },
                ProblemCode::DuplicateOptionIndex,
            ),
            (
                AnswerItem::Ranking {
                    question: 2,
                    ranking: vec![1],
                },
                ProblemCode::RankedCountOutOfRange,
            ),
            (
                AnswerItem::Ranking {
                    question: 2,
                    ranking: vec![1, 1],
                },
                ProblemCode::DuplicateOptionIndex,
            ),
            (
                AnswerItem::Numeric {
                    question: 3,
                    value: 326,
                },
                ProblemCode::NumericStepMismatch,
            ),
            (
                AnswerItem::Numeric {
                    question: 3,
                    value: 1005,
                },
                ProblemCode::NumericOutOfRange,
            ),
            (
                AnswerItem::Points {
                    question: 4,
                    allocations: vec![(0, 30), (1, 60)],
                },
                ProblemCode::PointsSumMismatch,
            ),
            (
                AnswerItem::Points {
                    question: 4,
                    allocations: vec![(0, 50), (0, 50)],
                },
                ProblemCode::DuplicateOptionIndex,
            ),
            (
                AnswerItem::Points {
                    question: 4,
                    allocations: vec![(2, 100)],
                },
                ProblemCode::OptionIndexOutOfRange,
            ),
            (
                AnswerItem::Rating {
                    question: 5,
                    ratings: vec![(0, 6), (1, 1)],
                },
                ProblemCode::RatingInvalid,
            ),
            (
                AnswerItem::Rating {
                    question: 5,
                    ratings: vec![(0, 3)],
                },
                ProblemCode::RatingRequireAllIncomplete,
            ),
            (
                AnswerItem::Numeric {
                    question: 0,
                    value: 1,
                },
                ProblemCode::AnswerTypeMismatch,
            ),
            (
                AnswerItem::SingleChoice {
                    question: 9,
                    option: 0,
                },
                ProblemCode::QuestionIndexOutOfRange,
            ),
        ];
        for (bad, code) in cases {
            // Question 0 is required: keep a valid answer to it unless `bad` targets it.
            let answers = if bad.question() == 0 {
                vec![bad.clone()]
            } else {
                vec![
                    AnswerItem::SingleChoice {
                        question: 0,
                        option: 0,
                    },
                    bad.clone(),
                ]
            };
            let ps = validate_response(&d, &resp(answers));
            assert!(
                codes(&ps).contains(&code),
                "{bad:?}: expected {code:?}, got {ps:?}"
            );
        }

        // Duplicate question index, required omitted, empty answers.
        let dup = resp(vec![
            AnswerItem::SingleChoice {
                question: 0,
                option: 0,
            },
            AnswerItem::SingleChoice {
                question: 0,
                option: 1,
            },
        ]);
        assert!(codes(&validate_response(&d, &dup)).contains(&ProblemCode::DuplicateQuestionIndex));
        let omitted = resp(vec![AnswerItem::Numeric {
            question: 3,
            value: 10,
        }]);
        assert!(
            codes(&validate_response(&d, &omitted)).contains(&ProblemCode::RequiredQuestionOmitted)
        );
        assert!(codes(&validate_answers(&d, &[])).contains(&ProblemCode::AnswersEmpty));
    }

    #[test]
    fn response_envelope_rules() {
        let d = def(vec![q(QuestionKind::SingleChoice { options: opts(2) })]);
        let mut r = resp(vec![AnswerItem::SingleChoice {
            question: 0,
            option: 0,
        }]);
        r.spec_version = 4;
        r.role = Role::Spo;
        let cs = codes(&validate_response(&d, &r));
        assert!(cs.contains(&ProblemCode::ResponseSpecVersionMismatch));
        assert!(cs.contains(&ProblemCode::RoleNotEligible));
        let mut sealed = resp(vec![]);
        sealed.answers = ResponseAnswers::Sealed(ChunkedBytes::Single(vec![1]));
        assert_eq!(
            codes(&validate_response(&d, &sealed)),
            vec![ProblemCode::PublicAnswersRequired]
        );
        let mut sd = d.clone();
        sd.submission_mode = SubmissionMode::Sealed {
            chain_hash: Hash([0; 32]),
            round: 1,
            padding_size: 64,
        };
        assert_eq!(validate_response(&sd, &sealed), vec![]);
        sealed.answers = ResponseAnswers::Sealed(ChunkedBytes::Single(vec![]));
        assert_eq!(
            codes(&validate_response(&sd, &sealed)),
            vec![ProblemCode::SealedCiphertextEmpty]
        );
        let public = resp(vec![AnswerItem::SingleChoice {
            question: 0,
            option: 0,
        }]);
        assert_eq!(
            codes(&validate_response(&sd, &public)),
            vec![ProblemCode::SealedAnswersRequired]
        );
    }

    /// CIP-179 anchors the step grid at min_value: with [1, 9, 2], 3 is valid and 4 is not (a
    /// grid anchored at 0 would accept 4 and reject 3). Same rule on a numeric rating scale.
    #[test]
    fn step_grid_is_anchored_at_min_value() {
        let grid = NumericConstraints {
            min: 1,
            max: 9,
            step: Some(2),
        };
        let d = def(vec![q(QuestionKind::NumericRange { constraints: grid })]);
        let answer = |value| resp(vec![AnswerItem::Numeric { question: 0, value }]);
        assert_eq!(validate_response(&d, &answer(3)), vec![]);
        assert_eq!(
            codes(&validate_response(&d, &answer(4))),
            vec![ProblemCode::NumericStepMismatch]
        );
        let d = def(vec![q(QuestionKind::Rating {
            options: opts(2),
            scale: RatingScale::Numeric(grid),
            require_all: false,
        })]);
        let rating = |r| {
            resp(vec![AnswerItem::Rating {
                question: 0,
                ratings: vec![(0, r)],
            }])
        };
        assert_eq!(validate_response(&d, &rating(3)), vec![]);
        assert_eq!(
            codes(&validate_response(&d, &rating(4))),
            vec![ProblemCode::RatingInvalid]
        );
    }

    /// The upper bounds `max_selections` and `max_ranked` (the cases above only exercise the
    /// lower bounds).
    #[test]
    fn too_many_selections_or_ranked_options() {
        let d = def(vec![
            q(QuestionKind::MultiSelect {
                options: opts(4),
                min_selections: 1,
                max_selections: 2,
            }),
            q(QuestionKind::Ranking {
                options: opts(4),
                min_ranked: 1,
                max_ranked: 2,
            }),
        ]);
        let ok = resp(vec![
            AnswerItem::MultiSelect {
                question: 0,
                options: vec![0, 1],
            },
            AnswerItem::Ranking {
                question: 1,
                ranking: vec![3, 2],
            },
        ]);
        assert_eq!(validate_response(&d, &ok), vec![]);
        let three_selected = resp(vec![AnswerItem::MultiSelect {
            question: 0,
            options: vec![0, 1, 2],
        }]);
        assert_eq!(
            codes(&validate_response(&d, &three_selected)),
            vec![ProblemCode::SelectionCountOutOfRange]
        );
        let three_ranked = resp(vec![AnswerItem::Ranking {
            question: 1,
            ranking: vec![0, 1, 2],
        }]);
        assert_eq!(
            codes(&validate_response(&d, &three_ranked)),
            vec![ProblemCode::RankedCountOutOfRange]
        );
    }

    /// "Sealed responses": raw de-armored bytes, never the AGE/PEM armor.
    #[test]
    fn armored_ciphertext_is_rejected() {
        let mut d = def(vec![q(QuestionKind::SingleChoice { options: opts(2) })]);
        d.submission_mode = SubmissionMode::Sealed {
            chain_hash: Hash([0; 32]),
            round: 1,
            padding_size: 64,
        };
        let sealed = |bytes: &[u8]| {
            let mut r = resp(vec![]);
            r.answers = ResponseAnswers::Sealed(ChunkedBytes::new(bytes));
            validate_response(&d, &r)
        };
        let armored = b"-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3Yx\n-----END AGE ENCRYPTED FILE-----\n";
        assert_eq!(
            codes(&sealed(armored)),
            vec![ProblemCode::SealedCiphertextArmored]
        );
        let indented = [b"\n  ".as_slice(), armored].concat();
        assert_eq!(
            codes(&sealed(&indented)),
            vec![ProblemCode::SealedCiphertextArmored]
        );
        // The raw binary age format (its first line is the version line) is accepted.
        assert_eq!(sealed(b"age-encryption.org/v1\n-> tlock 1 x\n"), vec![]);
    }

    /// "Encoding Conventions": non-uint keys and keys out of ascending order are warnings.
    #[test]
    fn encoding_warnings() {
        let mut d = def(vec![q(QuestionKind::SingleChoice { options: opts(2) })]);
        d.unknown_entries = vec![
            (Metadatum::uint(42), Metadatum::uint(0)),
            (Metadatum::text("weight"), Metadatum::uint(1000)),
            (Metadatum::int(-1i64), Metadatum::uint(1)),
        ];
        let ps = validate_definition(&d);
        assert_eq!(
            codes(&ps),
            vec![ProblemCode::NonIntegerKey, ProblemCode::NonIntegerKey]
        );
        assert!(!has_errors(&ps));
        assert!(ps[0].message.contains("\"weight\""), "{}", ps[0].message);
        let mut r = resp(vec![AnswerItem::SingleChoice {
            question: 0,
            option: 0,
        }]);
        r.unknown_entries = vec![(Metadatum::bytes(vec![1]), Metadatum::uint(0))];
        assert_eq!(
            codes(&validate_response(&d, &r)),
            vec![ProblemCode::NonIntegerKey]
        );

        // Wire order: only visible on the raw map.
        let raw = r.to_metadatum(); // canonical: ascending
        assert_eq!(check_record_encoding(&raw), vec![]);
        let mut entries = raw.as_map().unwrap().to_vec();
        entries.swap(0, 1);
        let ps = check_record_encoding(&Metadatum::Map(entries));
        assert_eq!(codes(&ps), vec![ProblemCode::KeysNotAscending]);
        assert_eq!(ps[0].severity, Severity::Warning);
        assert_eq!(check_record_encoding(&Metadatum::uint(1)), vec![]);
    }

    #[test]
    fn multi_select_empty_answer_is_valid_when_min_is_zero() {
        let d = def(vec![q(QuestionKind::MultiSelect {
            options: opts(4),
            min_selections: 0,
            max_selections: 4,
        })]);
        assert_eq!(
            validate_response(
                &d,
                &resp(vec![AnswerItem::MultiSelect {
                    question: 0,
                    options: vec![]
                }])
            ),
            vec![]
        );
    }
}
