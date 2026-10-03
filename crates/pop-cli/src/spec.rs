//! The survey specification file of `pop survey create --spec <survey.json>`: a friendly JSON
//! form of a CIP-179 v5 definition. The owner, `end_epoch` and key 9 are filled in by the command
//! (the owner from `--owner`, key 9 from `deploy/deployment.json` and the issuers' registry
//! entries).
//!
//! ```json
//! {
//!   "title": "Treasury priorities",
//!   "description": "One person, one vote signal for the linked Info action.",
//!   "eligible_roles": ["drep", "keyholder"],
//!   "end_epoch": "auto",
//!   "questions": [
//!     {"type": "single_choice", "prompt": "Do you support the proposal?", "options": ["Yes", "No", "Abstain"]},
//!     {"type": "multi_select", "prompt": "…", "options": ["A", "B", "C"], "min": 0, "max": 2},
//!     {"type": "ranking", "prompt": "…", "options": ["A", "B", "C"], "min": 1, "max": 3},
//!     {"type": "numeric_range", "prompt": "…", "min": 0, "max": 100, "step": 5},
//!     {"type": "points_allocation", "prompt": "…", "options": ["A", "B"], "budget": 100},
//!     {"type": "rating", "prompt": "…", "options": ["A", "B"], "scale": [1, 5], "require_all": false},
//!     {"type": "custom", "prompt": "…", "schema_uri": "https://…", "schema_hash": "<64 hex>"}
//!   ],
//!   "personhood": {"issuers": ["gov-id"], "sybil_model": 0}
//! }
//! ```
//!
//! Roles are `drep`, `spo`, `cc`, `stakeholder`, `keyholder` or their CIP-179 numbers 0–4;
//! every question takes an optional `"required": true`. `end_epoch` is a number or `"auto"`
//! (the default): the current epoch + `govActionLifetime`, so that an Info action proposed in the
//! same epoch links the survey (CIP-179: `end_epoch` = the action's expiry epoch). A
//! `personhood` section requires the Keyholder role (SPEC §7: key 9 is meaningful only then);
//! `issuers` names issuers of the state directory (their registry entries) or gives
//! `"<policy id>.<asset name>"` directly.

use anyhow::{bail, Result};
use cip179::{
    ChunkedText, ContentAnchor, Credential, Hash32, NumericConstraints, OptionsOrCount, PersonhoodPolicy, PersonhoodPolicyEntry, Question,
    QuestionKind, RatingScale, Role, SubmissionMode, SurveyDefinition, SPEC_VERSION,
};
use serde::Deserialize;

/// The spec file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurveySpec {
    /// Survey title (chunked into ≤ 64-byte pieces as needed).
    pub title: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Eligible roles.
    pub eligible_roles: Vec<RoleSpec>,
    /// `end_epoch`: a number, or `"auto"` (default).
    #[serde(default)]
    pub end_epoch: Option<EndEpochSpec>,
    /// Questions (at least one).
    pub questions: Vec<QuestionSpec>,
    /// Personhood policy (key 9).
    #[serde(default)]
    pub personhood: Option<PersonhoodSpec>,
}

/// A role by name or number.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum RoleSpec {
    /// CIP-179 role number.
    Number(u64),
    /// `drep`, `spo`, `cc`, `stakeholder`, `keyholder`.
    Name(String),
}

impl RoleSpec {
    fn role(&self) -> Result<Role> {
        match self {
            RoleSpec::Number(n) => Role::from_u64(*n).ok_or_else(|| anyhow::anyhow!("unknown role {n} (CIP-179 roles are 0–4)")),
            RoleSpec::Name(s) => Ok(match s.to_ascii_lowercase().as_str() {
                "drep" => Role::DRep,
                "spo" => Role::Spo,
                "cc" => Role::Cc,
                "stakeholder" => Role::Stakeholder,
                "keyholder" => Role::Keyholder,
                other => bail!("unknown role {other:?} (drep, spo, cc, stakeholder, keyholder)"),
            }),
        }
    }
}

/// `end_epoch` as given.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum EndEpochSpec {
    /// An explicit epoch.
    Epoch(u64),
    /// `"auto"`.
    Keyword(String),
}

/// The `personhood` section.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonhoodSpec {
    /// Issuer names (state directory) or `"<policy>.<asset name>"` references.
    pub issuers: Vec<String>,
    /// Sybil model (SPEC §7; only 0 is defined).
    #[serde(default)]
    pub sybil_model: u64,
}

/// A rating scale: `[min, max]`, `[min, max, step]` or a list of labels (worst to best).
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum ScaleSpec {
    /// Numeric grid.
    Numeric(Vec<i64>),
    /// Labels.
    Labels(Vec<String>),
}

/// One question.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum QuestionSpec {
    /// Tag 1.
    SingleChoice {
        prompt: String,
        options: Vec<String>,
        #[serde(default)]
        required: bool,
    },
    /// Tag 2.
    MultiSelect {
        prompt: String,
        options: Vec<String>,
        min: u64,
        max: u64,
        #[serde(default)]
        required: bool,
    },
    /// Tag 3.
    Ranking {
        prompt: String,
        options: Vec<String>,
        min: u64,
        max: u64,
        #[serde(default)]
        required: bool,
    },
    /// Tag 4.
    NumericRange {
        prompt: String,
        min: i64,
        max: i64,
        #[serde(default)]
        step: Option<u64>,
        #[serde(default)]
        required: bool,
    },
    /// Tag 5.
    PointsAllocation {
        prompt: String,
        options: Vec<String>,
        budget: u64,
        #[serde(default)]
        required: bool,
    },
    /// Tag 6.
    Rating {
        prompt: String,
        options: Vec<String>,
        scale: ScaleSpec,
        #[serde(default)]
        require_all: bool,
        #[serde(default)]
        required: bool,
    },
    /// Tag 0.
    Custom {
        prompt: String,
        schema_uri: String,
        schema_hash: String,
        #[serde(default)]
        required: bool,
    },
}

impl QuestionSpec {
    fn to_question(&self) -> Result<Question> {
        let (prompt, kind, required) = match self {
            QuestionSpec::SingleChoice { prompt, options, required } => {
                (prompt, QuestionKind::SingleChoice { options: OptionsOrCount::Options(options.clone()) }, *required)
            }
            QuestionSpec::MultiSelect { prompt, options, min, max, required } => (
                prompt,
                QuestionKind::MultiSelect { options: OptionsOrCount::Options(options.clone()), min_selections: *min, max_selections: *max },
                *required,
            ),
            QuestionSpec::Ranking { prompt, options, min, max, required } => (
                prompt,
                QuestionKind::Ranking { options: OptionsOrCount::Options(options.clone()), min_ranked: *min, max_ranked: *max },
                *required,
            ),
            QuestionSpec::NumericRange { prompt, min, max, step, required } => (
                prompt,
                QuestionKind::NumericRange { constraints: NumericConstraints { min: *min as i128, max: *max as i128, step: *step } },
                *required,
            ),
            QuestionSpec::PointsAllocation { prompt, options, budget, required } => {
                (prompt, QuestionKind::PointsAllocation { options: OptionsOrCount::Options(options.clone()), budget: *budget }, *required)
            }
            QuestionSpec::Rating { prompt, options, scale, require_all, required } => {
                let scale = match scale {
                    ScaleSpec::Numeric(v) => match v.as_slice() {
                        [min, max] => RatingScale::Numeric(NumericConstraints { min: *min as i128, max: *max as i128, step: None }),
                        [min, max, step] if *step > 0 => {
                            RatingScale::Numeric(NumericConstraints { min: *min as i128, max: *max as i128, step: Some(*step as u64) })
                        }
                        _ => bail!("a numeric rating scale is [min, max] or [min, max, step > 0]"),
                    },
                    ScaleSpec::Labels(l) => RatingScale::Labels(l.clone()),
                };
                (
                    prompt,
                    QuestionKind::Rating { options: OptionsOrCount::Options(options.clone()), scale, require_all: *require_all },
                    *required,
                )
            }
            QuestionSpec::Custom { prompt, schema_uri, schema_hash, required } => {
                let hash = Hash32::from_hex(schema_hash).map_err(|e| anyhow::anyhow!("schema_hash: {e}"))?;
                (prompt, QuestionKind::Custom { method_schema: ContentAnchor { uri: ChunkedText::new(schema_uri), hash } }, *required)
            }
        };
        Ok(Question { prompt: ChunkedText::new(prompt), kind, required })
    }
}

impl SurveySpec {
    /// Parses a spec file's text.
    pub fn parse(text: &str) -> Result<SurveySpec> {
        let spec: SurveySpec = serde_json::from_str(text)?;
        if spec.questions.is_empty() {
            bail!("a survey needs at least one question");
        }
        Ok(spec)
    }

    /// The eligible roles.
    pub fn roles(&self) -> Result<Vec<Role>> {
        self.eligible_roles.iter().map(RoleSpec::role).collect()
    }

    /// The explicit `end_epoch`, or `None` for `"auto"` / absent.
    pub fn explicit_end_epoch(&self) -> Result<Option<u64>> {
        match &self.end_epoch {
            None => Ok(None),
            Some(EndEpochSpec::Epoch(e)) => Ok(Some(*e)),
            Some(EndEpochSpec::Keyword(k)) if k == "auto" => Ok(None),
            Some(EndEpochSpec::Keyword(k)) => bail!("end_epoch must be a number or \"auto\", got {k:?}"),
        }
    }

    /// The CIP-179 definition (public submission mode) with the given owner, `end_epoch` and
    /// key 9. Refuses a key 9 without the Keyholder role.
    pub fn to_definition(&self, owner: Credential, end_epoch: u64, policy: Option<PersonhoodPolicy>) -> Result<SurveyDefinition> {
        let roles = self.roles()?;
        if policy.is_some() && !roles.contains(&Role::Keyholder) {
            bail!("a personhood policy (key 9) needs the keyholder role among eligible_roles (SPEC §7)");
        }
        Ok(SurveyDefinition {
            spec_version: SPEC_VERSION,
            owner,
            title: ChunkedText::new(&self.title),
            description: ChunkedText::new(&self.description),
            eligible_roles: roles,
            end_epoch,
            submission_mode: SubmissionMode::Public,
            questions: self.questions.iter().map(QuestionSpec::to_question).collect::<Result<_>>()?,
            content_anchor: None,
            personhood_policy: policy.map(PersonhoodPolicyEntry::Policy),
            unknown_entries: vec![],
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use cip179::{Hash, IssuerRef, Metadatum, Payload};

    pub(crate) const SAMPLE: &str = r#"{
      "title": "Treasury priorities",
      "description": "A one-person-one-vote signal for the linked Info action.",
      "eligible_roles": ["drep", 4],
      "end_epoch": "auto",
      "questions": [
        {"type": "single_choice", "prompt": "Do you support the proposal?", "options": ["Yes", "No", "Abstain"]},
        {"type": "multi_select", "prompt": "Which areas matter?", "options": ["Treasury", "Ledger", "Tooling"], "min": 0, "max": 2},
        {"type": "ranking", "prompt": "Rank the teams", "options": ["A", "B", "C"], "min": 1, "max": 3},
        {"type": "numeric_range", "prompt": "Budget share (%)", "min": 0, "max": 100, "step": 5},
        {"type": "points_allocation", "prompt": "Split 100 points", "options": ["Treasury", "Ledger"], "budget": 100},
        {"type": "rating", "prompt": "Rate the areas", "options": ["Treasury", "Ledger"], "scale": [1, 5]}
      ],
      "personhood": {"issuers": ["gov-id"]}
    }"#;

    pub(crate) fn policy() -> PersonhoodPolicy {
        PersonhoodPolicy {
            script_hash: Hash([0x5c; 28]),
            circuit_id: Hash([0x36; 32]),
            issuers: vec![IssuerRef { registry_policy: Hash([0x7e; 28]), asset_name: Hash([0x9f; 32]) }],
            sybil_model: 0,
        }
    }

    /// The sample spec as a definition (owner 0xcd…, end epoch 9, the sample key 9).
    pub(crate) fn sample_definition() -> SurveyDefinition {
        SurveySpec::parse(SAMPLE).unwrap().to_definition(Credential::Key(Hash([0xcd; 28])), 9, Some(policy())).unwrap()
    }

    #[test]
    fn sample_spec_is_a_valid_definition_and_round_trips() {
        let spec = SurveySpec::parse(SAMPLE).unwrap();
        assert_eq!(spec.roles().unwrap(), vec![Role::DRep, Role::Keyholder]);
        assert_eq!(spec.explicit_end_epoch().unwrap(), None);
        assert_eq!(spec.personhood.as_ref().unwrap().issuers, ["gov-id"]);
        let def = sample_definition();
        let problems = cip179::validate_definition(&def);
        assert!(!cip179::has_errors(&problems), "{problems:?}");
        assert_eq!(def.effective_personhood_policy(), Some(&policy()));
        // wire form: decode(encode(def)) = def, through the CBOR of {17: payload}
        let payload = Payload::Definitions(vec![def.clone()]);
        let entries = cip179::decode_metadata(&payload.to_metadata_cbor()).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, 17);
        match Payload::from_metadata(&entries).unwrap() {
            Payload::Definitions(d) => assert_eq!(d, vec![def]),
            other => panic!("{other:?}"),
        }
        // key 9 is on the wire as SPEC §7 lays it out
        let m = payload.to_metadatum();
        let defs = m.as_list().unwrap()[1].as_list().unwrap();
        let key9 = defs[0].map_get(&Metadatum::uint(9)).unwrap().as_list().unwrap();
        assert_eq!(key9.len(), 4);
        assert_eq!(key9[0].as_bytes().unwrap(), &[0x5c; 28]);
        assert_eq!(key9[3].as_u64(), Some(0));
    }

    #[test]
    fn spec_errors() {
        assert!(SurveySpec::parse(r#"{"title": "t", "eligible_roles": [4], "questions": []}"#).is_err());
        assert!(SurveySpec::parse(r#"{"title": "t", "eligible_roles": [4], "questions": [], "bogus": 1}"#).is_err());
        let s = SurveySpec::parse(r#"{"title": "t", "eligible_roles": ["dreps"], "questions": [{"type": "single_choice", "prompt": "p", "options": ["a", "b"]}]}"#).unwrap();
        assert!(s.roles().is_err());
        let s = SurveySpec::parse(r#"{"title": "t", "eligible_roles": [0], "end_epoch": 7, "questions": [{"type": "single_choice", "prompt": "p", "options": ["a", "b"]}]}"#).unwrap();
        assert_eq!(s.explicit_end_epoch().unwrap(), Some(7));
        let owner = Credential::Key(Hash([1; 28]));
        assert!(s.to_definition(owner, 7, Some(policy())).is_err(), "key 9 without the keyholder role");
        assert!(s.to_definition(owner, 7, None).is_ok());
    }
}
