//! External presentation documents (CIP-179 "External Survey Definitions"): the JSON profile
//! of `schemas/external-survey-presentation.schema.json` that supplies title, description,
//! prompts and option labels of an external-content-mode survey. Validation and tallying never
//! depend on it; it only provides labels for rendering.

use serde::{Deserialize, Serialize};

use crate::model::{
    ContentAnchor, OptionsOrCount, QuestionKind, RatingScale, SurveyDefinition, SPEC_VERSION,
};

/// `kind` of the presentation profile.
pub const PRESENTATION_KIND: &str = "cardano-survey-presentation";

/// The presentation document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalPresentation {
    /// `specVersion` (5).
    pub spec_version: u64,
    /// `kind` (`"cardano-survey-presentation"`).
    pub kind: String,
    /// Survey title.
    pub title: String,
    /// Survey description.
    pub description: String,
    /// Per question, in definition order.
    pub questions: Vec<PresentationQuestion>,
}

/// Presentation text of one question.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PresentationQuestion {
    /// Prompt.
    pub prompt: String,
    /// Option labels in option-index order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
    /// Rating level labels in rating-index order (for a level-count rating scale).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rating_labels: Option<Vec<String>>,
}

impl ExternalPresentation {
    /// Parses the raw document bytes (unknown fields are ignored, as "Tools SHOULD ignore
    /// unrecognized fields").
    pub fn from_json_bytes(bytes: &[u8]) -> Result<ExternalPresentation, String> {
        serde_json::from_slice(bytes).map_err(|e| e.to_string())
    }

    /// Parses and checks the document against the anchor hash (BLAKE2b-256 of the raw bytes).
    pub fn from_anchored_bytes(
        bytes: &[u8],
        anchor: &ContentAnchor,
    ) -> Result<ExternalPresentation, String> {
        if !anchor.verify(bytes) {
            return Err("document hash does not match the content anchor".into());
        }
        Self::from_json_bytes(bytes)
    }

    /// Consistency with the on-chain definition: profile identity, one entry per question, and
    /// labels where the chain only has counts. Returns the problems found (empty = consistent).
    pub fn check_against(&self, def: &SurveyDefinition) -> Vec<String> {
        let mut out = Vec::new();
        if self.spec_version != SPEC_VERSION {
            out.push(format!(
                "specVersion {} (expected {SPEC_VERSION})",
                self.spec_version
            ));
        }
        if self.kind != PRESENTATION_KIND {
            out.push(format!(
                "kind {:?} (expected {PRESENTATION_KIND:?})",
                self.kind
            ));
        }
        if self.questions.len() != def.questions.len() {
            out.push(format!(
                "{} presentation questions for {} on-chain questions",
                self.questions.len(),
                def.questions.len()
            ));
        }
        for (i, (pq, q)) in self.questions.iter().zip(&def.questions).enumerate() {
            if let Some(opts) = q.kind.options() {
                match (&pq.options, opts) {
                    (None, OptionsOrCount::Count(n)) => {
                        out.push(format!("questions[{i}]: no option labels for {n} options"))
                    }
                    (Some(labels), o) if labels.len() as u64 != o.len() => out.push(format!(
                        "questions[{i}]: {} option labels for {} options",
                        labels.len(),
                        o.len()
                    )),
                    _ => {}
                }
            }
            if let QuestionKind::Rating {
                scale: RatingScale::Count(n),
                ..
            } = &q.kind
            {
                match &pq.rating_labels {
                    Some(labels) if labels.len() as u64 != *n => out.push(format!(
                        "questions[{i}]: {} rating labels for {n} levels",
                        labels.len()
                    )),
                    None => out.push(format!(
                        "questions[{i}]: no ratingLabels for a {n}-level scale (SHOULD be present)"
                    )),
                    _ => {}
                }
            }
        }
        out
    }

    /// Option label `option` of question `question`, if the document has it.
    pub fn option_label(&self, question: usize, option: u64) -> Option<&str> {
        self.questions
            .get(question)?
            .options
            .as_ref()?
            .get(usize::try_from(option).ok()?)
            .map(String::as_str)
    }
}
