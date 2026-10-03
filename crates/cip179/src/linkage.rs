//! Governance action linkage (CIP-179 "Governance Action Linkage"): a governance action's
//! CIP-108 anchor carries `body.cip179 = {specVersion, kind: "survey-link", surveyTxId,
//! surveyIndex}`.
//!
//! This module parses that object. Resolving anchors (fetching, hash-checking) is the data
//! source's job; it hands the tally [`crate::chain::LinkedAction`]s, and the tally applies the
//! two remaining rules: the survey exists, and its `end_epoch` equals the action's expiry epoch
//! (otherwise the survey is not attached and stays valid standalone).

use serde_json::Value;

use crate::model::{Hash32, SurveyRef, SPEC_VERSION};

/// `body.cip179.kind` of a survey link.
pub const SURVEY_LINK_KIND: &str = "survey-link";

/// A parsed survey link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurveyLink {
    /// The survey the action links to.
    pub survey: SurveyRef,
    /// The declared `specVersion` (advisory).
    pub spec_version: i64,
    /// Non-fatal findings (e.g. a `specVersion` other than 5).
    pub warnings: Vec<String>,
}

impl SurveyLink {
    /// Parses a bare `cip179` link object (the shape of
    /// `schemas/governance-action-anchor-survey-link.schema.json`).
    ///
    /// Rules: `kind` MUST be `"survey-link"`; `surveyTxId` is 64 hex digits (compared
    /// case-insensitively); `surveyIndex` is an integer in `0..=65535` — "a missing or malformed
    /// index is a broken link (reject it), never a fallback to 0"; `specVersion` must be an
    /// integer (a value other than 5 is reported as a warning, not rejected).
    pub fn from_link_object(v: &Value) -> Result<SurveyLink, String> {
        let obj = v.as_object().ok_or("survey link must be a JSON object")?;
        let spec_version = obj
            .get("specVersion")
            .and_then(Value::as_i64)
            .ok_or("specVersion must be an integer")?;
        match obj.get("kind").and_then(Value::as_str) {
            Some(SURVEY_LINK_KIND) => {}
            other => {
                return Err(format!(
                    "kind must be \"{SURVEY_LINK_KIND}\", got {other:?}"
                ))
            }
        }
        let tx = obj
            .get("surveyTxId")
            .and_then(Value::as_str)
            .ok_or("surveyTxId must be a string")?;
        if tx.len() != 64 {
            return Err("surveyTxId must be 64 hex digits".into());
        }
        let tx_id =
            Hash32::from_hex(&tx.to_ascii_lowercase()).map_err(|e| format!("surveyTxId: {e}"))?;
        let index = obj
            .get("surveyIndex")
            .and_then(Value::as_u64)
            .ok_or("surveyIndex must be a non-negative integer (no fallback to 0)")?;
        let index =
            u16::try_from(index).map_err(|_| format!("surveyIndex {index} exceeds 65535"))?;
        let mut warnings = Vec::new();
        if spec_version != SPEC_VERSION as i64 {
            warnings.push(format!(
                "specVersion {spec_version}; this implementation follows v{SPEC_VERSION}"
            ));
        }
        Ok(SurveyLink {
            survey: SurveyRef { tx_id, index },
            spec_version,
            warnings,
        })
    }

    /// Parses the link inside a CIP-108 anchor document (`body.cip179`).
    pub fn from_cip108_anchor(doc: &Value) -> Result<SurveyLink, String> {
        let link = doc
            .get("body")
            .ok_or("missing CIP-108 body")?
            .get("cip179")
            .ok_or("missing body.cip179 survey link")?;
        Self::from_link_object(link)
    }
}

/// Authoring-side check: does the anchor's `@context` map the CIP-179 terms, so that
/// `body.cip179` survives JSON-LD canonicalisation and is covered by the author witness
/// (CIP-179 "CIP-179 @context terms")? Requires a `CIP179` namespace at the context root and a
/// `cip179` term with all four sub-terms inside the `body` context.
pub fn anchor_context_maps_cip179_terms(doc: &Value) -> bool {
    let Some(ctx) = doc.get("@context").and_then(Value::as_object) else {
        return false;
    };
    if !ctx
        .get("CIP179")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        return false;
    }
    let Some(term) = ctx
        .get("body")
        .and_then(|b| b.get("@context"))
        .and_then(|b| b.get("cip179"))
        .and_then(|t| t.get("@context"))
        .and_then(Value::as_object)
    else {
        return false;
    };
    ["specVersion", "kind", "surveyTxId", "surveyIndex"]
        .iter()
        .all(|k| {
            term.get(*k)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_link() {
        let tx = "BB".repeat(32);
        let l = SurveyLink::from_link_object(
            &json!({"specVersion": 5, "kind": "survey-link", "surveyTxId": tx, "surveyIndex": 0}),
        )
        .unwrap();
        assert_eq!(l.survey.tx_id.to_hex(), "bb".repeat(32));
        assert!(l.warnings.is_empty());
        let ok = |v: serde_json::Value| SurveyLink::from_link_object(&v);
        assert!(ok(json!({"specVersion": 5, "kind": "survey", "surveyTxId": "bb".repeat(32), "surveyIndex": 0})).is_err());
        assert!(ok(json!({"specVersion": 5, "kind": "survey-link", "surveyTxId": "bb".repeat(31), "surveyIndex": 0})).is_err());
        assert!(ok(
            json!({"specVersion": 5, "kind": "survey-link", "surveyTxId": "bb".repeat(32)})
        )
        .is_err());
        assert!(ok(json!({"specVersion": 5, "kind": "survey-link", "surveyTxId": "bb".repeat(32), "surveyIndex": -1})).is_err());
        assert!(ok(json!({"specVersion": 5, "kind": "survey-link", "surveyTxId": "bb".repeat(32), "surveyIndex": "0"})).is_err());
        assert!(ok(json!({"specVersion": 5, "kind": "survey-link", "surveyTxId": "bb".repeat(32), "surveyIndex": 70000})).is_err());
        assert!(ok(
            json!({"kind": "survey-link", "surveyTxId": "bb".repeat(32), "surveyIndex": 0})
        )
        .is_err());
        let v6 = ok(json!({"specVersion": 6, "kind": "survey-link", "surveyTxId": "bb".repeat(32), "surveyIndex": 2})).unwrap();
        assert_eq!(v6.survey.index, 2);
        assert_eq!(v6.warnings.len(), 1);
    }

    #[test]
    fn anchor_document() {
        let doc = json!({
            "@context": {
                "CIP179": "https://github.com/cardano-foundation/CIPs/blob/master/CIP-0179/README.md#",
                "body": {"@context": {"cip179": {"@id": "CIP179:link", "@context": {
                    "specVersion": "CIP179:specVersion", "kind": "CIP179:kind",
                    "surveyTxId": "CIP179:surveyTxId", "surveyIndex": "CIP179:surveyIndex"}}}}
            },
            "body": {"title": "t", "cip179": {"specVersion": 5, "kind": "survey-link", "surveyTxId": "aa".repeat(32), "surveyIndex": 1}}
        });
        assert!(anchor_context_maps_cip179_terms(&doc));
        assert_eq!(
            SurveyLink::from_cip108_anchor(&doc).unwrap().survey.index,
            1
        );
        let mut no_ctx = doc.clone();
        no_ctx["@context"]["body"]["@context"]["cip179"]["@context"]
            .as_object_mut()
            .unwrap()
            .remove("surveyIndex");
        assert!(!anchor_context_maps_cip179_terms(&no_ctx));
        assert!(SurveyLink::from_cip108_anchor(&json!({"body": {}})).is_err());
    }
}
