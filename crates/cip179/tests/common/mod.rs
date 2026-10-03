//! Fixtures shared by the integration tests.
#![allow(dead_code)]

use std::path::PathBuf;

use cip179::*;

/// `docs/references/CIP-0179-v5/examples` of this repository.
pub fn examples_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/references/CIP-0179-v5/examples")
}

/// Raw bytes of an example file.
pub fn example_bytes(name: &str) -> Vec<u8> {
    std::fs::read(examples_dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// An example file as JSON.
pub fn example_json(name: &str) -> serde_json::Value {
    serde_json::from_slice(&example_bytes(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The label-17 metadatum of an example file (schema-directed conversion).
pub fn example_metadatum(name: &str) -> Metadatum {
    let entries = metadata_from_vector_json(&example_json(name)).unwrap();
    metadata_label(&entries, CIP179_LABEL)
        .expect("label 17")
        .clone()
}

/// The typed payload of an example file.
pub fn example_payload(name: &str) -> Payload {
    Payload::from_metadatum(&example_metadatum(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The single definition of a definitions example.
pub fn example_definition(name: &str) -> SurveyDefinition {
    match example_payload(name) {
        Payload::Definitions(mut ds) => ds.remove(0),
        other => panic!("{name} is not a definitions payload: {other:?}"),
    }
}

/// The single response of a responses example.
pub fn example_response(name: &str) -> SurveyResponse {
    match example_payload(name) {
        Payload::Responses(mut rs) => rs.remove(0),
        other => panic!("{name} is not a responses payload: {other:?}"),
    }
}

pub fn h28(b: u8) -> Hash28 {
    Hash([b; 28])
}

pub fn h32(b: u8) -> Hash32 {
    Hash([b; 32])
}

pub fn hex32(s: &str) -> Hash32 {
    Hash32::from_hex(s).unwrap()
}

/// A valid transaction at `(slot, tx_index)` in `epoch` (block height = slot).
pub fn tx(hash: Hash32, slot: u64, tx_index: u32, epoch: u64) -> ChainTx {
    ChainTx::new(hash, slot, slot, tx_index, epoch)
}

/// `tx` carrying `payload` under label 17 and signed by `signers`.
pub fn payload_tx(
    hash: Hash32,
    slot: u64,
    tx_index: u32,
    epoch: u64,
    payload: &Payload,
    signers: &[Hash28],
) -> ChainTx {
    let mut t = tx(hash, slot, tx_index, epoch);
    t.metadata_17 = Some(payload.to_metadatum());
    t.required_signers = signers.to_vec();
    t
}

/// The owner key hash used by every example definition.
pub fn example_owner() -> Hash28 {
    Hash28::from_hex(&"cd".repeat(28)).unwrap()
}

/// A Keyholder response with one single-choice answer.
pub fn keyholder_response(survey: SurveyRef, kh: Hash28, option: u64) -> SurveyResponse {
    SurveyResponse {
        spec_version: SPEC_VERSION,
        survey_ref: survey,
        role: Role::Keyholder,
        credential: Credential::Key(kh),
        answers: ResponseAnswers::Public(vec![AnswerItem::SingleChoice {
            question: 0,
            option,
        }]),
        rationale: None,
        unknown_entries: vec![],
    }
}

/// A tally configuration without an accepted deployment (the personhood rule fails closed).
pub fn config(current_epoch: u64) -> TallyConfig {
    TallyConfig {
        current_epoch: Some(current_epoch),
        label: Some("test".into()),
        generated_at: None,
        accepted_deployment: None,
    }
}

/// Option counts of question `q` of `role`, in option order.
pub fn single_choice_counts(report: &SurveyReport, role: Role, q: usize) -> Vec<u64> {
    let t = report
        .role(role)
        .unwrap_or_else(|| panic!("no tally for {role}"));
    match &t.questions[q].result {
        QuestionResult::SingleChoice { options, .. } => options.iter().map(|o| o.count).collect(),
        other => panic!("not single-choice: {other:?}"),
    }
}

pub fn counted_ids(report: &SurveyReport) -> Vec<ResponseId> {
    report
        .audit
        .iter()
        .filter(|e| e.counted)
        .map(|e| e.id)
        .collect()
}

pub fn reason_of(report: &SurveyReport, id: ResponseId) -> Option<ExclusionReason> {
    report
        .audit_entry(&id)
        .unwrap_or_else(|| panic!("no audit entry {id}"))
        .reason
        .clone()
}
