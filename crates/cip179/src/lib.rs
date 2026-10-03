//! CIP-179 v5 ("On-Chain Surveys and Polls", label 17) codec, validation and tally, with the
//! personhood eligibility rule of `docs/SPEC.md` §7–8.
//!
//! Persons answer surveys with the ordinary Keyholder role (4) and a fresh payment key `kh` per
//! survey, proven by mechanism A (`kh` in `required_signers`); a `pop_attest` withdrawal,
//! normally in the same transaction and otherwise in any valid transaction after the survey
//! definition up to `end_epoch` (SPEC §7–8), attests that a holder of a personhood credential
//! bound `kh` to the survey under a per-survey nullifier ([CGLMPS26] §2.3, SPEC §5). The only
//! wire addition is the optional survey-definition key 9 `personhood_policy` (SPEC §7);
//! `spec_version` stays 5.
//!
//! This crate has no cryptography of its own: the ledger has verified each attestation's
//! Groth16 proof by the time a valid transaction is on chain, so the tally only applies the
//! counting rule of SPEC §8. What the ledger cannot tie to a survey is supplied by the caller
//! and compared by hash: the trusted deployment
//! ([`TallyConfig::accepted_deployment`], without which the personhood rule does not run) and,
//! per listed registry entry ([`LedgerView::issuer_entry`]), the issuer authorization (reported
//! only) and whether the entry's datum satisfies the `Register` rules of SPEC §6.1 (a violation
//! makes the deployment unaccepted, SPEC §8 rule 5).
//!
//! Layers, bottom up:
//!
//! | module | content |
//! |---|---|
//! | [`metadatum`], [`cbor`] | `transaction_metadatum` values; strict CBOR decoding (definite and indefinite lengths), RFC 8949 §4.2.1 deterministic encoding |
//! | [`json`] | the CIP-179 test-vector JSON form (schema-directed) and the cardano-cli detailed schema |
//! | [`model`], [`codec`] | typed CIP-179 v5 payloads (plus key 9) and their lossless conversion to/from metadata |
//! | [`validate`] | the MUST/SHOULD rules of the CIP-179 README that need no chain data |
//! | [`chain`], [`proof`], [`linkage`], [`presentation`] | chain-data input model, [`LedgerView`], credential proofs (mechanisms A and B), governance links, external presentation documents |
//! | [`tally`], [`aggregate`], [`report`], [`render`] | the tally, per-question aggregation, [`SurveyReport`] and its Markdown/HTML renderings |
//!
//! Typical use (a data source builds [`ChainTx`] values from an indexer):
//!
//! ```
//! use cip179::{tally_survey, ChainTx, StaticLedger, SurveyRef, TallyConfig};
//! # let txs: Vec<ChainTx> = vec![];
//! # let survey = SurveyRef { tx_id: cip179::Hash([0u8; 32]), index: 0 };
//! let report = tally_survey(&txs, &survey, &StaticLedger::default(), &TallyConfig::default()).unwrap();
//! let html = report.render_html();
//! # assert!(html.starts_with("<!doctype html>"));
//! ```
//!
//! References: `docs/references/CIP-0179-v5/README.md` (CIP-179 v5, commit 5af1ccf6),
//! `docs/SPEC.md`, [CGLMPS26].
//!
//! [CGLMPS26]: https://eprint.iacr.org/2026/333

#![warn(missing_docs)]

pub mod aggregate;
pub mod cbor;
pub mod chain;
pub mod codec;
pub mod hashing;
pub mod json;
pub mod linkage;
pub mod metadatum;
pub mod model;
pub mod presentation;
pub mod proof;
pub mod render;
pub mod report;
mod serde_util;
pub mod tally;
pub mod validate;

pub use chain::{
    AcceptedDeployment, AttestationRecord, ChainTx, EntryDatumCheck, GovActionId,
    IssuerEntryStatus, LedgerView, LinkedAction, Membership, NativeScript, NativeScriptWitness,
    RoleMembership, StaticLedger, TallyConfig, UndecodableMetadatum, UndecodableNativeScript, Vote,
    VoteRecord,
};
pub use codec::{decode_payload_items, decode_sealed_plaintext, peek_response_survey_ref};
pub use json::{
    generic_from_vector_json, metadata_from_vector_json, metadata_to_detailed_json,
    metadata_to_vector_json, metadatum_to_vector_json, payload_from_vector_json, JsonError,
};
pub use linkage::SurveyLink;
pub use metadatum::{
    decode_metadata, decode_metadata_hex, decode_metadata_label, encode_metadata, metadata_label,
    metadata_label_cbor, MetaInt, Metadatum, CIP179_LABEL, MAX_BOUNDED_LEN,
};
pub use model::*;
pub use presentation::ExternalPresentation;
pub use proof::{ProofFailure, ProofMethod};
pub use report::*;
pub use tally::{ruleset, tally_all, tally_survey, ChainIndex, TallyError};
pub use validate::{
    check_record_encoding, has_errors, validate_answers, validate_definition, validate_response,
    Problem, ProblemCode, Severity,
};
