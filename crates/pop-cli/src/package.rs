//! The vote package a voter hands to a relayer (`vote prepare`, `vote change` → `relay build`).
//!
//! A package carries everything the relayer needs to build the vote transaction and nothing
//! secret: the CIP-179 Keyholder response (the label-17 metadata, as the CBOR of `{17: payload}`
//! for `--metadata-cbor-file`), the per-survey key hash `kh` to require as signer (mechanism A),
//! the day `today` the validity interval must lie in (SPEC §6.2 rule 4), and, for a first vote,
//! the `pop_attest` withdraw redeemer `[Attestation]` (SPEC §6.2) as CBOR for
//! `--withdrawal-reference-tx-in-redeemer-cbor-file`. A vote change (`vote change`) carries no
//! attestation: the key is already bound to the nullifier (SPEC §8 rule 3).
//!
//! JSON form (version 1):
//!
//! ```json
//! {"version": 1, "kind": "pop-vote-package",
//!  "survey": {"tx_id": "<hex32>", "index": 0}, "voter_kh": "<hex28>", "today": 20729,
//!  "response_metadata_cbor": "<hex>",
//!  "attestation": {"registry_policy": "<hex28>", "issuer": "<hex32>", "nullifier": "<BE32 hex>",
//!                  "redeemer_cbor": "<hex>", "entry": { …pop-core Attestation JSON… }},
//!  "created_at": "2026-10-03T01:20:00Z"}
//! ```
//!
//! [`VotePackage::check`] verifies that the parts agree with each other; the relayer additionally
//! verifies the proof against the on-chain registry datum before paying for the transaction.

use anyhow::{anyhow, bail, ensure, Context, Result};
use cip179::{AnswerItem, Credential, Hash, Hash28, Hash32, Payload, ResponseAnswers, Role, SurveyRef, SurveyResponse, SPEC_VERSION};
use pop_core::plutus::{redeemer_from_plutus, redeemer_to_plutus};
use pop_core::{Attestation, PlutusData};
use serde::{Deserialize, Serialize};

/// [`VotePackage::version`].
pub const PACKAGE_VERSION: u32 = 1;
/// [`VotePackage::kind`].
pub const PACKAGE_KIND: &str = "pop-vote-package";

/// A vote package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VotePackage {
    /// [`PACKAGE_VERSION`].
    pub version: u32,
    /// [`PACKAGE_KIND`].
    pub kind: String,
    /// The survey.
    pub survey: SurveyRef,
    /// `kh`: the per-survey payment key hash (response credential `[0, kh]`).
    pub voter_kh: Hash28,
    /// Day number the transaction's validity interval must lie in (for an attestation).
    pub today: u32,
    /// Hex CBOR of `{17: [1, [response]]}`.
    pub response_metadata_cbor: String,
    /// The attestation (first vote) or `None` (vote change).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<PackageAttestation>,
    /// Creation time (ISO 8601).
    pub created_at: String,
}

/// The attestation part of a package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageAttestation {
    /// `R`, the registry policy the `pop_attest` instance was applied to.
    pub registry_policy: Hash28,
    /// The issuer entry's NFT asset name (`Attestation.issuer`).
    pub issuer: Hash32,
    /// The nullifier, `BE32`.
    pub nullifier: Hash32,
    /// Hex CBOR of the redeemer `[entry]`.
    pub redeemer_cbor: String,
    /// The redeemer entry.
    pub entry: Attestation,
}

/// The Keyholder response of a person (SPEC §7): role 4, credential `[0, kh]`, public answers.
pub fn keyholder_response(survey: SurveyRef, kh: Hash28, answers: Vec<AnswerItem>) -> SurveyResponse {
    SurveyResponse {
        spec_version: SPEC_VERSION,
        survey_ref: survey,
        role: Role::Keyholder,
        credential: Credential::Key(kh),
        answers: ResponseAnswers::Public(answers),
        rationale: None,
        unknown_entries: vec![],
    }
}

/// `{17: [1, [response]]}` as deterministic CBOR.
pub fn response_metadata_cbor(response: &SurveyResponse) -> Vec<u8> {
    Payload::Responses(vec![response.clone()]).to_metadata_cbor()
}

/// The single response of `{17: [1, [response]]}` metadata CBOR.
pub fn decode_single_response(metadata_cbor: &[u8]) -> Result<SurveyResponse> {
    let entries = cip179::decode_metadata(metadata_cbor).map_err(|e| anyhow!("response metadata: {e}"))?;
    ensure!(entries.len() == 1 && entries[0].0 == cip179::CIP179_LABEL, "response metadata must hold exactly label 17");
    match Payload::from_metadata(&entries).map_err(|e| anyhow!("response metadata: {e}"))? {
        Payload::Responses(mut rs) if rs.len() == 1 => Ok(rs.remove(0)),
        Payload::Responses(rs) => bail!("expected one response, found {}", rs.len()),
        other => bail!("expected a responses payload (tag 1), found tag {}", other.tag()),
    }
}

/// `BE32` of a nullifier.
pub fn nullifier_be32(entry: &Attestation) -> Result<Hash32> {
    let hex = pop_core::encoding::serde_be32::to_hex(&entry.nullifier).map_err(|e| anyhow!(e))?;
    Hash32::from_hex(&hex).map_err(|e| anyhow!(e))
}

impl VotePackage {
    /// A package for `response` (whose credential must be `[0, kh]`), with or without an
    /// attestation; checked with [`VotePackage::check`].
    pub fn new(
        response: &SurveyResponse,
        today: u32,
        attestation: Option<(Attestation, Hash28)>,
        created_at: String,
    ) -> Result<VotePackage> {
        let Credential::Key(kh) = response.credential else { bail!("a person responds with a key credential [0, kh]") };
        let attestation = match attestation {
            None => None,
            Some((entry, registry_policy)) => {
                let redeemer = redeemer_to_plutus(std::slice::from_ref(&entry))?;
                Some(PackageAttestation {
                    registry_policy,
                    issuer: Hash(entry.issuer),
                    nullifier: nullifier_be32(&entry)?,
                    redeemer_cbor: redeemer.to_cbor_hex(),
                    entry,
                })
            }
        };
        let p = VotePackage {
            version: PACKAGE_VERSION,
            kind: PACKAGE_KIND.into(),
            survey: response.survey_ref,
            voter_kh: kh,
            today,
            response_metadata_cbor: hex::encode(response_metadata_cbor(response)),
            attestation,
            created_at,
        };
        p.check()?;
        Ok(p)
    }

    /// The metadata CBOR.
    pub fn response_metadata(&self) -> Result<Vec<u8>> {
        hex::decode(self.response_metadata_cbor.trim()).context("response_metadata_cbor is not hex")
    }

    /// The decoded response.
    pub fn response(&self) -> Result<SurveyResponse> {
        decode_single_response(&self.response_metadata()?)
    }

    /// The redeemer CBOR, if the package carries an attestation.
    pub fn redeemer_cbor(&self) -> Result<Option<Vec<u8>>> {
        self.attestation.as_ref().map(|a| hex::decode(a.redeemer_cbor.trim()).context("redeemer_cbor is not hex")).transpose()
    }

    /// Consistency of the parts: version and kind; the metadata holds exactly one CIP-179 v5
    /// Keyholder response to `survey` by `[0, voter_kh]` with public answers; and the
    /// attestation, if any, is the single entry of the redeemer, for this survey, key, day,
    /// issuer and nullifier, within the on-chain ranges (SPEC §6.2 item 2).
    pub fn check(&self) -> Result<()> {
        ensure!(self.version == PACKAGE_VERSION, "unsupported package version {} (expected {PACKAGE_VERSION})", self.version);
        ensure!(self.kind == PACKAGE_KIND, "not a vote package (kind {:?})", self.kind);
        let r = self.response()?;
        ensure!(r.spec_version == SPEC_VERSION, "response spec_version {} (expected {SPEC_VERSION})", r.spec_version);
        ensure!(r.survey_ref == self.survey, "the response names survey {}, the package {}", r.survey_ref, self.survey);
        ensure!(r.role == Role::Keyholder, "the response role is {}, not keyholder", r.role.name());
        ensure!(r.credential == Credential::Key(self.voter_kh), "the response credential {} is not [0, voter_kh]", r.credential);
        match &r.answers {
            ResponseAnswers::Public(items) if !items.is_empty() => {}
            ResponseAnswers::Public(_) => bail!("the response carries no answer"),
            ResponseAnswers::Sealed(_) => bail!("sealed responses are not supported by this tool"),
        }
        if let Some(a) = &self.attestation {
            let e = &a.entry;
            e.validate().context("attestation entry")?;
            let decoded = redeemer_from_plutus(&PlutusData::from_cbor(&self.redeemer_cbor()?.expect("attestation present"))?)?;
            ensure!(decoded.len() == 1 && decoded[0] == *e, "the redeemer is not [entry]");
            ensure!(Hash(e.voter) == self.voter_kh, "the attestation binds another key (voter {})", hex::encode(e.voter));
            ensure!(
                Hash(e.survey_tx_id) == self.survey.tx_id && e.survey_index == self.survey.index as u64,
                "the attestation is for another survey"
            );
            ensure!(e.today == self.today as u64, "the attestation is for day {}, the package for day {}", e.today, self.today);
            ensure!(Hash(e.issuer) == a.issuer, "issuer mismatch");
            ensure!(nullifier_be32(e)? == a.nullifier, "nullifier mismatch");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;

    fn survey() -> SurveyRef {
        SurveyRef { tx_id: Hash([0x84; 32]), index: 0 }
    }

    /// A redeemer entry with a real `H(ctx)` hint and placeholder proof bytes (the package
    /// checks never verify the proof).
    fn entry(kh: Hash28, today: u64) -> Attestation {
        let s = pop_core::SurveyRef { tx_id: survey().tx_id.0, index: survey().index };
        let (_, hint) = pop_core::statement::h_ctx_with_hint(&s).unwrap();
        Attestation {
            survey_tx_id: s.tx_id,
            survey_index: 0,
            issuer: [0x9f; 32],
            voter: kh.0,
            today,
            nullifier: BigUint::from(12345u32),
            h2c: hint,
            proof_a: [1; 48],
            proof_b: [2; 96],
            proof_c: [3; 48],
        }
    }

    fn response(kh: Hash28) -> SurveyResponse {
        keyholder_response(survey(), kh, vec![AnswerItem::SingleChoice { question: 0, option: 1 }])
    }

    #[test]
    fn package_round_trip_with_and_without_attestation() {
        let kh = Hash([0xdc; 28]);
        let p = VotePackage::new(&response(kh), 20729, Some((entry(kh, 20729), Hash([0x7e; 28]))), "t".into()).unwrap();
        let json = serde_json::to_string_pretty(&p).unwrap();
        let back: VotePackage = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
        back.check().unwrap();
        assert_eq!(back.response().unwrap(), response(kh));
        assert_eq!(p.attestation.as_ref().unwrap().nullifier.to_hex(), format!("{:064x}", 12345));
        // the redeemer is the pop-core encoding of [entry]
        let red = p.redeemer_cbor().unwrap().unwrap();
        assert_eq!(red, redeemer_to_plutus(&[entry(kh, 20729)]).unwrap().to_cbor());
        // the metadata is {17: [1, [response]]}
        let meta = p.response_metadata().unwrap();
        assert_eq!(meta[0], 0xa1, "a one-entry map");
        assert_eq!(meta[1], 0x11, "label 17");
        // a vote change carries no attestation
        let change = VotePackage::new(&response(kh), 20730, None, "t".into()).unwrap();
        assert!(change.attestation.is_none());
        assert!(!serde_json::to_string(&change).unwrap().contains("attestation"));
        assert_eq!(change.redeemer_cbor().unwrap(), None);
    }

    #[test]
    fn inconsistent_packages_are_rejected() {
        let kh = Hash([0xdc; 28]);
        let other = Hash([0xdd; 28]);
        let policy = Hash([0x7e; 28]);
        let err = |r: Result<VotePackage>| r.unwrap_err().to_string();
        assert!(err(VotePackage::new(&response(kh), 20729, Some((entry(other, 20729), policy)), "t".into())).contains("another key"));
        assert!(err(VotePackage::new(&response(kh), 20730, Some((entry(kh, 20729), policy)), "t".into())).contains("day"));
        let mut e = entry(kh, 20729);
        e.survey_index = 1;
        assert!(err(VotePackage::new(&response(kh), 20729, Some((e, policy)), "t".into())).contains("another survey"));
        let mut e = entry(kh, 20729);
        e.today = 1 << 32;
        assert!(VotePackage::new(&response(kh), 20729, Some((e, policy)), "t".into()).is_err(), "today out of range");
        // tampering with the JSON is caught by check()
        let p = VotePackage::new(&response(kh), 20729, Some((entry(kh, 20729), policy)), "t".into()).unwrap();
        let mut t = p.clone();
        t.voter_kh = other;
        assert!(err(Ok(t).and_then(|t| t.check().map(|_| t))).contains("credential"));
        let mut t = p.clone();
        t.attestation.as_mut().unwrap().redeemer_cbor = redeemer_to_plutus(&[entry(kh, 20729), entry(kh, 20729)]).unwrap().to_cbor_hex();
        assert!(err(Ok(t).and_then(|t| t.check().map(|_| t))).contains("not [entry]"));
        let mut t = p.clone();
        t.survey.index = 2;
        assert!(t.check().is_err());
        let mut t = p;
        t.response_metadata_cbor = hex::encode(Payload::Responses(vec![response(kh), response(kh)]).to_metadata_cbor());
        assert!(err(Ok(t).and_then(|t| t.check().map(|_| t))).contains("one response"));
    }
}
