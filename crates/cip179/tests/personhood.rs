//! The personhood eligibility rule of SPEC §8 (v1.1: accepted deployment, attestations after
//! the definition, issuer authorization reporting; v1.2: a listed registry entry that violates
//! SPEC §6.1 makes the deployment unaccepted) and the key-9 encoding of SPEC §7.

mod common;

use cip179::*;
use common::*;

const VERIFIER: u8 = 0x50;
const CIRCUIT: u8 = 0xc1;
const REGISTRY: u8 = 0x70;
const END_EPOCH: u64 = 20;

fn issuer(asset: u8) -> IssuerRef {
    IssuerRef {
        registry_policy: h28(REGISTRY),
        asset_name: h32(asset),
    }
}

fn policy() -> PersonhoodPolicy {
    PersonhoodPolicy {
        script_hash: h28(VERIFIER),
        circuit_id: h32(CIRCUIT),
        issuers: vec![issuer(0x01), issuer(0x02)],
        sybil_model: 0,
    }
}

/// The deployment `policy()` names.
fn deployment() -> AcceptedDeployment {
    AcceptedDeployment {
        verifier_script_hash: h28(VERIFIER),
        circuit_id: h32(CIRCUIT),
        registry_policy: h28(REGISTRY),
    }
}

/// A closed-survey configuration (current epoch past end_epoch) accepting `dep`.
fn config_with(dep: Option<AcceptedDeployment>) -> TallyConfig {
    TallyConfig {
        accepted_deployment: dep,
        ..config(END_EPOCH + 1)
    }
}

/// A survey with key 9: Keyholder and DRep eligible, one single-choice question.
fn definition(policy: Option<PersonhoodPolicyEntry>, roles: Vec<Role>) -> SurveyDefinition {
    SurveyDefinition {
        spec_version: SPEC_VERSION,
        owner: Credential::Key(h28(0xcd)),
        title: "One person, one vote".into(),
        description: "Info action signal".into(),
        eligible_roles: roles,
        end_epoch: END_EPOCH,
        submission_mode: SubmissionMode::Public,
        questions: vec![Question {
            prompt: "Approve?".into(),
            kind: QuestionKind::SingleChoice {
                options: OptionsOrCount::Options(vec!["yes".into(), "no".into()]),
            },
            required: true,
        }],
        content_anchor: None,
        personhood_policy: policy,
        unknown_entries: vec![],
    }
}

/// A canonical BE32 nullifier (the top byte below q's 0x73).
fn nullifier(b: u8) -> Hash32 {
    let mut n = [b; 32];
    n[0] = 0x01;
    Hash(n)
}

struct World {
    survey: SurveyRef,
    txs: Vec<ChainTx>,
    next: u8,
}

impl World {
    /// The definition at slot 100, index 0, epoch 10.
    fn new(def: SurveyDefinition) -> World {
        World::at(def, 100, 0)
    }

    /// The definition at `(slot, tx_index)` in epoch 10.
    fn at(def: SurveyDefinition, slot: u64, tx_index: u32) -> World {
        let id = h32(0xd0);
        World {
            survey: SurveyRef {
                tx_id: id,
                index: 0,
            },
            txs: vec![payload_tx(
                id,
                slot,
                tx_index,
                10,
                &Payload::Definitions(vec![def]),
                &[h28(0xcd)],
            )],
            next: 1,
        }
    }

    fn hash(&mut self) -> Hash32 {
        self.next += 1;
        h32(self.next)
    }

    fn attestation(
        &self,
        n: Hash32,
        kh: Hash28,
        issuer: IssuerRef,
        verifier: Hash28,
        entry_index: u32,
    ) -> AttestationRecord {
        AttestationRecord {
            verifier_script_hash: verifier,
            survey_tx_id: self.survey.tx_id,
            survey_index: self.survey.index,
            issuer_policy: issuer.registry_policy,
            issuer_asset: issuer.asset_name,
            voter_kh: kh,
            nullifier: n,
            today: 20_000,
            entry_index,
        }
    }

    /// A vote transaction (the SPEC §7 shape): a Keyholder response by `kh`, signed by `kh`,
    /// carrying an attestation for `(survey, kh)` with nullifier `n`.
    fn vote(&mut self, slot: u64, epoch: u64, kh: Hash28, n: Hash32, option: u64) -> ResponseId {
        let a = self.attestation(n, kh, issuer(0x01), h28(VERIFIER), 0);
        self.vote_with(slot, epoch, kh, Some(a), option)
    }

    fn vote_with(
        &mut self,
        slot: u64,
        epoch: u64,
        kh: Hash28,
        att: Option<AttestationRecord>,
        option: u64,
    ) -> ResponseId {
        let hash = self.hash();
        let mut t = payload_tx(
            hash,
            slot,
            0,
            epoch,
            &Payload::Responses(vec![keyholder_response(self.survey, kh, option)]),
            &[kh],
        );
        t.attestations.extend(att);
        self.txs.push(t);
        ResponseId {
            tx_hash: hash,
            response_index: 0,
        }
    }

    /// An attestation-only transaction (the attestation MAY precede the response).
    fn attest(&mut self, slot: u64, epoch: u64, atts: Vec<AttestationRecord>) -> Hash32 {
        self.attest_at(slot, 0, epoch, atts)
    }

    /// [`World::attest`] at a given index in the block.
    fn attest_at(
        &mut self,
        slot: u64,
        tx_index: u32,
        epoch: u64,
        atts: Vec<AttestationRecord>,
    ) -> Hash32 {
        let hash = self.hash();
        let mut t = tx(hash, slot, tx_index, epoch);
        t.required_signers = atts.iter().map(|a| a.voter_kh).collect();
        t.attestations = atts;
        self.txs.push(t);
        hash
    }

    /// Tally with the accepted deployment and no ledger data.
    fn tally(&self) -> SurveyReport {
        self.tally_with(&StaticLedger::default())
    }

    /// Tally with the accepted deployment.
    fn tally_with(&self, ledger: &dyn LedgerView) -> SurveyReport {
        self.tally_config(ledger, &config_with(Some(deployment())))
    }

    fn tally_config(&self, ledger: &dyn LedgerView, config: &TallyConfig) -> SurveyReport {
        tally_survey(&self.txs, &self.survey, ledger, config).unwrap()
    }
}

fn personhood(r: &SurveyReport) -> &PersonhoodReport {
    r.personhood.as_ref().expect("personhood section")
}

fn verdict(r: &SurveyReport, id: ResponseId) -> Option<PersonhoodVerdict> {
    r.audit_entry(&id).unwrap().personhood.clone()
}

fn person_counts(r: &SurveyReport) -> Vec<u64> {
    match &personhood(r).questions[0].result {
        QuestionResult::SingleChoice { options, .. } => options.iter().map(|o| o.count).collect(),
        other => panic!("{other:?}"),
    }
}

fn status_of(p: &PersonhoodReport, tx: Hash32, entry: u32) -> AttestationStatus {
    p.attestation_audit
        .iter()
        .find(|a| a.tx.tx_hash == tx && a.entry_index == entry)
        .unwrap()
        .status
        .clone()
}

#[test]
fn attested_responses_count_once_per_person() {
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::DRep, Role::Keyholder],
    ));
    let a = w.vote(200, 11, h28(0xa1), nullifier(1), 0);
    let b = w.vote(210, 11, h28(0xa2), nullifier(2), 0);
    let c = w.vote(220, 12, h28(0xa3), nullifier(3), 1);
    let r = w.tally();
    assert_eq!(r.status, SurveyStatus::Final);
    let p = personhood(&r);
    assert_eq!(p.status, PersonhoodStatus::Applied);
    assert_eq!(
        (p.attestations_seen, p.attestations_accepted, p.persons),
        (3, 3, 3)
    );
    assert_eq!(p.counted_responses, 3);
    assert_eq!(person_counts(&r), vec![2, 1]);
    for id in [a, b, c] {
        assert!(matches!(
            verdict(&r, id),
            Some(PersonhoodVerdict::Counted { .. })
        ));
    }
    // The plain CIP-179 Keyholder tally agrees here, and DRep is reported separately.
    assert_eq!(single_choice_counts(&r, Role::Keyholder, 0), vec![2, 1]);
    assert_eq!(r.role(Role::DRep).unwrap().counted, 0);
    // Per-issuer breakdown: all three under issuer 1. The ledger view knows neither entry, so
    // both authorizations are unknown, each with a warning.
    assert_eq!(
        p.per_issuer,
        vec![
            IssuerBreakdown {
                issuer: issuer(0x01),
                authorization: EntryAuthorization::Unknown,
                ipk_x: None,
                datum_check: None,
                attestations: 3,
                persons: 3,
                eligible_keys: 3,
                counted_responses: 3
            },
            IssuerBreakdown {
                issuer: issuer(0x02),
                authorization: EntryAuthorization::Unknown,
                ipk_x: None,
                datum_check: None,
                attestations: 0,
                persons: 0,
                eligible_keys: 0,
                counted_responses: 0
            },
        ]
    );
    assert_eq!(p.warnings.len(), 2);
    assert_eq!(p.accepted_deployment, Some(deployment()));
    assert_eq!(p.reason, None);
}

/// SPEC §8.3: for each nullifier the latest attestation binds its voter.
#[test]
fn latest_attestation_wins() {
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let old = w.vote(200, 11, h28(0xa1), nullifier(1), 0);
    let new = w.vote(300, 12, h28(0xa2), nullifier(1), 1);
    let r = w.tally();
    let p = personhood(&r);
    assert_eq!(p.persons, 1);
    assert_eq!(p.eligible_keys.len(), 1);
    assert_eq!(p.eligible_keys[0].voter_kh, h28(0xa2));
    assert_eq!(p.counted_responses, 1);
    assert_eq!(person_counts(&r), vec![0, 1]);
    assert_eq!(
        verdict(&r, old),
        Some(PersonhoodVerdict::AttestationSuperseded)
    );
    assert!(matches!(
        verdict(&r, new),
        Some(PersonhoodVerdict::Counted { .. })
    ));
    assert_eq!(
        status_of(p, old.tx_hash, 0),
        AttestationStatus::Superseded {
            by_tx: new.tx_hash,
            by_entry: 0
        }
    );
    assert_eq!(status_of(p, new.tx_hash, 0), AttestationStatus::Binding);
    // Both keys are still ordinary Keyholder responses under CIP-179.
    assert_eq!(single_choice_counts(&r, Role::Keyholder, 0), vec![1, 1]);

    // Ordering inside one transaction: the higher entry index is later.
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let a1 = w.attestation(nullifier(1), h28(0xb1), issuer(0x01), h28(VERIFIER), 0);
    let a2 = w.attestation(nullifier(1), h28(0xb2), issuer(0x01), h28(VERIFIER), 1);
    w.attest(150, 10, vec![a2, a1]);
    let r1 = w.vote_with(200, 11, h28(0xb1), None, 0);
    let r2 = w.vote_with(210, 11, h28(0xb2), None, 0);
    let r = w.tally();
    assert_eq!(
        verdict(&r, r1),
        Some(PersonhoodVerdict::AttestationSuperseded)
    );
    assert!(matches!(
        verdict(&r, r2),
        Some(PersonhoodVerdict::Counted { .. })
    ));
}

/// SPEC §8.4 counts Keyholder responses only. An attested key that is also a registered DRep and
/// answers under both roles has two CIP-179 identities, so CIP-179 counts both responses; the
/// personhood tally counts one, keeping "one nullifier, at most one counted response".
#[test]
fn personhood_counts_only_the_keyholder_role() {
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::DRep, Role::Keyholder],
    ));
    let kh = h28(0xa1);
    let a = w.attestation(nullifier(1), kh, issuer(0x01), h28(VERIFIER), 0);
    w.attest(150, 10, vec![a]);
    let keyholder = w.vote_with(200, 11, kh, None, 0);
    let mut as_drep = keyholder_response(w.survey, kh, 1);
    as_drep.role = Role::DRep;
    let hash = w.hash();
    w.txs.push(payload_tx(
        hash,
        210,
        0,
        11,
        &Payload::Responses(vec![as_drep]),
        &[kh],
    ));
    let drep = ResponseId {
        tx_hash: hash,
        response_index: 0,
    };
    let ledger = StaticLedger::default()
        .with_member(Role::DRep, Credential::Key(kh), 0, None)
        .complete(Role::DRep);
    let r = w.tally_with(&ledger);
    // CIP-179: one response per (role, credential), both counted.
    assert!(r.audit_entry(&keyholder).unwrap().counted);
    assert!(r.audit_entry(&drep).unwrap().counted);
    assert_eq!(single_choice_counts(&r, Role::Keyholder, 0), vec![1, 0]);
    assert_eq!(single_choice_counts(&r, Role::DRep, 0), vec![0, 1]);
    // SPEC §8: the person counts once, through the Keyholder response.
    let p = personhood(&r);
    assert_eq!((p.persons, p.counted_responses), (1, 1));
    assert_eq!(person_counts(&r), vec![1, 0]);
    assert!(matches!(
        verdict(&r, keyholder),
        Some(PersonhoodVerdict::Counted { .. })
    ));
    assert_eq!(verdict(&r, drep), None);
    assert_eq!(p.eligible_keys[0].counted_response, Some(keyholder));
}

#[test]
fn unattested_key_is_excluded() {
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let attested = w.vote(200, 11, h28(0xa1), nullifier(1), 0);
    let bare = w.vote_with(210, 11, h28(0xa9), None, 1);
    let r = w.tally();
    // Valid under CIP-179 …
    assert!(r.audit_entry(&bare).unwrap().counted);
    assert_eq!(single_choice_counts(&r, Role::Keyholder, 0), vec![1, 1]);
    // … but not in the personhood tally.
    assert_eq!(verdict(&r, bare), Some(PersonhoodVerdict::NotAttested));
    assert!(matches!(
        verdict(&r, attested),
        Some(PersonhoodVerdict::Counted { .. })
    ));
    assert_eq!(personhood(&r).counted_responses, 1);
    assert_eq!(person_counts(&r), vec![1, 0]);
}

/// Two nullifiers binding one key: one eligible key, one counted response.
#[test]
fn two_nullifiers_attesting_the_same_key_count_once() {
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let kh = h28(0xa1);
    let a1 = w.attestation(nullifier(1), kh, issuer(0x01), h28(VERIFIER), 0);
    let a2 = w.attestation(nullifier(2), kh, issuer(0x02), h28(VERIFIER), 0);
    w.attest(150, 10, vec![a1]);
    w.attest(160, 10, vec![a2]);
    let id = w.vote_with(200, 11, kh, None, 0);
    // A second response by the same key supersedes the first under CIP-179 dedup.
    let id2 = w.vote_with(220, 11, kh, None, 1);
    let r = w.tally();
    let p = personhood(&r);
    assert_eq!(p.persons, 2);
    assert_eq!(p.eligible_keys.len(), 1);
    assert_eq!(p.eligible_keys[0].nullifiers.len(), 2);
    // Attributed to the issuer of the latest binding attestation.
    assert_eq!(p.eligible_keys[0].issuer, issuer(0x02));
    assert_eq!(p.eligible_keys[0].counted_response, Some(id2));
    assert_eq!(p.counted_responses, 1);
    assert_eq!(person_counts(&r), vec![0, 1]);
    assert!(matches!(
        reason_of(&r, id),
        Some(ExclusionReason::Superseded { .. })
    ));
    assert_eq!(p.per_issuer[0].persons, 1);
    assert_eq!(p.per_issuer[1].persons, 1);
    assert_eq!(p.per_issuer[1].counted_responses, 1);
    assert_eq!(p.per_issuer[0].counted_responses, 0);
}

#[test]
fn attestation_after_end_epoch_is_ignored() {
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let kh = h28(0xa1);
    let a = w.attestation(nullifier(1), kh, issuer(0x01), h28(VERIFIER), 0);
    let late = w.attest(900, END_EPOCH + 1, vec![a]);
    let id = w.vote_with(200, 11, kh, None, 0);
    let r = w.tally();
    let p = personhood(&r);
    assert_eq!(
        status_of(p, late, 0),
        AttestationStatus::Ignored {
            reason: AttestationIgnoreReason::AfterEndEpoch
        }
    );
    assert_eq!(p.attestations_accepted, 0);
    assert_eq!(verdict(&r, id), Some(PersonhoodVerdict::NotAttested));
    // In end_epoch itself it counts.
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let a = w.attestation(nullifier(1), kh, issuer(0x01), h28(VERIFIER), 0);
    w.attest(900, END_EPOCH, vec![a]);
    let id = w.vote_with(200, 11, kh, None, 0);
    assert!(matches!(
        verdict(&w.tally(), id),
        Some(PersonhoodVerdict::Counted { .. })
    ));
}

#[test]
fn invalid_transaction_is_ignored() {
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let kh = h28(0xa1);
    let a = w.attestation(nullifier(1), kh, issuer(0x01), h28(VERIFIER), 0);
    let bad = w.attest(150, 10, vec![a]);
    w.txs.last_mut().unwrap().valid = false;
    let id = w.vote_with(200, 11, kh, None, 0);
    // A response in an invalid transaction does not exist for the tally.
    let ghost = w.vote(250, 11, h28(0xa2), nullifier(2), 1);
    w.txs.last_mut().unwrap().valid = false;
    let r = w.tally();
    let p = personhood(&r);
    assert_eq!(
        status_of(p, bad, 0),
        AttestationStatus::Ignored {
            reason: AttestationIgnoreReason::TransactionInvalid
        }
    );
    assert_eq!(
        status_of(p, ghost.tx_hash, 0),
        AttestationStatus::Ignored {
            reason: AttestationIgnoreReason::TransactionInvalid
        }
    );
    assert_eq!(verdict(&r, id), Some(PersonhoodVerdict::NotAttested));
    assert!(r.audit_entry(&ghost).is_none());
    assert_eq!(r.ignored_transactions.len(), 2);
    assert_eq!(single_choice_counts(&r, Role::Keyholder, 0), vec![1, 0]);
    assert_eq!(p.counted_responses, 0);
}

#[test]
fn issuer_not_in_policy_is_ignored() {
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let kh = h28(0xa1);
    // Right registry policy, unknown NFT; and a known NFT name under another registry policy.
    let a = w.attestation(nullifier(1), kh, issuer(0x09), h28(VERIFIER), 0);
    let b = w.attestation(
        nullifier(2),
        kh,
        IssuerRef {
            registry_policy: h28(0x71),
            asset_name: h32(0x01),
        },
        h28(VERIFIER),
        1,
    );
    let t = w.attest(150, 10, vec![a, b]);
    let id = w.vote_with(200, 11, kh, None, 0);
    let r = w.tally();
    let p = personhood(&r);
    for e in [0, 1] {
        assert_eq!(
            status_of(p, t, e),
            AttestationStatus::Ignored {
                reason: AttestationIgnoreReason::IssuerNotInPolicy
            }
        );
    }
    assert_eq!(verdict(&r, id), Some(PersonhoodVerdict::NotAttested));
}

#[test]
fn wrong_verifier_hash_is_ignored() {
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let kh = h28(0xa1);
    let a = w.attestation(nullifier(1), kh, issuer(0x01), h28(0x51), 0);
    let t = w.attest(150, 10, vec![a]);
    let id = w.vote_with(200, 11, kh, None, 0);
    let r = w.tally();
    assert_eq!(
        status_of(personhood(&r), t, 0),
        AttestationStatus::Ignored {
            reason: AttestationIgnoreReason::WrongVerifier
        }
    );
    assert_eq!(verdict(&r, id), Some(PersonhoodVerdict::NotAttested));
}

#[test]
fn attestations_for_other_surveys_and_bad_nullifiers_do_not_bind() {
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let kh = h28(0xa1);
    let mut other_survey = w.attestation(nullifier(1), kh, issuer(0x01), h28(VERIFIER), 0);
    other_survey.survey_index = 1;
    let mut q = w.attestation(nullifier(2), kh, issuer(0x01), h28(VERIFIER), 1);
    q.nullifier = Hash(cip179::chain::BLS12_381_FR_MODULUS_BE);
    let t = w.attest(150, 10, vec![other_survey, q]);
    let id = w.vote_with(200, 11, kh, None, 0);
    let r = w.tally();
    let p = personhood(&r);
    // The other survey's entry is not even seen for this survey.
    assert_eq!(p.attestations_seen, 1);
    assert_eq!(
        status_of(p, t, 1),
        AttestationStatus::Ignored {
            reason: AttestationIgnoreReason::NonCanonicalNullifier
        }
    );
    assert_eq!(verdict(&r, id), Some(PersonhoodVerdict::NotAttested));
}

/// An attestation may come after the response (SPEC §8.2 orders attestations only after the
/// definition, not relative to the response), and a script-credential Keyholder never counts.
#[test]
fn attestation_order_and_script_credentials() {
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let kh = h28(0xa1);
    let id = w.vote_with(200, 11, kh, None, 0);
    let a = w.attestation(nullifier(1), kh, issuer(0x01), h28(VERIFIER), 0);
    w.attest(300, 12, vec![a]);
    // A native-script Keyholder (1-of-1 multisig of key 0xa2), witnessed by its transaction.
    let script = NativeScript::Sig {
        key_hash: h28(0xa2),
    };
    let mut resp = keyholder_response(w.survey, h28(0), 1);
    resp.credential = Credential::Script(script.hash());
    let hash = w.hash();
    let mut t = payload_tx(
        hash,
        400,
        0,
        12,
        &Payload::Responses(vec![resp]),
        &[h28(0xa2)],
    );
    t.native_scripts.push(NativeScriptWitness {
        script_hash: script.hash(),
        script,
    });
    w.txs.push(t);
    let scripted = ResponseId {
        tx_hash: hash,
        response_index: 0,
    };
    let r = w.tally();
    assert!(matches!(
        verdict(&r, id),
        Some(PersonhoodVerdict::Counted { .. })
    ));
    assert_eq!(
        r.audit_entry(&scripted).unwrap().proof,
        Some(ProofMethod::NativeScript { witnessed: true })
    );
    assert_eq!(
        verdict(&r, scripted),
        Some(PersonhoodVerdict::ScriptCredential)
    );
    assert_eq!(person_counts(&r), vec![1, 0]);
    assert_eq!(single_choice_counts(&r, Role::Keyholder, 0), vec![1, 1]);
}

#[test]
fn rule_not_applicable_cases() {
    // Keyholder not eligible: key 9 is ignored (SPEC §7).
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::DRep],
    ));
    w.vote(200, 11, h28(0xa1), nullifier(1), 0);
    let r = w.tally();
    assert_eq!(r.status, SurveyStatus::Final);
    assert_eq!(personhood(&r).status, PersonhoodStatus::NotApplicable);
    assert_eq!(
        personhood(&r).reason,
        Some(NotApplicableReason::KeyholderNotEligible)
    );
    assert!(r
        .definition_problems
        .iter()
        .any(|p| p.code == ProblemCode::PersonhoodPolicyIgnored));

    // An undefined sybil model.
    let mut p = policy();
    p.sybil_model = 1;
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(p)),
        vec![Role::Keyholder],
    ));
    let id = w.vote(200, 11, h28(0xa1), nullifier(1), 0);
    let r = w.tally();
    assert_eq!(personhood(&r).status, PersonhoodStatus::NotApplicable);
    assert_eq!(
        personhood(&r).reason,
        Some(NotApplicableReason::UnsupportedSybilModel { sybil_model: 1 })
    );
    assert!(r.audit_entry(&id).unwrap().counted);
    assert_eq!(verdict(&r, id), None);

    // A malformed key 9 leaves the CIP-179 survey talliable.
    let raw = Metadatum::List(vec![Metadatum::bytes(vec![VERIFIER; 28])]);
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Malformed {
            raw,
            error: String::new(),
        }),
        vec![Role::Keyholder],
    ));
    let id = w.vote(200, 11, h28(0xa1), nullifier(1), 0);
    let r = w.tally();
    assert_eq!(r.status, SurveyStatus::Final);
    assert!(r.audit_entry(&id).unwrap().counted);
    let p = personhood(&r);
    assert_eq!(p.status, PersonhoodStatus::NotApplicable);
    assert!(p.status_detail.as_ref().unwrap().contains("malformed"));
    assert_eq!(
        p.reason.as_ref().map(|r| r.code()),
        Some("policy_malformed")
    );

    // Without key 9 there is no personhood section at all.
    let mut w = World::new(definition(None, vec![Role::Keyholder]));
    w.vote(200, 11, h28(0xa1), nullifier(1), 0);
    assert!(w.tally().personhood.is_none());
}

/// SPEC v1.1 §8.2: an attestation counts only if its transaction comes after the survey
/// definition in chain order `(slot, tx_index)`, also inside the definition's block, so the
/// defining transaction itself does not qualify. (`epoch <= end_epoch` is unchanged; see
/// `attestation_after_end_epoch_is_ignored`.)
#[test]
fn attestation_must_follow_the_definition_in_chain_order() {
    // The definition is the transaction at index 3 of the block at slot 100.
    let mut w = World::at(
        definition(
            Some(PersonhoodPolicyEntry::Policy(policy())),
            vec![Role::Keyholder],
        ),
        100,
        3,
    );
    // (key, nullifier, slot, tx_index, binds?)
    let cases = [
        (0xa1, 1, 50, 0, false),  // an earlier block
        (0xa2, 2, 100, 2, false), // earlier in the definition's block
        (0xa3, 3, 100, 4, true),  // later in the definition's block
        (0xa4, 4, 101, 0, true),  // a later block
    ];
    let mut att_txs = Vec::new();
    for (kh, n, slot, tx_index, _) in cases {
        let a = w.attestation(nullifier(n), h28(kh), issuer(0x01), h28(VERIFIER), 0);
        att_txs.push(w.attest_at(slot, tx_index, 10, vec![a]));
    }
    // The defining transaction itself, carrying an attestation for its own survey. A real one
    // cannot exist (its redeemer would have to hold the id of the transaction whose body
    // commits to that redeemer through script_data_hash), but the rule must not count it.
    let own = w.attestation(nullifier(5), h28(0xa5), issuer(0x01), h28(VERIFIER), 0);
    w.txs[0].attestations.push(own);
    let responses: Vec<ResponseId> = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5]
        .into_iter()
        .zip(200..)
        .map(|(kh, slot)| w.vote_with(slot, 11, h28(kh), None, 0))
        .collect();
    // A vote transaction in the SPEC §7 shape (response and attestation together) earlier in
    // the definition's block. CIP-179's block-granular window counts the response, but the
    // attestation is not after the definition, so the key is not eligible.
    let early_kh = h28(0xa6);
    let early_tx = w.hash();
    let mut t = payload_tx(
        early_tx,
        100,
        1,
        10,
        &Payload::Responses(vec![keyholder_response(w.survey, early_kh, 1)]),
        &[early_kh],
    );
    t.attestations
        .push(w.attestation(nullifier(6), early_kh, issuer(0x01), h28(VERIFIER), 0));
    w.txs.push(t);
    let early = ResponseId {
        tx_hash: early_tx,
        response_index: 0,
    };

    let r = w.tally();
    let p = personhood(&r);
    let not_after = AttestationStatus::Ignored {
        reason: AttestationIgnoreReason::NotAfterDefinition,
    };
    for ((.., binds), tx) in cases.iter().zip(&att_txs) {
        let expected = if *binds {
            AttestationStatus::Binding
        } else {
            not_after.clone()
        };
        assert_eq!(status_of(p, *tx, 0), expected);
    }
    assert_eq!(status_of(p, w.survey.tx_id, 0), not_after);
    assert_eq!(status_of(p, early_tx, 0), not_after);
    assert_eq!(
        (p.attestations_seen, p.attestations_accepted, p.persons),
        (6, 2, 2)
    );
    // Only the keys attested after the definition are eligible; every response still counts
    // under CIP-179 (its window rule is block-granular).
    let counted: Vec<bool> = responses
        .iter()
        .map(|id| matches!(verdict(&r, *id), Some(PersonhoodVerdict::Counted { .. })))
        .collect();
    assert_eq!(counted, vec![false, false, true, true, false]);
    assert_eq!(
        verdict(&r, responses[1]),
        Some(PersonhoodVerdict::NotAttested)
    );
    assert!(r.audit_entry(&early).unwrap().counted);
    assert_eq!(verdict(&r, early), Some(PersonhoodVerdict::NotAttested));
    assert_eq!(p.counted_responses, 2);
    assert_eq!(r.role(Role::Keyholder).unwrap().counted, 6);
}

/// SPEC v1.1 §8 "Accepted deployment": key 9 is applied only if its `script_hash`, its
/// `circuit_id` and the registry policy of every `issuer_ref` match the deployment the tally is
/// configured with. Otherwise, and when no deployment is configured (fail closed), personhood
/// is not applicable, the report says why, and no personhood tally is shown; the CIP-179 tally
/// is unaffected.
#[test]
fn key9_applies_only_to_the_accepted_deployment() {
    use DeploymentMismatch::*;
    use NotApplicableReason::UnacceptedDeployment;

    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let id = w.vote(200, 11, h28(0xa1), nullifier(1), 0);
    let ledger = StaticLedger::default();
    let not_applicable = |cfg: &TallyConfig| -> (SurveyReport, NotApplicableReason) {
        let r = w.tally_config(&ledger, cfg);
        let p = personhood(&r);
        assert_eq!(p.status, PersonhoodStatus::NotApplicable);
        assert!(
            p.attestation_audit.is_empty()
                && p.per_issuer.is_empty()
                && p.eligible_keys.is_empty()
                && p.questions.is_empty()
                && p.warnings.is_empty()
        );
        assert_eq!(
            (p.attestations_seen, p.persons, p.counted_responses),
            (0, 0, 0)
        );
        assert_eq!(p.accepted_deployment, cfg.accepted_deployment);
        assert_eq!(p.policy, Some(policy()));
        assert_eq!(verdict(&r, id), None);
        assert!(r.audit_entry(&id).unwrap().counted);
        assert_eq!(single_choice_counts(&r, Role::Keyholder, 0), vec![1, 0]);
        let reason = p.reason.clone().expect("a reason");
        assert_eq!(
            p.status_detail.as_deref(),
            Some(
                format!("personhood not applicable: {reason}; no personhood tally is shown")
                    .as_str()
            )
        );
        (r, reason)
    };

    // The accepted deployment: the rule runs.
    let r = w.tally();
    assert_eq!(personhood(&r).status, PersonhoodStatus::Applied);
    assert!(matches!(
        verdict(&r, id),
        Some(PersonhoodVerdict::Counted { .. })
    ));

    // No deployment configured: fail closed.
    let (r, reason) = not_applicable(&config_with(None));
    assert_eq!(reason, NotApplicableReason::NoAcceptedDeployment);
    assert!(personhood(&r)
        .status_detail
        .as_ref()
        .unwrap()
        .starts_with("personhood not applicable: no accepted deployment configured"));

    // Each item of the deployment differing in turn.
    let with = |f: fn(&mut AcceptedDeployment)| {
        let mut d = deployment();
        f(&mut d);
        config_with(Some(d))
    };
    let (r, reason) = not_applicable(&with(|d| d.verifier_script_hash = h28(0x51)));
    assert_eq!(
        reason,
        UnacceptedDeployment {
            mismatches: vec![VerifierScriptHash {
                expected: h28(0x51),
                found: h28(VERIFIER)
            }]
        }
    );
    assert!(personhood(&r)
        .status_detail
        .as_ref()
        .unwrap()
        .starts_with("personhood not applicable: unaccepted deployment"));
    let (_, reason) = not_applicable(&with(|d| d.circuit_id = h32(0xc2)));
    assert_eq!(
        reason,
        UnacceptedDeployment {
            mismatches: vec![CircuitId {
                expected: h32(0xc2),
                found: h32(CIRCUIT)
            }]
        }
    );
    let (_, reason) = not_applicable(&with(|d| d.registry_policy = h28(0x71)));
    assert_eq!(
        reason,
        UnacceptedDeployment {
            mismatches: vec![
                RegistryPolicy {
                    expected: h28(0x71),
                    issuer: issuer(0x01)
                },
                RegistryPolicy {
                    expected: h28(0x71),
                    issuer: issuer(0x02)
                },
            ]
        }
    );
    // All three at once, every failed item reported (and rendered).
    let (r, reason) = not_applicable(&config_with(Some(AcceptedDeployment {
        verifier_script_hash: h28(0x51),
        circuit_id: h32(0xc2),
        registry_policy: h28(0x71),
    })));
    assert_eq!(reason.code(), "unaccepted_deployment");
    let UnacceptedDeployment { mismatches } = &reason else {
        unreachable!()
    };
    assert_eq!(mismatches.len(), 4);
    // The words name the failed items; the values are in the structured mismatches.
    assert_eq!(
        personhood(&r).status_detail.as_deref(),
        Some("personhood not applicable: unaccepted deployment (differs in: verifier script hash, circuit_id, registry policy of 2 issuer_ref(s)); no personhood tally is shown")
    );
    let md = r.render_markdown();
    assert!(md.contains("- Status: **not applicable** (`unaccepted_deployment`)"));
    assert_eq!(md.matches("- Deployment check failed: ").count(), 4);
    assert!(!md.contains("### Per issuer"));
    let html = r.render_html();
    assert_eq!(html.matches("<li>Deployment check failed: ").count(), 4);
    assert!(html.contains("unaccepted_deployment") && !html.contains("<h3>Per issuer</h3>"));

    // One foreign issuer_ref is enough: every issuer_ref must be under R.
    let foreign = IssuerRef {
        registry_policy: h28(0x71),
        asset_name: h32(0x03),
    };
    let mut mixed = policy();
    mixed.issuers.push(foreign);
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(mixed)),
        vec![Role::Keyholder],
    ));
    w.vote(200, 11, h28(0xa1), nullifier(1), 0);
    assert_eq!(
        personhood(&w.tally()).reason,
        Some(UnacceptedDeployment {
            mismatches: vec![RegistryPolicy {
                expected: h28(REGISTRY),
                issuer: foreign
            }]
        })
    );
}

/// A ledger view that answers every issuer-entry query with one status, as a faulty data
/// source might.
struct OneStatusForAll(IssuerEntryStatus);

impl LedgerView for OneStatusForAll {
    fn role_membership(&self, _: Role, _: &Credential, _: u64) -> Membership {
        Membership::Unknown
    }

    fn issuer_entry(&self, _: &IssuerRef) -> Option<IssuerEntryStatus> {
        Some(self.0)
    }
}

fn entry_status(asset: u8, authorized: Option<bool>) -> IssuerEntryStatus {
    IssuerEntryStatus {
        registry_policy: h28(REGISTRY),
        asset_name: h32(asset),
        authorized,
        ipk_x: nullifier(0x10 + asset),
        datum_check: None,
    }
}

/// SPEC v1.1 §8 rule 5: each listed entry's authorization, as the data source established it,
/// is reported: authorized, unauthorized, or unknown (not checked, or no status at all, as for
/// an entry closed since that the data source no longer resolves). It never affects counting:
/// an unauthorized entry still counts, because its prf_base is chain-enforced, with a warning.
/// Likewise attestations made before an entry's Close keep counting: the tally never needs the
/// entry to exist.
#[test]
fn issuer_authorization_is_reported_and_never_affects_counting() {
    use EntryAuthorization::*;

    let mut pol = policy();
    pol.issuers.extend([issuer(0x03), issuer(0x04)]);
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(pol)),
        vec![Role::Keyholder],
    ));
    // One person per entry, each voting in the SPEC §7 shape.
    let ids: Vec<ResponseId> = (1u8..=4)
        .map(|e| {
            let kh = h28(0xa0 + e);
            let a = w.attestation(nullifier(e), kh, issuer(e), h28(VERIFIER), 0);
            w.vote_with(200 + u64::from(e), 11, kh, Some(a), 0)
        })
        .collect();
    // Entry 4 has no status.
    let ledger = StaticLedger::default()
        .with_issuer_entry(entry_status(0x01, Some(true)))
        .with_issuer_entry(entry_status(0x02, Some(false)))
        .with_issuer_entry(entry_status(0x03, None));
    let r = w.tally_with(&ledger);
    let p = personhood(&r);
    assert_eq!(
        (p.attestations_accepted, p.persons, p.counted_responses),
        (4, 4, 4)
    );
    for id in &ids {
        assert!(matches!(
            verdict(&r, *id),
            Some(PersonhoodVerdict::Counted { .. })
        ));
    }
    let rows: Vec<(IssuerRef, EntryAuthorization, Option<Hash32>, u64)> = p
        .per_issuer
        .iter()
        .map(|b| (b.issuer, b.authorization, b.ipk_x, b.counted_responses))
        .collect();
    assert_eq!(
        rows,
        vec![
            (issuer(0x01), Authorized, Some(nullifier(0x11)), 1),
            (issuer(0x02), Unauthorized, Some(nullifier(0x12)), 1),
            (issuer(0x03), Unknown, Some(nullifier(0x13)), 1),
            (issuer(0x04), Unknown, None, 1),
        ]
    );
    // A warning for each entry that is not authorized, naming it.
    assert_eq!(p.warnings.len(), 3);
    assert!(
        p.warnings[0].contains(&issuer(0x02).to_string())
            && p.warnings[0].contains("is unauthorized")
    );
    for (warning, e) in p.warnings[1..].iter().zip([0x03, 0x04]) {
        assert!(warning.contains(&issuer(e).to_string()) && warning.contains("is unknown"));
    }
    let md = r.render_markdown();
    assert!(md.contains("| authorized |") && md.contains("| unauthorized |"));
    assert_eq!(md.matches("| unknown |").count(), 2);
    assert_eq!(md.matches("- Warning: ").count(), 3);
    let html = r.render_html();
    assert!(html.contains("<td>authorized</td>") && html.contains("<td>unauthorized</td>"));
    assert_eq!(html.matches(">Warning: ").count(), 3);

    // A status naming another entry is disregarded: this view answers entry 1's status for
    // every query, and only entry 1 takes it.
    let r = w.tally_with(&OneStatusForAll(entry_status(0x01, Some(true))));
    let rows: Vec<(EntryAuthorization, Option<Hash32>)> = personhood(&r)
        .per_issuer
        .iter()
        .map(|b| (b.authorization, b.ipk_x))
        .collect();
    assert_eq!(
        rows,
        vec![
            (Authorized, Some(nullifier(0x11))),
            (Unknown, None),
            (Unknown, None),
            (Unknown, None)
        ]
    );
}

/// SPEC v1.2 §8 rule 5: a listed registry entry known to violate SPEC §6.1, as the data source
/// reports it, means the registry is not the reference one: personhood is not applicable
/// ("unaccepted deployment: registry entry violates SPEC §6.1") and nothing is counted under
/// the rule, although every attestation and response is otherwise valid. The CIP-179 Keyholder
/// tally is unaffected. Whatever the entry's authorization.
#[test]
fn listed_entry_violating_spec_6_1_makes_the_deployment_unaccepted() {
    use EntryViolation as V;
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let id = w.vote(200, 11, h28(0xa1), nullifier(1), 0);
    let applied = w.tally_with(
        &StaticLedger::default().with_issuer_entry(IssuerEntryStatus {
            datum_check: Some(EntryDatumCheck::Passes),
            ..entry_status(0x01, Some(true))
        }),
    );
    assert_eq!(personhood(&applied).status, PersonhoodStatus::Applied);
    assert_eq!(personhood(&applied).counted_responses, 1);
    assert_eq!(
        personhood(&applied).per_issuer[0].datum_check,
        Some(EntryDatumCheck::Passes)
    );
    for (check, violation) in [
        (EntryDatumCheck::OutOfRange, V::OutOfRange),
        (EntryDatumCheck::IpkOffCurve, V::IpkOffCurve),
        (EntryDatumCheck::IpkSmallOrder, V::IpkSmallOrder),
        (EntryDatumCheck::PrfBaseNotHIpk, V::PrfBaseNotHIpk),
    ] {
        for (entry, authorized) in [(0x01, Some(true)), (0x02, None)] {
            let status = IssuerEntryStatus {
                datum_check: Some(check),
                ..entry_status(entry, authorized)
            };
            let r = w.tally_with(&StaticLedger::default().with_issuer_entry(status));
            let p = personhood(&r);
            assert_eq!(p.status, PersonhoodStatus::NotApplicable, "{check:?}");
            assert_eq!(
                p.reason,
                Some(NotApplicableReason::UnacceptedDeployment {
                    mismatches: vec![DeploymentMismatch::RegistryEntry {
                        issuer: issuer(entry),
                        violation
                    }]
                })
            );
            assert_eq!(
                p.status_detail.as_deref(),
                Some("personhood not applicable: unaccepted deployment: registry entry violates SPEC §6.1; no personhood tally is shown")
            );
            // nothing is counted under the rule ...
            assert_eq!(
                (p.attestations_accepted, p.persons, p.counted_responses),
                (0, 0, 0)
            );
            assert!(p.eligible_keys.is_empty() && p.per_issuer.is_empty());
            assert!(p.attestation_audit.is_empty() && p.questions.is_empty());
            assert_eq!(verdict(&r, id), None);
            // ... while the CIP-179 Keyholder tally still counts the response
            assert_eq!(single_choice_counts(&r, Role::Keyholder, 0), vec![1, 0]);
        }
    }
    // The renderings name the entry and the rule.
    let status = IssuerEntryStatus {
        datum_check: Some(EntryDatumCheck::IpkSmallOrder),
        ..entry_status(0x02, Some(false))
    };
    let r = w.tally_with(&StaticLedger::default().with_issuer_entry(status));
    let line = format!(
        "Deployment check failed: registry entry {} violates SPEC §6.1: ipk is of small order",
        issuer(0x02)
    );
    let md = r.render_markdown();
    assert!(md.contains(&line), "{md}");
    assert!(md.contains("- Status: **not applicable** (`unaccepted_deployment`)"));
    assert!(!md.contains("### Per issuer"));
    let html = r.render_html();
    assert!(html.contains(&line) && !html.contains("<h3>Per issuer</h3>"));
    // JSON: the mismatch is tagged registry_entry
    let j = serde_json::to_value(&r).unwrap();
    assert_eq!(
        j["personhood"]["reason"],
        serde_json::json!({"code": "unaccepted_deployment", "mismatches": [
            {"item": "registry_entry", "issuer": {"registry_policy": "70".repeat(28), "asset_name": "02".repeat(32)}, "violation": "ipk_small_order"}
        ]})
    );
    assert_eq!(serde_json::from_value::<SurveyReport>(j).unwrap(), r);
}

/// SPEC v1.2 §8 rule 5 without a data-source verdict: an entry whose `ipk_x` is 0 (the
/// identity or the point of order 2 if on the curve, under the identity anyone can forge issuer
/// signatures) is a known violation of SPEC §6.1 from the status alone. SPEC v1.1 counted it
/// with a warning; now the deployment is not accepted, even if the data source claims the datum
/// passes. A non-zero `ipk_x` without a verdict counts as before.
#[test]
fn entry_with_ipk_x_zero_makes_the_deployment_unaccepted() {
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let id = w.vote(200, 11, h28(0xa1), nullifier(1), 0);
    for datum_check in [None, Some(EntryDatumCheck::Passes)] {
        let identity = IssuerEntryStatus {
            ipk_x: Hash([0; 32]),
            datum_check,
            ..entry_status(0x01, Some(false))
        };
        let r = w.tally_with(&StaticLedger::default().with_issuer_entry(identity));
        let p = personhood(&r);
        assert_eq!(
            p.reason,
            Some(NotApplicableReason::UnacceptedDeployment {
                mismatches: vec![DeploymentMismatch::RegistryEntry {
                    issuer: issuer(0x01),
                    violation: EntryViolation::IpkXZero
                }]
            })
        );
        assert_eq!(p.counted_responses, 0);
        assert_eq!(verdict(&r, id), None);
        assert!(!p.warnings.iter().any(|w| w.contains("ipk_x = 0")));
    }
    // A non-zero key without a verdict: applied and counted, whatever the authorization.
    let r =
        w.tally_with(&StaticLedger::default().with_issuer_entry(entry_status(0x01, Some(false))));
    assert_eq!(personhood(&r).status, PersonhoodStatus::Applied);
    assert!(matches!(
        verdict(&r, id),
        Some(PersonhoodVerdict::Counted { .. })
    ));
    assert!(!personhood(&r)
        .warnings
        .iter()
        .any(|w| w.contains("ipk_x = 0")));
}

/// SPEC v1.2 §8 rule 5 is about the listed entries only, each once: a violating status for an
/// entry the policy does not list changes nothing, and one listed twice is reported once. Hash
/// mismatches and entry violations are reported together.
#[test]
fn only_listed_entries_decide_and_mismatches_combine() {
    let mut w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    w.vote(200, 11, h28(0xa1), nullifier(1), 0);
    let bad = |asset| IssuerEntryStatus {
        datum_check: Some(EntryDatumCheck::PrfBaseNotHIpk),
        ..entry_status(asset, None)
    };
    // entry 3 is not listed
    let r = w.tally_with(&StaticLedger::default().with_issuer_entry(bad(0x03)));
    assert_eq!(personhood(&r).status, PersonhoodStatus::Applied);
    assert_eq!(personhood(&r).counted_responses, 1);
    // listed twice, both entries bad, and a wrong circuit_id: all reported, the entry once
    let mut twice = policy();
    twice.issuers.push(issuer(0x02));
    let mut w2 = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(twice)),
        vec![Role::Keyholder],
    ));
    w2.vote(200, 11, h28(0xa1), nullifier(1), 0);
    let ledger = StaticLedger::default()
        .with_issuer_entry(bad(0x01))
        .with_issuer_entry(bad(0x02));
    let cfg = config_with(Some(AcceptedDeployment {
        circuit_id: h32(0xc2),
        ..deployment()
    }));
    let r = w2.tally_config(&ledger, &cfg);
    let p = personhood(&r);
    let Some(NotApplicableReason::UnacceptedDeployment { mismatches }) = &p.reason else {
        panic!("{:?}", p.reason)
    };
    assert_eq!(mismatches.len(), 3);
    assert!(matches!(
        mismatches[0],
        DeploymentMismatch::CircuitId { .. }
    ));
    assert_eq!(
        mismatches[1..],
        [
            DeploymentMismatch::RegistryEntry {
                issuer: issuer(0x01),
                violation: EntryViolation::PrfBaseNotHIpk
            },
            DeploymentMismatch::RegistryEntry {
                issuer: issuer(0x02),
                violation: EntryViolation::PrfBaseNotHIpk
            }
        ]
    );
    assert_eq!(
        p.status_detail.as_deref(),
        Some("personhood not applicable: unaccepted deployment (differs in: circuit_id): 2 registry entries violate SPEC §6.1; no personhood tally is shown")
    );
    // Without a configured deployment nothing is checked (fail closed before rule 5).
    let r = w2.tally_config(&ledger, &config_with(None));
    assert_eq!(
        personhood(&r).reason,
        Some(NotApplicableReason::NoAcceptedDeployment)
    );
}

/// The v1.2 rules as every report states them: the deployment gate, attestations after the
/// definition, entries closed later, sybil model 0, issuer authorization, and registry entries
/// that violate SPEC §6.1 (v1.2). The v1.1 rule that counted an entry with `ipk_x = 0` is gone.
#[test]
fn ruleset_states_the_v1_2_personhood_rules() {
    let rules = ruleset().join("\n");
    for phrase in [
        "names the accepted deployment configured for this tally",
        "whenever no deployment is configured (fail closed)",
        "comes after the survey definition in chain order (slot, tx_index)",
        "attestations made under an entry that was closed later keep counting",
        "at most one PRF key per person",
        "renewals re-certify the same P_U",
        "(authorized, unauthorized or unknown)",
        "if any listed registry entry is known to violate the Register rules of SPEC §6.1",
        "not of small order",
        "(unaccepted deployment: registry entry violates SPEC §6.1) and nothing is counted",
        "keys outside the prime-order subgroup that are not of small order, such as the twin (x, -y) of an honest key, satisfy SPEC §6.1 and count",
    ] {
        assert!(rules.contains(phrase), "missing: {phrase}");
    }
    assert!(!rules.contains("counts all the same"));
    let w = World::new(definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    ));
    let r = w.tally();
    assert_eq!(r.rules, ruleset());
    assert!(personhood(&r)
        .status_detail
        .as_ref()
        .unwrap()
        .contains("at most one PRF key per person (renewals re-certify the same P_U)"));
}

/// The report JSON (report_version 3 since SPEC v1.2; the v1.1 fields of version 2 unchanged)
/// round-trips, and a configuration without `accepted_deployment` still reads (as none).
#[test]
fn report_and_config_json() {
    use serde_json::json;

    let mut w = World::at(
        definition(
            Some(PersonhoodPolicyEntry::Policy(policy())),
            vec![Role::Keyholder],
        ),
        100,
        3,
    );
    let a = w.attestation(nullifier(1), h28(0xa1), issuer(0x01), h28(VERIFIER), 0);
    w.attest_at(100, 1, 10, vec![a]);
    w.vote(200, 11, h28(0xa2), nullifier(2), 0);
    let ledger = StaticLedger::default().with_issuer_entry(entry_status(0x02, Some(false)));

    let r = w.tally_with(&ledger);
    let j: serde_json::Value = serde_json::from_str(&r.to_json_pretty()).unwrap();
    assert_eq!(j["report_version"], 3);
    let p = &j["personhood"];
    assert_eq!(
        (&p["status"], &p["reason"]),
        (&json!("applied"), &json!(null))
    );
    assert_eq!(
        p["accepted_deployment"],
        json!({"verifier_script_hash": "50".repeat(28), "circuit_id": "c1".repeat(32), "registry_policy": "70".repeat(28)})
    );
    assert_eq!(
        p["attestation_audit"][0]["status"],
        json!({"status": "ignored", "reason": "not_after_definition"})
    );
    assert_eq!(
        (
            &p["per_issuer"][0]["authorization"],
            &p["per_issuer"][0]["ipk_x"]
        ),
        (&json!("unknown"), &json!(null))
    );
    assert_eq!(
        (
            &p["per_issuer"][1]["authorization"],
            &p["per_issuer"][1]["ipk_x"]
        ),
        (&json!("unauthorized"), &json!(nullifier(0x12).to_hex()))
    );
    assert_eq!(p["warnings"].as_array().unwrap().len(), 2);
    assert_eq!(serde_json::from_value::<SurveyReport>(j).unwrap(), r);

    // Not applicable: the reason is tagged by its code; no warnings key.
    let cfg = config_with(Some(AcceptedDeployment {
        circuit_id: h32(0xc2),
        ..deployment()
    }));
    let r = w.tally_config(&ledger, &cfg);
    let j = serde_json::to_value(&r).unwrap();
    assert_eq!(
        j["personhood"]["reason"],
        json!({"code": "unaccepted_deployment", "mismatches": [
            {"item": "circuit_id", "expected": "c2".repeat(32), "found": "c1".repeat(32)}
        ]})
    );
    assert!(j["personhood"].get("warnings").is_none());
    assert_eq!(serde_json::from_value::<SurveyReport>(j).unwrap(), r);

    // TallyConfig: accepted_deployment may be absent, and round-trips when present.
    let old: TallyConfig = serde_json::from_value(json!({
        "current_epoch": 3, "label": null, "generated_at": null
    }))
    .unwrap();
    assert_eq!(old.accepted_deployment, None);
    let cfg = config_with(Some(deployment()));
    let back: TallyConfig = serde_json::from_value(serde_json::to_value(&cfg).unwrap()).unwrap();
    assert_eq!(back, cfg);
}

/// SPEC §7: key 9 round-trips through the typed model, CBOR, the test-vector JSON form (bytes
/// as hex) and the detailed schema; other CIP-179 decoders' view (ignore unknown keys) is
/// unaffected.
#[test]
fn key9_round_trip() {
    let def = definition(
        Some(PersonhoodPolicyEntry::Policy(policy())),
        vec![Role::Keyholder],
    );
    let payload = Payload::Definitions(vec![def.clone()]);
    let cbor = payload.to_metadata_cbor();
    let entries = decode_metadata(&cbor).unwrap();
    assert_eq!(Payload::from_metadata(&entries).unwrap(), payload);

    // The key-9 value on the wire: [h'50…', h'c1…', [[h'70…', h'01…'], [h'70…', h'02…']], 0].
    let m = metadata_label(&entries, CIP179_LABEL).unwrap();
    let def_map = &m.as_list().unwrap()[1].as_list().unwrap()[0];
    let key9 = def_map.map_get(&Metadatum::uint(9)).unwrap();
    let issuer_hex = |asset: &str| format!("82581c{}5820{}", "70".repeat(28), asset.repeat(32));
    let expected = format!(
        "84581c{}5820{}82{}{}00",
        "50".repeat(28),
        "c1".repeat(32),
        issuer_hex("01"),
        issuer_hex("02")
    );
    assert_eq!(key9.to_cbor_hex(), expected);
    assert_eq!(PersonhoodPolicy::from_metadatum(key9).unwrap(), policy());
    // Key 9 sorts after key 7 (no key 8 here) in the canonical map.
    let keys: Vec<u64> = def_map
        .as_map()
        .unwrap()
        .iter()
        .map(|(k, _)| k.as_u64().unwrap())
        .collect();
    assert_eq!(keys, vec![0, 1, 2, 3, 4, 5, 6, 7, 9]);

    // Test-vector JSON: the walker maps key 9's hex strings to bytes.
    let json = metadata_to_vector_json(&entries).unwrap();
    assert_eq!(json["17"][1][0]["9"][0], serde_json::json!("50".repeat(28)));
    assert_eq!(metadata_from_vector_json(&json).unwrap(), entries);
    // Detailed schema.
    let detailed = metadata_to_detailed_json(&entries);
    assert_eq!(&Metadatum::from_detailed_json(&detailed["17"]).unwrap(), m);

    // A v5 decoder that ignores key 9 sees the same definition minus the policy.
    let mut stripped = def.clone();
    stripped.personhood_policy = None;
    let without: Vec<(Metadatum, Metadatum)> = def_map
        .as_map()
        .unwrap()
        .iter()
        .filter(|(k, _)| k.as_u64() != Some(9))
        .cloned()
        .collect();
    assert_eq!(
        SurveyDefinition::from_metadatum(&Metadatum::Map(without)).unwrap(),
        stripped
    );
    assert_eq!(validate_definition(&def), vec![]);
}
