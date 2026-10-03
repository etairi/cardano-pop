//! Builds a small personhood-gated survey (SPEC §7) with responses and `pop_attest`
//! attestations, tallies it (SPEC §8) and writes `report.json`, `report.md` and `report.html`.
//!
//! ```text
//! cargo run -p cip179 --example demo_report -- <output-dir>
//! ```
//!
//! The data is synthetic (all hashes are repeated bytes); it shows the API a data source uses:
//! build [`ChainTx`] values, implement or fill a [`LedgerView`], configure the
//! [`AcceptedDeployment`] in the [`TallyConfig`], call [`tally_survey`]. Here the label-17
//! values are built in memory; a data source reading the chain passes their CBOR to
//! [`ChainTx::set_metadata_17_cbor`] (and witnessed native scripts to
//! [`ChainTx::add_native_script_cbor`]), which never fail on chain data. Issuer A's registry
//! entry is reported as authorized and issuer B's as unauthorized, so the report shows the
//! SPEC §8 authorization warning; B's attestations count all the same.

use std::path::PathBuf;

use cip179::*;

fn h28(b: u8) -> Hash28 {
    Hash([b; 28])
}

fn h32(b: u8) -> Hash32 {
    Hash([b; 32])
}

fn nullifier(b: u8) -> Hash32 {
    let mut n = [b; 32];
    n[0] = 0x01; // canonical: below q
    Hash(n)
}

fn main() {
    let out_dir = PathBuf::from(
        std::env::args()
            .nth(1)
            .expect("usage: demo_report <output-dir>"),
    );
    std::fs::create_dir_all(&out_dir).unwrap();

    let owner = h28(0xcd);
    let issuer_a = IssuerRef {
        registry_policy: h28(0x70),
        asset_name: h32(0x01),
    };
    let issuer_b = IssuerRef {
        registry_policy: h28(0x70),
        asset_name: h32(0x02),
    };
    let verifier = h28(0x50);
    let def = SurveyDefinition {
        spec_version: SPEC_VERSION,
        owner: Credential::Key(owner),
        title: "Treasury signal: fund the community hub?".into(),
        description: ChunkedText::new("Info-action signal: one counted answer per verified person, alongside the DRep view of the same question."),
        eligible_roles: vec![Role::DRep, Role::Keyholder],
        end_epoch: 12,
        submission_mode: SubmissionMode::Public,
        questions: vec![
            Question {
                prompt: "Should the treasury fund the community hub?".into(),
                kind: QuestionKind::SingleChoice { options: OptionsOrCount::Options(vec!["Yes".into(), "No".into(), "Abstain".into()]) },
                required: true,
            },
            Question {
                prompt: "Rate the proposal's clarity".into(),
                kind: QuestionKind::Rating {
                    options: OptionsOrCount::Options(vec!["Budget".into(), "Milestones".into()]),
                    scale: RatingScale::Numeric(NumericConstraints { min: 1, max: 5, step: None }),
                    require_all: false,
                },
                required: false,
            },
        ],
        content_anchor: None,
        personhood_policy: Some(PersonhoodPolicyEntry::Policy(PersonhoodPolicy {
            script_hash: verifier,
            circuit_id: h32(0xc1),
            issuers: vec![issuer_a, issuer_b],
            sybil_model: SYBIL_MODEL_JOINT_UNIQUE,
        })),
        unknown_entries: vec![],
    };
    let survey = SurveyRef {
        tx_id: h32(0xd0),
        index: 0,
    };
    let mut def_tx = ChainTx::new(survey.tx_id, 1_000, 1_000, 0, 5);
    def_tx.metadata_17 = Some(Payload::Definitions(vec![def]).to_metadatum());
    def_tx.required_signers = vec![owner];
    let mut txs = vec![def_tx];

    // Vote transactions: Keyholder response by a fresh key kh + attestation for (survey, kh).
    // Columns: key byte, nullifier byte, issuer, single-choice option, optional (option, rating).
    type VoteRow = (u8, u8, IssuerRef, u64, Option<(u64, i128)>);
    let votes: [VoteRow; 6] = [
        (0xa1, 1, issuer_a, 0, Some((0, 4))),
        (0xa2, 2, issuer_a, 0, Some((1, 5))),
        (0xa3, 3, issuer_b, 1, None),
        (0xa4, 4, issuer_b, 0, Some((0, 2))),
        // Person 1 again with a new key: the latest attestation of nullifier 1 binds 0xa5.
        (0xa5, 1, issuer_a, 2, None),
        // Another person under issuer A.
        (0xa6, 6, issuer_a, 1, Some((0, 3))),
    ];
    for (i, (kh, n, issuer, option, rating)) in votes.iter().enumerate() {
        let mut answers = vec![AnswerItem::SingleChoice {
            question: 0,
            option: *option,
        }];
        if let Some((o, r)) = rating {
            answers.push(AnswerItem::Rating {
                question: 1,
                ratings: vec![(*o, *r)],
            });
        }
        let resp = SurveyResponse {
            spec_version: SPEC_VERSION,
            survey_ref: survey,
            role: Role::Keyholder,
            credential: Credential::Key(h28(*kh)),
            answers: ResponseAnswers::Public(answers),
            rationale: None,
            unknown_entries: vec![],
        };
        let slot = 2_000 + 100 * i as u64;
        let mut t = ChainTx::new(h32(0x10 + i as u8), slot, slot, 0, 6);
        t.metadata_17 = Some(Payload::Responses(vec![resp]).to_metadatum());
        t.required_signers = vec![h28(*kh)];
        t.attestations.push(AttestationRecord {
            verifier_script_hash: verifier,
            survey_tx_id: survey.tx_id,
            survey_index: survey.index,
            issuer_policy: issuer.registry_policy,
            issuer_asset: issuer.asset_name,
            voter_kh: h28(*kh),
            nullifier: nullifier(*n),
            today: 20_000,
            entry_index: 0,
        });
        txs.push(t);
    }
    // An unattested Keyholder and a DRep.
    for (j, (role, cred, option)) in [(Role::Keyholder, 0xb1u8, 1u64), (Role::DRep, 0xd1u8, 0u64)]
        .into_iter()
        .enumerate()
    {
        let resp = SurveyResponse {
            spec_version: SPEC_VERSION,
            survey_ref: survey,
            role,
            credential: Credential::Key(h28(cred)),
            answers: ResponseAnswers::Public(vec![AnswerItem::SingleChoice {
                question: 0,
                option,
            }]),
            rationale: None,
            unknown_entries: vec![],
        };
        let slot = 3_000 + 100 * j as u64;
        let mut t = ChainTx::new(h32(0x30 + j as u8), slot, slot, 0, 7);
        t.metadata_17 = Some(Payload::Responses(vec![resp]).to_metadatum());
        t.required_signers = vec![h28(cred)];
        txs.push(t);
    }

    // Registry-entry statuses as a data source reports them after checking each entry's `info`
    // signature (SPEC §3.1) and its datum against the Register rules of SPEC §6.1 (both pass
    // here: a violation would make personhood not applicable); ipk_x is BE32.
    let entry = |issuer: IssuerRef, authorized, ipk_byte| IssuerEntryStatus {
        registry_policy: issuer.registry_policy,
        asset_name: issuer.asset_name,
        authorized,
        ipk_x: nullifier(ipk_byte),
        datum_check: Some(EntryDatumCheck::Passes),
    };
    let ledger = StaticLedger::default()
        .with_member(Role::DRep, Credential::Key(h28(0xd1)), 0, None)
        .complete(Role::DRep)
        .with_issuer_entry(entry(issuer_a, Some(true), 0x0a))
        .with_issuer_entry(entry(issuer_b, Some(false), 0x0b));
    // The trusted deployment: in a real tally, the hash of pop_attest applied to (R, VK), the
    // circuit_id of VK and the registry hash R (onchain/scripts/apply_params.sh).
    let config = TallyConfig {
        current_epoch: Some(13),
        label: Some("synthetic demo".into()),
        generated_at: None,
        accepted_deployment: Some(AcceptedDeployment {
            verifier_script_hash: verifier,
            circuit_id: h32(0xc1),
            registry_policy: issuer_a.registry_policy,
        }),
    };
    let report = tally_survey(&txs, &survey, &ledger, &config).unwrap();
    std::fs::write(out_dir.join("report.json"), report.to_json_pretty()).unwrap();
    std::fs::write(out_dir.join("report.md"), report.render_markdown()).unwrap();
    std::fs::write(out_dir.join("report.html"), report.render_html()).unwrap();
    let p = report.personhood.as_ref().unwrap();
    println!(
        "status {:?}; keyholder responses counted {}; persons {}; personhood-counted responses {}",
        report.status,
        report.role(Role::Keyholder).unwrap().counted,
        p.persons,
        p.counted_responses
    );
}
