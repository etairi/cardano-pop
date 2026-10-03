//! Conformance against every file of `docs/references/CIP-0179-v5/examples` and the behaviour
//! vectors of `test-vector.md` (CIP-179 commit 5af1ccf6).

mod common;

use std::collections::{BTreeMap, BTreeSet};

use cip179::*;
use common::*;

/// Every example file, by kind. A new upstream file makes `every_example_file_is_exercised` fail
/// until it is classified here.
const LABEL17_DEFINITIONS: &[&str] = &[
    "survey-custom-method.json",
    "survey-mixed-role-shared.json",
    "survey-multi-question-mixed-type.json",
    "survey-multi-question-same-type.json",
    "survey-multi-select.json",
    "survey-numeric-range.json",
    "survey-single-choice.json",
];
const LABEL17_RESPONSES: &[&str] = &[
    "response-custom-method.json",
    "response-duplicate-latest.json",
    "response-duplicate-older.json",
    "response-mixed-role-shared.json",
    "response-multi-question-mixed-type.json",
    "response-multi-question-same-type.json",
    "response-multi-select-empty.json",
    "response-multi-select.json",
    "response-numeric-range.json",
    "response-single-choice.json",
];
const LABEL17_CANCELLATIONS: &[&str] = &["cancellation.json"];
const OTHER: &[&str] = &[
    "external-survey-presentation.json",
    "governance-action-anchor-survey-link.json",
    "txctx-linked-valid-single-voter-single-action.json",
];

/// The survey each response vector answers (test-vector.md "Response Vectors"); the survey's
/// transaction id is the one the response names.
fn survey_of_response(name: &str) -> &'static str {
    match name {
        "response-single-choice.json"
        | "response-duplicate-latest.json"
        | "response-duplicate-older.json" => "survey-single-choice.json",
        "response-multi-select.json" | "response-multi-select-empty.json" => {
            "survey-multi-select.json"
        }
        "response-numeric-range.json" => "survey-numeric-range.json",
        "response-custom-method.json" => "survey-custom-method.json",
        "response-multi-question-same-type.json" => "survey-multi-question-same-type.json",
        "response-multi-question-mixed-type.json" => "survey-multi-question-mixed-type.json",
        "response-mixed-role-shared.json" => "survey-mixed-role-shared.json",
        other => panic!("unmapped response {other}"),
    }
}

#[test]
fn every_example_file_is_exercised() {
    let on_disk: BTreeSet<String> = std::fs::read_dir(examples_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    let known: BTreeSet<String> = [
        LABEL17_DEFINITIONS,
        LABEL17_RESPONSES,
        LABEL17_CANCELLATIONS,
        OTHER,
    ]
    .concat()
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(on_disk, known);
    assert_eq!(on_disk.len(), 21);
}

/// JSON → metadata (schema-directed) → deterministic CBOR equals the golden CBOR computed by an
/// independent encoder (`tests/data/gen_examples_cbor.py`, cbor2); CBOR → metadata → JSON gives
/// back the original JSON; typed decode → typed encode is the identity; the detailed-schema JSON
/// round-trips too.
#[test]
fn label17_examples_round_trip_and_match_independent_cbor() {
    let golden: BTreeMap<String, String> =
        serde_json::from_str::<BTreeMap<String, String>>(include_str!("data/examples_cbor.json"))
            .unwrap()
            .into_iter()
            .filter(|(k, _)| !k.starts_with('_'))
            .collect();
    let all: Vec<&str> = [
        LABEL17_DEFINITIONS,
        LABEL17_RESPONSES,
        LABEL17_CANCELLATIONS,
    ]
    .concat();
    assert_eq!(golden.len(), all.len());
    for name in all {
        let json = example_json(name);
        let entries = metadata_from_vector_json(&json).unwrap();
        let cbor = encode_metadata(&entries);
        assert_eq!(
            hex::encode(&cbor),
            golden[name],
            "{name}: CBOR differs from the cbor2 golden value"
        );

        let decoded = decode_metadata(&cbor).unwrap();
        assert_eq!(decoded, entries, "{name}: CBOR round trip");
        assert_eq!(
            encode_metadata(&decoded),
            cbor,
            "{name}: re-encoding is byte-identical"
        );
        assert_eq!(
            metadata_to_vector_json(&decoded).unwrap(),
            json,
            "{name}: JSON round trip"
        );

        let m = metadata_label(&decoded, CIP179_LABEL).unwrap();
        let payload = Payload::from_metadatum(m).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            payload.to_metadatum(),
            m.canonical(),
            "{name}: typed round trip"
        );
        assert_eq!(
            payload.to_metadata_cbor(),
            cbor,
            "{name}: typed encoding gives the same CBOR"
        );

        let detailed = metadata_to_detailed_json(&decoded);
        let back = Metadatum::from_detailed_json(&detailed["17"]).unwrap();
        assert_eq!(&back, m, "{name}: detailed-schema round trip");
    }
}

#[test]
fn definition_vectors_are_valid_with_expected_shape() {
    for name in LABEL17_DEFINITIONS {
        let def = example_definition(name);
        assert_eq!(validate_definition(&def), vec![], "{name}");
        assert_eq!(def.spec_version, 5);
        assert_eq!(def.owner, Credential::Key(example_owner()));
        assert_eq!(def.submission_mode, SubmissionMode::Public);
    }
    // Vector 1: one public single-choice survey for Stakeholder (3).
    let d = example_definition("survey-single-choice.json");
    assert_eq!(d.eligible_roles, vec![Role::Stakeholder]);
    assert!(
        matches!(&d.questions[0].kind, QuestionKind::SingleChoice { options: OptionsOrCount::Options(o) } if o.len() == 3)
    );
    // Vector 2: multi-select with min_selections = 0 (and a chunked description and prompt).
    let d = example_definition("survey-multi-select.json");
    assert!(matches!(
        d.questions[0].kind,
        QuestionKind::MultiSelect {
            min_selections: 0,
            max_selections: 4,
            ..
        }
    ));
    assert!(matches!(&d.description, ChunkedText::Chunks(c) if c.len() == 2));
    assert_eq!(
        d.description.joined(),
        "Select candidate CIPs for potential inclusion in the Dijkstra hard fork."
    );
    // Vector 3: numeric range for DRep, SPO and CC.
    let d = example_definition("survey-numeric-range.json");
    assert_eq!(d.eligible_roles, vec![Role::DRep, Role::Spo, Role::Cc]);
    assert!(matches!(
        d.questions[0].kind,
        QuestionKind::NumericRange {
            constraints: NumericConstraints {
                min: 10,
                max: 1000,
                step: Some(5)
            }
        }
    ));
    // Vector 4: custom question with an anchored method schema (chunked URI), external mode.
    let d = example_definition("survey-custom-method.json");
    match &d.questions[0].kind {
        QuestionKind::Custom { method_schema } => {
            assert_eq!(
                method_schema.uri.joined(),
                "ipfs://bafybeigdyrzt6z6u3mri4u7mxh2r3e5f2trz7rxx2jx6d5yj4v5nx4qjxm"
            );
            assert_eq!(
                method_schema.hash.to_hex(),
                "6f1d9e1bc771ac5f8194f3152df64d9fda9ae28f42f23f8f4d0c9dcb2f4d8f7a"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(d.is_external());
    // Vector 5: two numeric-range questions at indices 0 and 1.
    let d = example_definition("survey-multi-question-same-type.json");
    assert_eq!(
        d.questions.iter().map(|q| q.kind.tag()).collect::<Vec<_>>(),
        vec![4, 4]
    );
    // Vector 6: multi-select, single-choice, numeric-range.
    let d = example_definition("survey-multi-question-mixed-type.json");
    assert_eq!(
        d.questions.iter().map(|q| q.kind.tag()).collect::<Vec<_>>(),
        vec![2, 1, 4]
    );
    // Vector 7: mixed eligibility, no weighting field.
    let d = example_definition("survey-mixed-role-shared.json");
    assert_eq!(
        d.eligible_roles,
        vec![Role::DRep, Role::Spo, Role::Stakeholder]
    );
    assert!(d.unknown_entries.is_empty() && d.personhood_policy.is_none());
}

#[test]
fn response_vectors_validate_against_their_surveys() {
    for name in LABEL17_RESPONSES {
        let resp = example_response(name);
        let survey = survey_of_response(name);
        let def = example_definition(survey);
        assert_eq!(
            validate_response(&def, &resp),
            vec![],
            "{name} against {survey}"
        );
    }
    let answers = |name: &str| match example_response(name).answers {
        ResponseAnswers::Public(items) => items,
        other => panic!("{other:?}"),
    };
    // Vector 9: [2, 0, [1, 3]]; vector 10: [2, 0, []] (valid since min_selections = 0).
    assert_eq!(
        answers("response-multi-select.json"),
        vec![AnswerItem::MultiSelect {
            question: 0,
            options: vec![1, 3]
        }]
    );
    assert_eq!(
        answers("response-multi-select-empty.json"),
        vec![AnswerItem::MultiSelect {
            question: 0,
            options: vec![]
        }]
    );
    // Vector 11: [4, 0, 325] valid for [10, 1000, 5].
    assert_eq!(
        answers("response-numeric-range.json"),
        vec![AnswerItem::Numeric {
            question: 0,
            value: 325
        }]
    );
    // Vector 12: a custom answer is a transaction metadatum.
    assert_eq!(
        answers("response-custom-method.json"),
        vec![AnswerItem::Custom {
            question: 0,
            value: Metadatum::Map(vec![(
                Metadatum::text("ranking"),
                Metadatum::List(vec![
                    Metadatum::uint(2),
                    Metadatum::uint(0),
                    Metadatum::uint(1)
                ])
            )])
        }]
    );
    // Vector 14: answer tags match the question tags 2, 1, 4.
    assert_eq!(
        answers("response-multi-question-mixed-type.json")
            .iter()
            .map(AnswerItem::tag)
            .collect::<Vec<_>>(),
        vec![2, 1, 4]
    );

    // Negative controls: the same responses against the wrong survey are invalid.
    let wrong = validate_response(
        &example_definition("survey-numeric-range.json"),
        &example_response("response-multi-select.json"),
    );
    assert!(has_errors(&wrong));
    let stakeholder_vs_drep = validate_response(
        &example_definition("survey-single-choice.json"),
        &example_response("response-mixed-role-shared.json"),
    );
    assert!(stakeholder_vs_drep
        .iter()
        .any(|p| p.code == ProblemCode::RoleNotEligible));
    // An out-of-step numeric answer (326) fails.
    let mut r = example_response("response-numeric-range.json");
    r.answers = ResponseAnswers::Public(vec![AnswerItem::Numeric {
        question: 0,
        value: 326,
    }]);
    assert!(
        validate_response(&example_definition("survey-numeric-range.json"), &r)
            .iter()
            .any(|p| p.code == ProblemCode::NumericStepMismatch)
    );
}

#[test]
fn cancellation_vector_decodes() {
    assert_eq!(
        example_payload("cancellation.json"),
        Payload::Cancellations(vec![SurveyRef {
            tx_id: hex32(&"ef".repeat(32)),
            index: 0
        }])
    );
}

/// Places a definitions example on chain with the transaction id its responses name.
fn defined(name: &str, tx_id_byte: &str, slot: u64, epoch: u64) -> (SurveyRef, ChainTx) {
    let id = hex32(&tx_id_byte.repeat(32));
    let def = example_definition(name);
    (
        SurveyRef {
            tx_id: id,
            index: 0,
        },
        payload_tx(
            id,
            slot,
            0,
            epoch,
            &Payload::Definitions(vec![def]),
            &[example_owner()],
        ),
    )
}

/// test-vector.md "Latest Valid Response Wins": both responses share (survey_ref, role 3,
/// [0, 1111…]); older = (slot 120100000, tx 2, response 0), latest = (slot 120100005, tx 0,
/// response 0); the tally keeps the latest answer [1, 0, 0].
#[test]
fn behaviour_latest_valid_response_wins() {
    let (survey, def_tx) = defined("survey-single-choice.json", "bb", 120_000_000, 480);
    let staker = h28(0x11);
    let older = payload_tx(
        h32(0x01),
        120_100_000,
        2,
        481,
        &Payload::Responses(vec![example_response("response-duplicate-older.json")]),
        &[staker],
    );
    let latest = payload_tx(
        h32(0x02),
        120_100_005,
        0,
        481,
        &Payload::Responses(vec![example_response("response-duplicate-latest.json")]),
        &[staker],
    );
    let ledger = StaticLedger::default()
        .with_member(Role::Stakeholder, Credential::Key(staker), 0, None)
        .complete(Role::Stakeholder);
    // Input order must not matter.
    for txs in [
        vec![def_tx.clone(), older.clone(), latest.clone()],
        vec![latest.clone(), def_tx.clone(), older.clone()],
    ] {
        let report = tally_survey(&txs, &survey, &ledger, &config(505)).unwrap();
        assert_eq!(report.status, SurveyStatus::Final);
        assert_eq!(
            counted_ids(&report),
            vec![ResponseId {
                tx_hash: latest.tx_hash,
                response_index: 0
            }]
        );
        assert_eq!(
            reason_of(
                &report,
                ResponseId {
                    tx_hash: older.tx_hash,
                    response_index: 0
                }
            ),
            Some(ExclusionReason::Superseded {
                by: ResponseId {
                    tx_hash: latest.tx_hash,
                    response_index: 0
                }
            })
        );
        // The latest answer is option 0 ("YES").
        assert_eq!(
            single_choice_counts(&report, Role::Stakeholder, 0),
            vec![1, 0, 0]
        );
    }
    // Same slot: the higher index in block wins.
    let a = payload_tx(
        h32(0x03),
        120_100_000,
        1,
        481,
        &Payload::Responses(vec![example_response("response-duplicate-latest.json")]),
        &[staker],
    );
    let b = payload_tx(
        h32(0x04),
        120_100_000,
        5,
        481,
        &Payload::Responses(vec![example_response("response-duplicate-older.json")]),
        &[staker],
    );
    let report = tally_survey(
        &[def_tx.clone(), a, b.clone()],
        &survey,
        &ledger,
        &config(505),
    )
    .unwrap();
    assert_eq!(
        counted_ids(&report),
        vec![ResponseId {
            tx_hash: b.tx_hash,
            response_index: 0
        }]
    );
    // Same transaction: the higher response_index wins.
    let both = Payload::Responses(vec![
        example_response("response-duplicate-latest.json"),
        example_response("response-duplicate-older.json"),
    ]);
    let c = payload_tx(h32(0x05), 120_100_000, 0, 481, &both, &[staker]);
    let report = tally_survey(&[def_tx, c.clone()], &survey, &ledger, &config(505)).unwrap();
    assert_eq!(
        counted_ids(&report),
        vec![ResponseId {
            tx_hash: c.tx_hash,
            response_index: 1
        }]
    );
    assert_eq!(
        single_choice_counts(&report, Role::Stakeholder, 0),
        vec![0, 1, 0]
    );
}

/// test-vector.md "Governance Action Linkage": the link attaches only if the survey exists and
/// its end_epoch equals the action's expiry epoch; failed linkage leaves the survey valid
/// standalone.
#[test]
fn behaviour_governance_action_linkage() {
    let link =
        SurveyLink::from_link_object(&example_json("governance-action-anchor-survey-link.json"))
            .unwrap();
    let (survey, def_tx) = defined("survey-single-choice.json", "bb", 1000, 480);
    assert_eq!(link.survey, survey);
    assert!(link.warnings.is_empty());
    let action = GovActionId {
        tx_id: h32(0x77),
        index: 0,
    };
    let staker = h28(0x11);
    let resp = payload_tx(
        h32(0x01),
        2000,
        0,
        490,
        &Payload::Responses(vec![example_response("response-single-choice.json")]),
        &[staker],
    );
    let base =
        StaticLedger::default().with_member(Role::Stakeholder, Credential::Key(staker), 0, None);
    for (expiry, attached) in [(504, true), (505, false), (503, false)] {
        let ledger = base.clone().with_link(
            link.survey,
            LinkedAction {
                action_id: action,
                expiry_epoch: expiry,
            },
        );
        let report = tally_survey(
            &[def_tx.clone(), resp.clone()],
            &survey,
            &ledger,
            &config(505),
        )
        .unwrap();
        assert_eq!(report.linkage.len(), 1);
        assert_eq!(report.linkage[0].accepted, attached, "expiry {expiry}");
        // Standalone validity is unaffected either way.
        assert_eq!(report.status, SurveyStatus::Final);
        assert_eq!(counted_ids(&report).len(), 1);
    }
}

/// test-vector.md "Optional Governance-Vote Binding", using the txctx example: no required
/// signers, one DRep vote (voter tag 2) on the linked action. The binding alone proves the
/// credential; a non-matching entry is not a binding and does not invalidate.
#[test]
fn behaviour_optional_vote_binding() {
    let ctx = example_json("txctx-linked-valid-single-voter-single-action.json");
    let survey_ref = &ctx["linkedSurveyRef"];
    let survey = SurveyRef {
        tx_id: hex32(survey_ref[0].as_str().unwrap()),
        index: survey_ref[1].as_u64().unwrap() as u16,
    };
    let action = GovActionId {
        tx_id: hex32(ctx["linkedActionId"]["txId"].as_str().unwrap()),
        index: ctx["linkedActionId"]["govActionIx"].as_u64().unwrap() as u16,
    };
    let (def_survey, def_tx) = defined("survey-mixed-role-shared.json", "15", 1000, 500);
    assert_eq!(def_survey, survey);
    let mut votes = Vec::new();
    for vp in ctx["votingProcedures"].as_array().unwrap() {
        let voter = &vp["voter"];
        for p in vp["procedures"].as_array().unwrap() {
            votes.push(VoteRecord {
                voter_tag: voter["tag"].as_u64().unwrap() as u8,
                credential_hash: Hash28::from_hex(voter["credential"][1].as_str().unwrap())
                    .unwrap(),
                gov_action_id: GovActionId {
                    tx_id: hex32(p["govActionId"]["txId"].as_str().unwrap()),
                    index: p["govActionId"]["govActionIx"].as_u64().unwrap() as u16,
                },
                vote: match p["vote"].as_str().unwrap() {
                    "yes" => Vote::Yes,
                    "no" => Vote::No,
                    _ => Vote::Abstain,
                },
            });
        }
    }
    assert!(ctx["requiredSigners"].as_array().unwrap().is_empty());
    let mut resp_tx = payload_tx(
        h32(0x42),
        ctx["responseTx"]["slot"].as_u64().unwrap(),
        ctx["responseTx"]["txIndexInBlock"].as_u64().unwrap() as u32,
        510,
        &Payload::Responses(vec![example_response("response-mixed-role-shared.json")]),
        &[],
    );
    resp_tx.votes = votes;
    let drep = Credential::Key(h28(0x11));
    let id = ResponseId {
        tx_hash: resp_tx.tx_hash,
        response_index: ctx["responseTx"]["responseIndex"].as_u64().unwrap() as u32,
    };
    let ledger = StaticLedger::default().with_member(Role::DRep, drep, 0, None);
    let linked = ledger.clone().with_link(
        survey,
        LinkedAction {
            action_id: action,
            expiry_epoch: 523,
        },
    );

    // Linked: proven by the binding alone.
    let report = tally_survey(
        &[def_tx.clone(), resp_tx.clone()],
        &survey,
        &linked,
        &config(524),
    )
    .unwrap();
    assert_eq!(counted_ids(&report), vec![id]);
    assert_eq!(
        report.audit_entry(&id).unwrap().proof,
        Some(ProofMethod::VoteBinding { action })
    );

    // Not linked (or linked with a misaligned expiry): no binding, and no required signer.
    for l in [
        ledger.clone(),
        ledger.clone().with_link(
            survey,
            LinkedAction {
                action_id: action,
                expiry_epoch: 524,
            },
        ),
    ] {
        let report = tally_survey(
            &[def_tx.clone(), resp_tx.clone()],
            &survey,
            &l,
            &config(524),
        )
        .unwrap();
        assert_eq!(
            reason_of(&report, id),
            Some(ExclusionReason::CredentialUnproven {
                failure: ProofFailure::KeyNotInRequiredSigners
            })
        );
    }

    // A vote on an unrelated action is not a binding; with the key in required_signers the
    // response is still valid by mechanism A (the vote does not invalidate it).
    let mut other = resp_tx.clone();
    other.votes[0].gov_action_id = GovActionId {
        tx_id: h32(0x99),
        index: 0,
    };
    let report = tally_survey(
        &[def_tx.clone(), other.clone()],
        &survey,
        &linked,
        &config(524),
    )
    .unwrap();
    assert!(matches!(
        reason_of(&report, id),
        Some(ExclusionReason::CredentialUnproven { .. })
    ));
    other.required_signers = vec![h28(0x11)];
    let report = tally_survey(&[def_tx.clone(), other], &survey, &linked, &config(524)).unwrap();
    assert_eq!(
        report.audit_entry(&id).unwrap().proof,
        Some(ProofMethod::RequiredSigner)
    );

    // A role mismatch (an SPO voter tag for a DRep claim) is not a binding either.
    let mut spo = resp_tx;
    spo.votes[0].voter_tag = 4;
    let report = tally_survey(&[def_tx, spo], &survey, &linked, &config(524)).unwrap();
    assert!(matches!(
        reason_of(&report, id),
        Some(ExclusionReason::CredentialUnproven { .. })
    ));
}

/// test-vector.md "Cancellation": the payload cancels [efef…, 0] when the transaction proves the
/// owner credential; a cancelled survey is not tallied.
#[test]
fn behaviour_cancellation() {
    let (survey, def_tx) = defined("survey-multi-select.json", "ef", 1000, 480);
    let drep = h28(0x22);
    let resp = payload_tx(
        h32(0x01),
        2000,
        0,
        490,
        &Payload::Responses(vec![example_response("response-multi-select.json")]),
        &[drep],
    );
    let ledger = StaticLedger::default().with_member(Role::DRep, Credential::Key(drep), 0, None);
    let cancel = |slot, epoch, signers: &[Hash28]| {
        payload_tx(
            h32(0xca),
            slot,
            0,
            epoch,
            &example_payload("cancellation.json"),
            signers,
        )
    };

    // Owner-signed, in time: cancelled, responses not tallied.
    let report = tally_survey(
        &[
            def_tx.clone(),
            resp.clone(),
            cancel(3000, 495, &[example_owner()]),
        ],
        &survey,
        &ledger,
        &config(505),
    )
    .unwrap();
    assert_eq!(report.status, SurveyStatus::Cancelled);
    assert!(report.cancellation.effective.is_some());
    assert!(report.roles.is_empty());
    assert_eq!(
        reason_of(
            &report,
            ResponseId {
                tx_hash: resp.tx_hash,
                response_index: 0
            }
        ),
        Some(ExclusionReason::SurveyCancelled)
    );

    // Not signed by the owner: a claim without effect.
    let report = tally_survey(
        &[def_tx.clone(), resp.clone(), cancel(3000, 495, &[drep])],
        &survey,
        &ledger,
        &config(505),
    )
    .unwrap();
    assert_eq!(report.status, SurveyStatus::Final);
    assert!(report.cancellation.effective.is_none());
    assert_eq!(report.cancellation.claims.len(), 1);
    assert_eq!(counted_ids(&report).len(), 1);

    // After end_epoch (504): invalid.
    let report = tally_survey(
        &[
            def_tx.clone(),
            resp.clone(),
            cancel(9000, 505, &[example_owner()]),
        ],
        &survey,
        &ledger,
        &config(506),
    )
    .unwrap();
    assert_eq!(report.status, SurveyStatus::Final);
    assert!(!report.cancellation.claims[0].effective);

    // In end_epoch itself: still valid (only "after" is invalid).
    let report = tally_survey(
        &[
            def_tx.clone(),
            resp.clone(),
            cancel(9000, 504, &[example_owner()]),
        ],
        &survey,
        &ledger,
        &config(506),
    )
    .unwrap();
    assert_eq!(report.status, SurveyStatus::Cancelled);

    // Before the definition's block: outside the window.
    let report = tally_survey(
        &[def_tx, resp, cancel(10, 470, &[example_owner()])],
        &survey,
        &ledger,
        &config(506),
    )
    .unwrap();
    assert_eq!(report.status, SurveyStatus::Final);
}

/// External presentation profile: parses, matches the README's external-content-mode example
/// (points allocation over 4 counted options), and verifies against its BLAKE2b-256 anchor.
#[test]
fn external_presentation_example() {
    let bytes = example_bytes("external-survey-presentation.json");
    let doc = ExternalPresentation::from_json_bytes(&bytes).unwrap();
    assert_eq!(doc.kind, cip179::presentation::PRESENTATION_KIND);
    assert_eq!(doc.questions.len(), 1);
    // README "Survey definition in external-content mode with a points-allocation question".
    // BLAKE2b-256 of the file computed independently with Python hashlib.
    let anchor = ContentAnchor {
        uri: "ipfs://bafy...survey".into(),
        hash: hex32("0cc9e89081b144176e56cc5a513731e269f4bf1002bf7e6416819e1b654e3606"),
    };
    assert!(anchor.verify(&bytes));
    let def = SurveyDefinition {
        spec_version: 5,
        owner: Credential::Key(example_owner()),
        title: "".into(),
        description: "".into(),
        eligible_roles: vec![Role::DRep, Role::Spo, Role::Stakeholder],
        end_epoch: 612,
        submission_mode: SubmissionMode::Public,
        questions: vec![Question {
            prompt: "".into(),
            kind: QuestionKind::PointsAllocation {
                options: OptionsOrCount::Count(4),
                budget: 100,
            },
            required: false,
        }],
        content_anchor: Some(anchor.clone()),
        personhood_policy: None,
        unknown_entries: vec![],
    };
    assert_eq!(validate_definition(&def), vec![]);
    assert_eq!(doc.check_against(&def), Vec::<String>::new());
    assert_eq!(doc.option_label(0, 1), Some("Governance UX"));
    assert!(ExternalPresentation::from_anchored_bytes(&bytes, &anchor).is_ok());
    let wrong = ContentAnchor {
        hash: h32(0xaa),
        ..anchor
    };
    assert!(ExternalPresentation::from_anchored_bytes(&bytes, &wrong).is_err());
    // The same survey without key 8 may not use the option-count form or empty texts.
    let mut inline = def;
    inline.content_anchor = None;
    let problems = validate_definition(&inline);
    assert!(problems
        .iter()
        .any(|p| p.code == ProblemCode::OptionCountRequiresExternal));
}

/// The CBOR diagnostic examples of the README (placeholders `cdcd…` filled to full length).
#[test]
fn readme_cbor_diagnostic_examples() {
    let opts = |xs: &[&str]| OptionsOrCount::Options(xs.iter().map(|s| s.to_string()).collect());
    let cips = ["CIP-0108", "CIP-0119", "CIP-0136", "CIP-0149"];
    let def = SurveyDefinition {
        spec_version: 5,
        owner: Credential::Key(example_owner()),
        title: "Dijkstra hard-fork CIP shortlist".into(),
        description: ChunkedText::Chunks(vec![
            "Select candidate CIPs for potential".into(),
            " inclusion in the Dijkstra hard fork.".into(),
        ]),
        eligible_roles: vec![Role::DRep],
        end_epoch: 504,
        submission_mode: SubmissionMode::Public,
        questions: vec![
            Question {
                prompt: ChunkedText::Chunks(vec![
                    "Which CIPs should be shortlisted".into(),
                    " for Dijkstra?".into(),
                ]),
                kind: QuestionKind::MultiSelect {
                    options: opts(&cips),
                    min_selections: 1,
                    max_selections: 4,
                },
                required: false,
            },
            Question {
                prompt: "Rank shortlisted CIPs by priority".into(),
                kind: QuestionKind::Ranking {
                    options: opts(&cips),
                    min_ranked: 1,
                    max_ranked: 3,
                },
                required: false,
            },
        ],
        content_anchor: None,
        personhood_policy: None,
        unknown_entries: vec![],
    };
    assert_eq!(validate_definition(&def), vec![]);
    let resp = SurveyResponse {
        spec_version: 5,
        survey_ref: SurveyRef {
            tx_id: h32(0xef),
            index: 0,
        },
        role: Role::DRep,
        credential: Credential::Key(h28(0xab)),
        answers: ResponseAnswers::Public(vec![
            AnswerItem::MultiSelect {
                question: 0,
                options: vec![1, 3],
            },
            AnswerItem::Ranking {
                question: 1,
                ranking: vec![3, 1, 0],
            },
        ]),
        rationale: Some(ContentAnchor {
            uri: "ipfs://bafy...rationale".into(),
            hash: h32(0xbb),
        }),
        unknown_entries: vec![],
    };
    assert_eq!(validate_response(&def, &resp), vec![]);
    // "Had the q0 answer been omitted, it would count as an abstain on q0."
    let mut abstain = resp.clone();
    abstain.answers = ResponseAnswers::Public(vec![AnswerItem::Ranking {
        question: 1,
        ranking: vec![3, 1, 0],
    }]);
    assert_eq!(validate_response(&def, &abstain), vec![]);
    // Round trips.
    for p in [
        Payload::Definitions(vec![def]),
        Payload::Responses(vec![resp]),
        Payload::Cancellations(vec![SurveyRef {
            tx_id: h32(0xef),
            index: 0,
        }]),
    ] {
        let cbor = p.to_metadata_cbor();
        assert_eq!(
            Payload::from_metadata(&decode_metadata(&cbor).unwrap()).unwrap(),
            p
        );
    }
}
