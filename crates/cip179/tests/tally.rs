//! CIP-179 v5 tally rules beyond the published behaviour vectors.

mod common;

use cip179::*;
use common::*;

fn opts(n: usize) -> OptionsOrCount {
    OptionsOrCount::Options((0..n).map(|i| format!("opt{i}")).collect())
}

fn q(kind: QuestionKind) -> Question {
    Question {
        prompt: format!("{} question", kind.type_name()).as_str().into(),
        kind,
        required: false,
    }
}

/// A survey with every question type, DRep and Keyholder eligible, end_epoch 50.
fn all_types() -> SurveyDefinition {
    SurveyDefinition {
        spec_version: SPEC_VERSION,
        owner: Credential::Key(h28(0xcd)),
        title: "All question types".into(),
        description: "Tally coverage".into(),
        eligible_roles: vec![Role::DRep, Role::Keyholder],
        end_epoch: 50,
        submission_mode: SubmissionMode::Public,
        questions: vec![
            q(QuestionKind::Custom {
                method_schema: ContentAnchor {
                    uri: "ipfs://schema".into(),
                    hash: h32(9),
                },
            }),
            q(QuestionKind::SingleChoice { options: opts(3) }),
            q(QuestionKind::MultiSelect {
                options: opts(4),
                min_selections: 0,
                max_selections: 4,
            }),
            q(QuestionKind::Ranking {
                options: opts(3),
                min_ranked: 1,
                max_ranked: 3,
            }),
            q(QuestionKind::NumericRange {
                constraints: NumericConstraints {
                    min: -10,
                    max: 10,
                    step: None,
                },
            }),
            q(QuestionKind::PointsAllocation {
                options: opts(2),
                budget: 10,
            }),
            q(QuestionKind::Rating {
                options: opts(2),
                scale: RatingScale::Numeric(NumericConstraints {
                    min: 1,
                    max: 5,
                    step: None,
                }),
                require_all: false,
            }),
        ],
        content_anchor: None,
        personhood_policy: None,
        unknown_entries: vec![],
    }
}

fn response(
    survey: SurveyRef,
    role: Role,
    cred: Credential,
    answers: Vec<AnswerItem>,
) -> SurveyResponse {
    SurveyResponse {
        spec_version: SPEC_VERSION,
        survey_ref: survey,
        role,
        credential: cred,
        answers: ResponseAnswers::Public(answers),
        rationale: None,
        unknown_entries: vec![],
    }
}

struct Fixture {
    survey: SurveyRef,
    txs: Vec<ChainTx>,
}

fn fixture(def: SurveyDefinition) -> Fixture {
    let id = h32(0xd0);
    Fixture {
        survey: SurveyRef {
            tx_id: id,
            index: 0,
        },
        txs: vec![payload_tx(
            id,
            1000,
            3,
            10,
            &Payload::Definitions(vec![def]),
            &[h28(0xcd)],
        )],
    }
}

impl Fixture {
    fn add(
        &mut self,
        hash: u8,
        slot: u64,
        tx_index: u32,
        epoch: u64,
        resps: Vec<SurveyResponse>,
        signers: &[Hash28],
    ) -> Hash32 {
        let h = h32(hash);
        self.txs.push(payload_tx(
            h,
            slot,
            tx_index,
            epoch,
            &Payload::Responses(resps),
            signers,
        ));
        h
    }
}

fn keyholder(survey: SurveyRef, kh: u8, answers: Vec<AnswerItem>) -> SurveyResponse {
    response(survey, Role::Keyholder, Credential::Key(h28(kh)), answers)
}

#[test]
fn aggregates_every_question_type() {
    let mut f = fixture(all_types());
    let s = f.survey;
    let a = vec![
        AnswerItem::Custom {
            question: 0,
            value: Metadatum::text("x"),
        },
        AnswerItem::SingleChoice {
            question: 1,
            option: 2,
        },
        AnswerItem::MultiSelect {
            question: 2,
            options: vec![0, 3],
        },
        AnswerItem::Ranking {
            question: 3,
            ranking: vec![2, 0, 1],
        },
        AnswerItem::Numeric {
            question: 4,
            value: -3,
        },
        AnswerItem::Points {
            question: 5,
            allocations: vec![(0, 10)],
        },
        AnswerItem::Rating {
            question: 6,
            ratings: vec![(0, 5), (1, 1)],
        },
    ];
    let b = vec![
        AnswerItem::Custom {
            question: 0,
            value: Metadatum::text("x"),
        },
        AnswerItem::SingleChoice {
            question: 1,
            option: 2,
        },
        AnswerItem::MultiSelect {
            question: 2,
            options: vec![],
        },
        AnswerItem::Ranking {
            question: 3,
            ranking: vec![2, 1],
        },
        AnswerItem::Numeric {
            question: 4,
            value: 4,
        },
        AnswerItem::Points {
            question: 5,
            allocations: vec![(0, 3), (1, 7)],
        },
        AnswerItem::Rating {
            question: 6,
            ratings: vec![(0, 2)],
        },
    ];
    // c answers only the single-choice question (abstains elsewhere).
    let c = vec![AnswerItem::SingleChoice {
        question: 1,
        option: 0,
    }];
    f.add(
        1,
        2000,
        0,
        11,
        vec![
            keyholder(s, 0xa1, a),
            keyholder(s, 0xa2, b),
            keyholder(s, 0xa3, c),
        ],
        &[h28(0xa1), h28(0xa2), h28(0xa3)],
    );
    let r = tally_survey(&f.txs, &s, &StaticLedger::default(), &config(51)).unwrap();
    assert_eq!(r.status, SurveyStatus::Final);
    let kh = r.role(Role::Keyholder).unwrap();
    assert_eq!(kh.counted, 3);
    let qs = &kh.questions;
    assert_eq!(
        qs.iter()
            .map(|t| (t.answered, t.abstained))
            .collect::<Vec<_>>(),
        vec![(2, 1), (3, 0), (2, 1), (2, 1), (2, 1), (2, 1), (2, 1)]
    );
    match &qs[0].result {
        QuestionResult::Custom { values } => assert_eq!(
            values,
            &vec![CustomValue {
                value: Metadatum::text("x"),
                count: 2
            }]
        ),
        o => panic!("{o:?}"),
    }
    assert_eq!(single_choice_counts(&r, Role::Keyholder, 1), vec![1, 0, 2]);
    match &qs[2].result {
        QuestionResult::MultiSelect {
            options,
            none_selected,
            sparse,
        } => {
            assert_eq!(
                options.iter().map(|o| o.count).collect::<Vec<_>>(),
                vec![1, 0, 0, 1]
            );
            assert_eq!(*none_selected, 1);
            assert!(!sparse);
            assert_eq!(options[3].label.as_deref(), Some("opt3"));
        }
        o => panic!("{o:?}"),
    }
    match &qs[3].result {
        QuestionResult::Ranking {
            first_preferences,
            ballots,
            ..
        } => {
            assert_eq!(
                first_preferences
                    .iter()
                    .map(|o| o.count)
                    .collect::<Vec<_>>(),
                vec![0, 0, 2]
            );
            assert_eq!(
                ballots,
                &vec![
                    RankingBallot {
                        ranking: vec![2, 0, 1],
                        count: 1
                    },
                    RankingBallot {
                        ranking: vec![2, 1],
                        count: 1
                    }
                ]
            );
        }
        o => panic!("{o:?}"),
    }
    match &qs[4].result {
        QuestionResult::Numeric {
            min,
            max,
            sum,
            mean,
            median,
            values,
        } => {
            assert_eq!((*min, *max, *sum), (Some(-3), Some(4), 1));
            assert_eq!(*mean, Some(0.5));
            assert_eq!(median.as_deref(), Some("0.5"));
            assert_eq!(values.len(), 2);
        }
        o => panic!("{o:?}"),
    }
    match &qs[5].result {
        QuestionResult::Points {
            budget, options, ..
        } => {
            assert_eq!(*budget, 10);
            assert_eq!(
                options
                    .iter()
                    .map(|o| (o.total, o.allocators))
                    .collect::<Vec<_>>(),
                vec![(13, 2), (7, 1)]
            );
            // Mean per answering response (unlisted options got 0 from that response).
            assert_eq!(
                options.iter().map(|o| o.mean).collect::<Vec<_>>(),
                vec![Some(6.5), Some(3.5)]
            );
        }
        o => panic!("{o:?}"),
    }
    match &qs[6].result {
        QuestionResult::Rating { options, .. } => {
            assert_eq!(
                options
                    .iter()
                    .map(|o| (o.raters, o.sum, o.mean))
                    .collect::<Vec<_>>(),
                vec![(2, 7, Some(3.5)), (1, 1, Some(1.0))]
            );
        }
        o => panic!("{o:?}"),
    }
    // DRep is eligible but nobody responded as DRep.
    assert_eq!(r.role(Role::DRep).unwrap().counted, 0);
    assert!(r.excluded.is_empty());
}

#[test]
fn response_window_and_epochs() {
    let mut f = fixture(all_types());
    let s = f.survey;
    let ans = || {
        vec![AnswerItem::SingleChoice {
            question: 1,
            option: 0,
        }]
    };
    // Earlier block than the definition (slot 1000): outside the window.
    let early = f.add(1, 999, 0, 10, vec![keyholder(s, 0xa1, ans())], &[h28(0xa1)]);
    // Same block, earlier index: inside (block granularity).
    let same_block = f.add(
        2,
        1000,
        0,
        10,
        vec![keyholder(s, 0xa2, ans())],
        &[h28(0xa2)],
    );
    // In end_epoch: inside; after: outside.
    let last = f.add(
        3,
        5000,
        0,
        50,
        vec![keyholder(s, 0xa3, ans())],
        &[h28(0xa3)],
    );
    let late = f.add(
        4,
        6000,
        0,
        51,
        vec![keyholder(s, 0xa4, ans())],
        &[h28(0xa4)],
    );
    let r = tally_survey(&f.txs, &s, &StaticLedger::default(), &config(52)).unwrap();
    let id = |h| ResponseId {
        tx_hash: h,
        response_index: 0,
    };
    assert_eq!(
        reason_of(&r, id(early)),
        Some(ExclusionReason::BeforeSurvey {
            definition_slot: 1000
        })
    );
    assert_eq!(reason_of(&r, id(same_block)), None);
    assert_eq!(reason_of(&r, id(last)), None);
    assert_eq!(
        reason_of(&r, id(late)),
        Some(ExclusionReason::AfterEndEpoch {
            epoch: 51,
            end_epoch: 50
        })
    );
    assert_eq!(r.exclusion_summary.get("before_survey"), Some(&1));
    assert_eq!(r.exclusion_summary.get("after_end_epoch"), Some(&1));
}

#[test]
fn definition_gates() {
    // end_epoch must exceed the defining transaction's epoch.
    let mut def = all_types();
    def.end_epoch = 10;
    let f = fixture(def);
    let r = tally_survey(&f.txs, &f.survey, &StaticLedger::default(), &config(5)).unwrap();
    assert_eq!(r.status, SurveyStatus::Untalliable);
    assert!(r
        .definition_problems
        .iter()
        .any(|p| p.code == ProblemCode::EndEpochNotAfterInclusion));

    // The defining transaction must prove the owner.
    let mut f = fixture(all_types());
    f.txs[0].required_signers.clear();
    let mut resp_tx = f.txs.clone();
    resp_tx.push(payload_tx(
        h32(1),
        2000,
        0,
        11,
        &Payload::Responses(vec![keyholder(
            f.survey,
            0xa1,
            vec![AnswerItem::SingleChoice {
                question: 1,
                option: 0,
            }],
        )]),
        &[h28(0xa1)],
    ));
    let r = tally_survey(&resp_tx, &f.survey, &StaticLedger::default(), &config(5)).unwrap();
    assert_eq!(r.status, SurveyStatus::Untalliable);
    assert!(r
        .definition_problems
        .iter()
        .any(|p| p.code == ProblemCode::OwnerUnproven));
    assert_eq!(r.audit[0].reason, Some(ExclusionReason::SurveyNotTalliable));
    assert!(r.roles.is_empty());

    // A Plutus-script owner has no proof path.
    let mut def = all_types();
    def.owner = Credential::Script(h28(0x5c));
    let f = fixture(def);
    let r = tally_survey(&f.txs, &f.survey, &StaticLedger::default(), &config(5)).unwrap();
    assert_eq!(r.status, SurveyStatus::Untalliable);

    // A native-script owner resolved by hash proves by its signers.
    let script = NativeScript::AtLeast {
        required: 1,
        scripts: vec![NativeScript::Sig {
            key_hash: h28(0xcd),
        }],
    };
    let mut def = all_types();
    def.owner = Credential::Script(script.hash());
    let f = fixture(def);
    let ledger = StaticLedger::default().with_native_script(script);
    let r = tally_survey(&f.txs, &f.survey, &ledger, &config(5)).unwrap();
    assert_eq!(r.status, SurveyStatus::Provisional);

    // Not found / malformed.
    let r = tally_survey(
        &f.txs,
        &SurveyRef {
            tx_id: h32(0xd0),
            index: 1,
        },
        &ledger,
        &config(5),
    )
    .unwrap();
    assert_eq!(r.status, SurveyStatus::NotFound);
    let mut bad = f.txs.clone();
    bad[0].metadata_17 = Some(Metadatum::List(vec![
        Metadatum::uint(0),
        Metadatum::List(vec![Metadatum::uint(1)]),
    ]));
    let r = tally_survey(&bad, &f.survey, &ledger, &config(5)).unwrap();
    assert_eq!(r.status, SurveyStatus::Malformed);
}

#[test]
fn role_validation_phases() {
    let mut f = fixture(all_types());
    let s = f.survey;
    let drep = Credential::Key(h28(0xd1));
    let ans = || {
        vec![AnswerItem::SingleChoice {
            question: 1,
            option: 1,
        }]
    };
    let h = f.add(
        1,
        2000,
        0,
        20,
        vec![response(s, Role::DRep, drep, ans())],
        &[h28(0xd1)],
    );
    let id = ResponseId {
        tx_hash: h,
        response_index: 0,
    };
    let run = |ledger: StaticLedger, current: u64| {
        tally_survey(&f.txs, &s, &ledger, &config(current)).unwrap()
    };

    // Registered throughout: counted.
    let r = run(
        StaticLedger::default().with_member(Role::DRep, drep, 0, None),
        60,
    );
    assert!(r.audit_entry(&id).unwrap().counted);
    // Retired before end_epoch: fails phase 2 at the end_epoch snapshot.
    let r = run(
        StaticLedger::default()
            .with_member(Role::DRep, drep, 0, Some(40))
            .complete(Role::DRep),
        60,
    );
    assert_eq!(
        reason_of(&r, id),
        Some(ExclusionReason::RoleNotValidated {
            phase: ValidationPhase::Snapshot,
            epoch: 50,
            membership: Membership::NotMember
        })
    );
    // While the survey is open, phase 2 uses the current epoch.
    let r = run(
        StaticLedger::default()
            .with_member(Role::DRep, drep, 0, Some(40))
            .complete(Role::DRep),
        30,
    );
    assert_eq!(r.status, SurveyStatus::Provisional);
    assert_eq!(r.snapshot_epoch, Some(30));
    assert!(r.audit_entry(&id).unwrap().counted);
    // Registered only after the response: fails phase 1.
    let r = run(
        StaticLedger::default()
            .with_member(Role::DRep, drep, 25, None)
            .complete(Role::DRep),
        60,
    );
    assert!(matches!(
        reason_of(&r, id),
        Some(ExclusionReason::RoleNotValidated {
            phase: ValidationPhase::Inclusion,
            ..
        })
    ));
    // Unknown membership is not a validation.
    let r = run(StaticLedger::default(), 60);
    assert_eq!(
        reason_of(&r, id),
        Some(ExclusionReason::RoleNotValidated {
            phase: ValidationPhase::Inclusion,
            epoch: 20,
            membership: Membership::Unknown
        })
    );
}

#[test]
fn credential_proof_and_validity_before_dedup() {
    let mut f = fixture(all_types());
    let s = f.survey;
    let ans = |o| {
        vec![AnswerItem::SingleChoice {
            question: 1,
            option: o,
        }]
    };
    let good = f.add(
        1,
        2000,
        0,
        11,
        vec![keyholder(s, 0xa1, ans(1))],
        &[h28(0xa1)],
    );
    // A later response by the same key that is invalid (option out of range) …
    let invalid = f.add(
        2,
        3000,
        0,
        12,
        vec![keyholder(s, 0xa1, ans(7))],
        &[h28(0xa1)],
    );
    // … and one that is not signed by the key: neither supersedes the valid one.
    let unsigned = f.add(
        3,
        4000,
        0,
        13,
        vec![keyholder(s, 0xa1, ans(2))],
        &[h28(0xee)],
    );
    let r = tally_survey(&f.txs, &s, &StaticLedger::default(), &config(60)).unwrap();
    let id = |h| ResponseId {
        tx_hash: h,
        response_index: 0,
    };
    assert_eq!(counted_ids(&r), vec![id(good)]);
    assert!(matches!(
        reason_of(&r, id(invalid)),
        Some(ExclusionReason::Invalid { .. })
    ));
    assert_eq!(
        reason_of(&r, id(unsigned)),
        Some(ExclusionReason::CredentialUnproven {
            failure: ProofFailure::KeyNotInRequiredSigners
        })
    );
    assert_eq!(single_choice_counts(&r, Role::Keyholder, 1), vec![0, 1, 0]);
}

#[test]
fn batched_payload_with_a_malformed_item() {
    let mut f = fixture(all_types());
    let s = f.survey;
    let good = keyholder(
        s,
        0xa1,
        vec![AnswerItem::SingleChoice {
            question: 1,
            option: 0,
        }],
    )
    .to_metadatum();
    // Item 0 names the survey but has an unknown role (5); item 1 is fine.
    let mut broken = good.as_map().unwrap().to_vec();
    broken[2].1 = Metadatum::uint(5);
    let payload = Metadatum::List(vec![
        Metadatum::uint(1),
        Metadatum::List(vec![Metadatum::Map(broken), good]),
    ]);
    let mut t = tx(h32(1), 2000, 0, 11);
    t.metadata_17 = Some(payload);
    t.required_signers = vec![h28(0xa1)];
    f.txs.push(t);
    let r = tally_survey(&f.txs, &s, &StaticLedger::default(), &config(60)).unwrap();
    assert!(matches!(
        reason_of(
            &r,
            ResponseId {
                tx_hash: h32(1),
                response_index: 0
            }
        ),
        Some(ExclusionReason::Malformed { .. })
    ));
    // The sibling keeps its on-chain position (1) and is counted.
    assert_eq!(
        counted_ids(&r),
        vec![ResponseId {
            tx_hash: h32(1),
            response_index: 1
        }]
    );
}

#[test]
fn sealed_survey_counts_participation_only() {
    let mut def = all_types();
    def.submission_mode = SubmissionMode::Sealed {
        chain_hash: h32(0x52),
        round: 1000,
        padding_size: 256,
    };
    let mut f = fixture(def);
    let s = f.survey;
    let mut sealed = keyholder(s, 0xa1, vec![]);
    sealed.answers = ResponseAnswers::Sealed(ChunkedBytes::new(&[7u8; 300]));
    let ok = f.add(1, 2000, 0, 11, vec![sealed], &[h28(0xa1)]);
    let plaintext = f.add(
        2,
        2100,
        0,
        11,
        vec![keyholder(
            s,
            0xa2,
            vec![AnswerItem::SingleChoice {
                question: 1,
                option: 0,
            }],
        )],
        &[h28(0xa2)],
    );
    let r = tally_survey(&f.txs, &s, &StaticLedger::default(), &config(60)).unwrap();
    let kh = r.role(Role::Keyholder).unwrap();
    assert!(kh.sealed && kh.questions.is_empty());
    assert_eq!(kh.counted, 1);
    assert_eq!(
        counted_ids(&r),
        vec![ResponseId {
            tx_hash: ok,
            response_index: 0
        }]
    );
    match reason_of(
        &r,
        ResponseId {
            tx_hash: plaintext,
            response_index: 0,
        },
    ) {
        Some(ExclusionReason::Invalid { problems }) => {
            assert_eq!(problems[0].code, ProblemCode::SealedAnswersRequired)
        }
        other => panic!("{other:?}"),
    }
    assert!(r.notes.iter().any(|n| n.contains("Sealed survey")));
}

#[test]
fn inconsistent_input_is_rejected() {
    let f = fixture(all_types());
    let mut dup = f.txs.clone();
    dup.push(f.txs[0].clone());
    assert_eq!(
        tally_survey(&dup, &f.survey, &StaticLedger::default(), &config(1)).unwrap_err(),
        TallyError::DuplicateTransaction(h32(0xd0))
    );
    let mut clash = f.txs.clone();
    clash.push(tx(h32(1), 1000, 3, 10));
    assert!(matches!(
        tally_survey(&clash, &f.survey, &StaticLedger::default(), &config(1)).unwrap_err(),
        TallyError::DuplicatePosition {
            slot: 1000,
            tx_index: 3
        }
    ));
}

/// A response whose survey_ref names its own transaction can never resolve (one transaction
/// carries one payload type), so it is reported against a survey that is not found.
#[test]
fn own_transaction_reference_never_resolves() {
    let mut f = fixture(all_types());
    let own = SurveyRef {
        tx_id: h32(7),
        index: 0,
    };
    f.add(
        7,
        2000,
        0,
        11,
        vec![keyholder(
            own,
            0xa1,
            vec![AnswerItem::SingleChoice {
                question: 1,
                option: 0,
            }],
        )],
        &[h28(0xa1)],
    );
    let r = tally_survey(&f.txs, &own, &StaticLedger::default(), &config(60)).unwrap();
    assert_eq!(r.status, SurveyStatus::NotFound);
    assert_eq!(r.audit[0].reason, Some(ExclusionReason::SurveyNotFound));
}

#[test]
fn reports_render_and_escape_on_chain_text() {
    let mut def = all_types();
    def.title = "<script>alert(1)</script> [x](http://evil) | * https://evil.example/claim www.evil.example".into();
    def.questions[1].kind = QuestionKind::SingleChoice {
        options: OptionsOrCount::Options(vec![
            "<img src=x onerror=alert(1)>".into(),
            "b|c".into(),
            "https://evil.example/a".into(),
        ]),
    };
    let mut f = fixture(def);
    let s = f.survey;
    f.add(
        1,
        2000,
        0,
        11,
        vec![keyholder(
            s,
            0xa1,
            vec![AnswerItem::SingleChoice {
                question: 1,
                option: 0,
            }],
        )],
        &[h28(0xa1)],
    );
    let cfg = TallyConfig {
        current_epoch: Some(60),
        label: Some("devnet <b>".into()),
        generated_at: Some("2026-10-02T00:00:00Z".into()),
        accepted_deployment: None,
    };
    let r = tally_survey(&f.txs, &s, &StaticLedger::default(), &cfg).unwrap();

    let html = r.render_html();
    assert!(html.starts_with("<!doctype html>"));
    assert!(!html.contains("<script>"));
    assert!(!html.contains("<img"));
    assert!(!html.contains("<b>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(
        !html.contains("http://") || !html.contains("<a "),
        "no links are emitted"
    );
    assert!(
        !html.contains("src=\"http") && !html.contains("<link") && !html.contains("@import"),
        "no external resources"
    );

    let md = r.render_markdown();
    assert!(md.contains("&lt;script&gt;"));
    assert!(md.contains("\\[x\\]\\(http\u{200B}://evil\\)"));
    assert!(md.contains("b\\|c"));
    assert!(!md.contains("<img"));
    // No bare URL or www. name from the chain survives for a GFM autolink to pick up (title in
    // the heading, option label in a table cell).
    let scheme_colon = md
        .as_bytes()
        .windows(4)
        .any(|w| w[0].is_ascii_alphanumeric() && &w[1..] == b"://");
    assert!(!scheme_colon && !md.contains("www."), "{md}");
    assert!(md.contains("https\u{200B}://evil.example/claim www\u{200B}.evil.example"));
    assert!(md.contains("https\u{200B}://evil.example/a"));

    // serde round trip of the whole report.
    let json = r.to_json_pretty();
    let back: SurveyReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back, r);
    // Deterministic: the same input renders identically.
    let again = tally_survey(&f.txs, &s, &StaticLedger::default(), &cfg).unwrap();
    assert_eq!(again.render_html(), html);
    assert_eq!(again.to_json_pretty(), json);
}

#[test]
fn many_options_are_listed_sparsely() {
    let mut def = all_types();
    def.content_anchor = Some(ContentAnchor {
        uri: "ipfs://doc".into(),
        hash: h32(3),
    });
    def.questions[1].kind = QuestionKind::SingleChoice {
        options: OptionsOrCount::Count(1 << 40),
    };
    let mut f = fixture(def);
    let s = f.survey;
    f.add(
        1,
        2000,
        0,
        11,
        vec![keyholder(
            s,
            0xa1,
            vec![AnswerItem::SingleChoice {
                question: 1,
                option: 123_456_789,
            }],
        )],
        &[h28(0xa1)],
    );
    let r = tally_survey(&f.txs, &s, &StaticLedger::default(), &config(60)).unwrap();
    match &r.role(Role::Keyholder).unwrap().questions[1].result {
        QuestionResult::SingleChoice { options, sparse } => {
            assert!(*sparse);
            assert_eq!(
                options,
                &vec![OptionCount {
                    index: 123_456_789,
                    label: None,
                    count: 1
                }]
            );
        }
        o => panic!("{o:?}"),
    }
}

#[test]
fn tally_all_and_chain_index() {
    let mut f = fixture(all_types());
    let second = SurveyRef {
        tx_id: h32(0xe0),
        index: 0,
    };
    let mut def2 = all_types();
    def2.title = "Second".into();
    f.txs.push(payload_tx(
        second.tx_id,
        1500,
        0,
        10,
        &Payload::Definitions(vec![def2]),
        &[h28(0xcd)],
    ));
    let reports = tally_all(&f.txs, &StaticLedger::default(), &config(60)).unwrap();
    assert_eq!(
        reports.iter().map(|r| r.survey).collect::<Vec<_>>(),
        vec![f.survey, second]
    );
    let index = ChainIndex::new(&f.txs).unwrap();
    assert_eq!(index.surveys(), &[f.survey, second]);
    assert!(index.malformed_records().is_empty());
}

/// CIP-179 "Deduplication": the identity is (survey_ref, role, credential). One key answering
/// as DRep and as Keyholder has two identities, and both responses count.
#[test]
fn dedup_identity_includes_the_role() {
    let mut f = fixture(all_types());
    let s = f.survey;
    let key = Credential::Key(h28(0xd1));
    let ans = |o| {
        vec![AnswerItem::SingleChoice {
            question: 1,
            option: o,
        }]
    };
    let h = f.add(
        1,
        2000,
        0,
        11,
        vec![
            response(s, Role::DRep, key, ans(0)),
            response(s, Role::Keyholder, key, ans(1)),
        ],
        &[h28(0xd1)],
    );
    let ledger = StaticLedger::default()
        .with_member(Role::DRep, key, 0, None)
        .complete(Role::DRep);
    let r = tally_survey(&f.txs, &s, &ledger, &config(60)).unwrap();
    let id = |i| ResponseId {
        tx_hash: h,
        response_index: i,
    };
    assert_eq!(counted_ids(&r), vec![id(0), id(1)]);
    assert_eq!(single_choice_counts(&r, Role::DRep, 1), vec![1, 0, 0]);
    assert_eq!(single_choice_counts(&r, Role::Keyholder, 1), vec![0, 1, 0]);
}

/// README "Survey Cancellation": a cancellation "MUST resolve to a previously published survey
/// definition", so one earlier in the definition's own block (lower tx_index) has no effect,
/// while one later in that block does.
#[test]
fn cancellation_must_follow_the_definition_in_chain_order() {
    let f = fixture(all_types()); // definition at (slot 1000, tx_index 3)
    let cancel = |tx_index| {
        payload_tx(
            h32(0xca),
            1000,
            tx_index,
            10,
            &Payload::Cancellations(vec![f.survey]),
            &[h28(0xcd)],
        )
    };
    let mut before = f.txs.clone();
    before.push(cancel(0));
    let r = tally_survey(&before, &f.survey, &StaticLedger::default(), &config(60)).unwrap();
    assert_eq!(r.status, SurveyStatus::Final);
    assert!(r.cancellation.effective.is_none());
    let claim = &r.cancellation.claims[0];
    assert!(!claim.effective);
    assert!(
        claim
            .reason
            .as_deref()
            .unwrap()
            .contains("precedes the definition"),
        "{claim:?}"
    );

    let mut after = f.txs.clone();
    after.push(cancel(5));
    let r = tally_survey(&after, &f.survey, &StaticLedger::default(), &config(60)).unwrap();
    assert_eq!(r.status, SurveyStatus::Cancelled);
}

/// end_epoch is inclusive ("Epoch Semantics"): during end_epoch responses may still arrive, so
/// the tally is provisional; it is final from end_epoch + 1 on.
#[test]
fn tally_during_end_epoch_is_provisional() {
    let f = fixture(all_types()); // end_epoch 50
    let run = |current| {
        tally_survey(
            &f.txs,
            &f.survey,
            &StaticLedger::default(),
            &config(current),
        )
        .unwrap()
    };
    let r = run(50);
    assert_eq!(r.status, SurveyStatus::Provisional);
    assert_eq!(r.snapshot_epoch, Some(50));
    let r = run(51);
    assert_eq!(r.status, SurveyStatus::Final);
    assert_eq!(r.snapshot_epoch, Some(50));
}

/// A configured current epoch below the epochs present in the input is stale: the phase-2
/// snapshot must not precede a response's own inclusion epoch.
#[test]
fn stale_current_epoch_is_raised_to_the_latest_input_epoch() {
    let mut f = fixture(all_types());
    let s = f.survey;
    let drep = Credential::Key(h28(0xd1));
    let h = f.add(
        1,
        2000,
        0,
        15,
        vec![response(
            s,
            Role::DRep,
            drep,
            vec![AnswerItem::SingleChoice {
                question: 1,
                option: 0,
            }],
        )],
        &[h28(0xd1)],
    );
    let ledger = StaticLedger::default()
        .with_member(Role::DRep, drep, 14, None)
        .complete(Role::DRep);
    let r = tally_survey(&f.txs, &s, &ledger, &config(12)).unwrap();
    assert_eq!(r.status, SurveyStatus::Provisional);
    assert_eq!(r.current_epoch, Some(12)); // as configured
    assert_eq!(r.snapshot_epoch, Some(15));
    assert!(
        r.audit_entry(&ResponseId {
            tx_hash: h,
            response_index: 0
        })
        .unwrap()
        .counted
    );
    assert!(
        r.notes.iter().any(|n| n.contains("current epoch 12")),
        "{:?}",
        r.notes
    );
    // An input epoch past end_epoch makes the tally final whatever the configuration says.
    let mut late = f.txs.clone();
    late.push(tx(h32(0x77), 9000, 0, 51));
    let r = tally_survey(&late, &s, &ledger, &config(12)).unwrap();
    assert_eq!(r.status, SurveyStatus::Final);
}

/// "Encoding Conventions": keys out of order or not unsigned integers are warnings shown in
/// the report; the records still count.
#[test]
fn encoding_warnings_are_reported_not_disqualifying() {
    let mut def = all_types();
    def.unknown_entries = vec![(Metadatum::text("weight"), Metadatum::uint(1000))];
    let mut f = fixture(def);
    let s = f.survey;
    let resp = keyholder(
        s,
        0xa1,
        vec![AnswerItem::SingleChoice {
            question: 1,
            option: 0,
        }],
    );
    // The response map on the wire with keys 1, 0, 2, 3, 4.
    let mut entries = resp.to_metadatum().as_map().unwrap().to_vec();
    entries.swap(0, 1);
    let mut t = tx(h32(1), 2000, 0, 11);
    t.metadata_17 = Some(Metadatum::List(vec![
        Metadatum::uint(1),
        Metadatum::List(vec![Metadatum::Map(entries)]),
    ]));
    t.required_signers = vec![h28(0xa1)];
    f.txs.push(t);
    // The definition map on the wire with keys 1, 0, 2, …: a warning in definition_problems.
    let def_payload = f.txs[0].metadata_17.as_ref().unwrap().as_list().unwrap();
    let mut def_entries = def_payload[1].as_list().unwrap()[0]
        .as_map()
        .unwrap()
        .to_vec();
    def_entries.swap(0, 1);
    f.txs[0].metadata_17 = Some(Metadatum::List(vec![
        Metadatum::uint(0),
        Metadatum::List(vec![Metadatum::Map(def_entries)]),
    ]));
    let r = tally_survey(&f.txs, &s, &StaticLedger::default(), &config(60)).unwrap();
    assert_eq!(r.status, SurveyStatus::Final);
    let def_warnings: Vec<ProblemCode> = r
        .definition_problems
        .iter()
        .filter(|p| p.severity == Severity::Warning)
        .map(|p| p.code)
        .collect();
    assert_eq!(
        def_warnings,
        vec![ProblemCode::NonIntegerKey, ProblemCode::KeysNotAscending]
    );
    let e = &r.audit[0];
    assert!(e.counted);
    assert_eq!(
        e.warnings.iter().map(|p| p.code).collect::<Vec<_>>(),
        vec![ProblemCode::KeysNotAscending]
    );
    assert!(r
        .render_markdown()
        .contains("counted \\(warning: map keys are not in ascending order"));
    assert!(r
        .render_html()
        .contains("✓ counted (warning: map keys are not in ascending order"));
    // Warnings are omitted from JSON when there are none, and round-trip when present.
    let json = serde_json::to_value(&r).unwrap();
    assert!(json["audit"][0]["warnings"].is_array());
    assert_eq!(serde_json::from_value::<SurveyReport>(json).unwrap(), r);
}

/// A metadatum nested `depth` levels deep.
fn nested(depth: usize) -> Metadatum {
    let mut m = Metadatum::uint(0);
    for _ in 0..depth {
        m = Metadatum::List(vec![m]);
    }
    m
}

/// The JSON input form survives what any respondent can put on chain: a valid Keyholder
/// response with an unrecognized key (which decoders ignore) holding a deeply nested value.
/// At depth 60 the old detailed-schema form exceeded serde_json's recursion limit and made the
/// whole transaction array unreadable; the hex form reads, and tallies as in-process. Beyond
/// the decoder's limit (600 levels) the transaction is reported as ignored and everything else
/// is tallied.
#[test]
fn json_input_survives_deeply_nested_metadata() {
    let build = |depth: usize| {
        let mut f = fixture(all_types());
        let s = f.survey;
        let ans = || {
            vec![AnswerItem::SingleChoice {
                question: 1,
                option: 0,
            }]
        };
        f.add(
            1,
            2000,
            0,
            11,
            vec![keyholder(s, 0xa1, ans())],
            &[h28(0xa1)],
        );
        let mut deep = keyholder(s, 0xa2, ans());
        deep.unknown_entries = vec![(Metadatum::uint(99), nested(depth))];
        f.add(2, 2100, 0, 11, vec![deep], &[h28(0xa2)]);
        f
    };

    let f = build(60);
    // The old form, detailed-schema metadata inside the transaction array, is beyond
    // serde_json's default recursion limit (128) at this depth: 2 JSON levels per metadata
    // level plus the envelope.
    let old: Vec<serde_json::Value> = f
        .txs
        .iter()
        .map(|t| serde_json::json!({ "metadata_17": t.metadata_17.as_ref().map(Metadatum::to_detailed_json) }))
        .collect();
    let err = serde_json::from_str::<serde_json::Value>(&serde_json::to_string(&old).unwrap())
        .unwrap_err();
    assert!(err.to_string().contains("recursion limit"), "{err}");
    let json = serde_json::to_string(&f.txs).unwrap();
    let read: Vec<ChainTx> = serde_json::from_str(&json).unwrap();
    assert_eq!(read, f.txs);
    let r = tally_survey(&read, &f.survey, &StaticLedger::default(), &config(60)).unwrap();
    assert_eq!(r.role(Role::Keyholder).unwrap().counted, 2);
    assert_eq!(
        r,
        tally_survey(&f.txs, &f.survey, &StaticLedger::default(), &config(60)).unwrap()
    );

    let f = build(600);
    let json = serde_json::to_string(&f.txs).unwrap();
    let read: Vec<ChainTx> = serde_json::from_str(&json).unwrap();
    let deep_tx = read.iter().find(|t| t.tx_hash == h32(2)).unwrap();
    assert!(deep_tx.metadata_17.is_none());
    assert!(deep_tx.metadata_17_undecodable.is_some());
    let r = tally_survey(&read, &f.survey, &StaticLedger::default(), &config(60)).unwrap();
    assert_eq!(r.status, SurveyStatus::Final);
    assert_eq!(r.role(Role::Keyholder).unwrap().counted, 1);
    let ignored: Vec<&IgnoredTx> = r
        .ignored_transactions
        .iter()
        .filter(|t| t.tx.tx_hash == h32(2))
        .collect();
    assert_eq!(ignored.len(), 1);
    assert!(
        ignored[0].reason.contains("does not decode") && ignored[0].reason.contains("512"),
        "{}",
        ignored[0].reason
    );
    assert_eq!(ChainIndex::new(&read).unwrap().malformed_records().len(), 1);
}

/// The same for native scripts, which a respondent's own transaction can witness at any depth:
/// all[all[…sig…]] 80 levels deep (beyond what the old nested cardano-cli JSON form could read
/// inside a transaction array) reads and proves the credential; 600 levels deep (beyond the
/// decoder's limit) reads, and only that response is excluded, with a specific reason.
#[test]
fn json_input_survives_deeply_nested_native_scripts() {
    let script_cbor = |depth: usize, key: u8| {
        hex::decode(format!(
            "{}8200581c{}",
            "820181".repeat(depth),
            hex::encode([key; 28])
        ))
        .unwrap()
    };
    let mut f = fixture(all_types());
    let s = f.survey;
    let ans = || {
        vec![AnswerItem::SingleChoice {
            question: 1,
            option: 0,
        }]
    };
    let mut ids = vec![];
    for (i, depth) in [(1u8, 80usize), (2, 600)] {
        let cbor = script_cbor(depth, 0xa0 + i);
        let hash = cip179::chain::native_script_hash(&cbor);
        let resp = response(s, Role::Keyholder, Credential::Script(hash), ans());
        let h = f.add(i, 2000 + u64::from(i), 0, 11, vec![resp], &[h28(0xa0 + i)]);
        let t = f.txs.last_mut().unwrap();
        assert_eq!(t.add_native_script_cbor(hash, &cbor), depth == 80);
        ids.push(ResponseId {
            tx_hash: h,
            response_index: 0,
        });
    }
    f.add(
        3,
        2003,
        0,
        11,
        vec![keyholder(s, 0xa3, ans())],
        &[h28(0xa3)],
    );

    // The old nested form of the 80-deep script, inside a transaction array, was unreadable.
    let deep80 = NativeScript::from_cbor(&script_cbor(80, 0xa1)).unwrap();
    let old = serde_json::json!([{ "native_scripts": [{ "script": deep80 }] }]);
    let err = serde_json::from_str::<serde_json::Value>(&old.to_string()).unwrap_err();
    assert!(err.to_string().contains("recursion limit"), "{err}");

    let json = serde_json::to_string(&f.txs).unwrap();
    let read: Vec<ChainTx> = serde_json::from_str(&json).unwrap();
    assert_eq!(read, f.txs);
    let r = tally_survey(&read, &s, &StaticLedger::default(), &config(60)).unwrap();
    assert_eq!(r.role(Role::Keyholder).unwrap().counted, 2);
    assert_eq!(
        r.audit_entry(&ids[0]).unwrap().proof,
        Some(ProofMethod::NativeScript { witnessed: true })
    );
    assert_eq!(
        reason_of(&r, ids[1]),
        Some(ExclusionReason::CredentialUnproven {
            failure: ProofFailure::NativeScriptUndecodable
        })
    );
}
