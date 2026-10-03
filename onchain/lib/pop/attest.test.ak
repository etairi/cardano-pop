//// Tests of the attestation checks without the pairing (`attest.prepare` and its parts), and of
//// `attest.verify` / `attest.verify_all` with the test-only simulated 8-input key. Every negative
//// test changes one thing in a baseline that passes.

use aiken/collection/list
use aiken/interval.{
  Finite, Interval, IntervalBound, NegativeInfinity, PositiveInfinity,
}
use aiken/primitive/bytearray
use cardano/transaction.{DatumHash, Input, NoDatum, Output, Transaction}
use pop/attest
use pop/constants.{day_ms, q}
use pop/fixtures.{StatementVector}
use pop/groth16
use pop/testkit
use pop/types.{Attestation, H2CHint, IssuerDatum, VerifyingKey}

const policy = fixtures.sim_registry_policy

const today = fixtures.sim_today

const a0: Attestation = fixtures.sim_attestation_0

fn registry(datum: IssuerDatum) -> Input {
  testkit.registry_input(policy, fixtures.sim_issuer, datum)
}

fn tx(signers: List<ByteArray>) -> Transaction {
  testkit.attest_tx(registry(fixtures.sim_issuer_datum), signers, today)
}

fn with_range(range: Interval) -> Transaction {
  Transaction { ..tx([a0.voter]), validity_range: range }
}

fn bound(t: Int, inclusive: Bool) -> IntervalBound {
  IntervalBound { bound_type: Finite(t), is_inclusive: inclusive }
}

// ----------------------------------------------------------------------------- SPEC §5.1 encodings

test ctx_bytes_match_reference() {
  list.all(
    fixtures.statement_vectors,
    fn(v: StatementVector) {
      attest.ctx_bytes(v.survey_tx_id, v.survey_index) == v.ctx
    },
  )
}

test statement_matches_reference() {
  list.all(
    fixtures.statement_vectors,
    fn(v: StatementVector) {
      attest.statement(v.survey_tx_id, v.survey_index, v.kh) == v.statement
    },
  )
}

test statement_is_248_bits() {
  list.all(
    fixtures.statement_vectors,
    fn(v: StatementVector) {
      v.statement < 452312848583266388373324160190187140051835877600158453279131187530910662656
    },
  )
}

test statement_binds_voter_and_survey() {
  let s = attest.statement(a0.survey_tx_id, a0.survey_index, a0.voter)
  and {
    s != attest.statement(a0.survey_tx_id, a0.survey_index + 1, a0.voter),
    s != attest.statement(
      a0.survey_tx_id,
      a0.survey_index,
      fixtures.sim_attestation_1.voter,
    ),
    s != attest.statement(
      #"0000000000000000000000000000000000000000000000000000000000000000",
      a0.survey_index,
      a0.voter,
    ),
  }
}

test be2_bounds() {
  and {
    attest.be2(0) == #"0000",
    attest.be2(258) == #"0102",
    attest.be2(65535) == #"ffff",
  }
}

// `be2` returns 2 bytes or halts, so these `fail` tests are `True` exactly on acceptance.
test be2_rejects_65536() fail {
  bytearray.length(attest.be2(65536)) == 2
}

test be2_rejects_minus_one() fail {
  bytearray.length(attest.be2(-1)) == 2
}

// ----------------------------------------------------------------------------- SPEC §6.2 item 4

test within_day_conway_shape() {
  // [today·D, (today+1)·D) is the whole day
  attest.within_day(
    testkit.validity(today * day_ms, ( today + 1 ) * day_ms),
    today,
  )
}

test within_day_lower_before_day() {
  !attest.within_day(
    testkit.validity(today * day_ms - 1, today * day_ms + 10),
    today,
  )
}

test within_day_upper_after_day_exclusive() {
  !attest.within_day(
    testkit.validity(today * day_ms, ( today + 1 ) * day_ms + 1),
    today,
  )
}

test within_day_upper_inclusive_at_day_end() {
  // inclusive upper bound (today+1)·D would admit the first ms of the next day
  !attest.within_day(
    Interval {
      lower_bound: bound(today * day_ms, True),
      upper_bound: bound(( today + 1 ) * day_ms, True),
    },
    today,
  )
}

test within_day_upper_inclusive_last_ms() {
  attest.within_day(
    Interval {
      lower_bound: bound(today * day_ms, True),
      upper_bound: bound(( today + 1 ) * day_ms - 1, True),
    },
    today,
  )
}

test within_day_lower_exclusive_compared_as_written() {
  and {
    attest.within_day(
      Interval {
        lower_bound: bound(today * day_ms, False),
        upper_bound: bound(today * day_ms + 10, False),
      },
      today,
    ),
    !attest.within_day(
      Interval {
        lower_bound: bound(today * day_ms - 1, False),
        upper_bound: bound(today * day_ms + 10, False),
      },
      today,
    ),
  }
}

test within_day_unbounded_upper() {
  !attest.within_day(
    Interval {
      lower_bound: bound(today * day_ms, True),
      upper_bound: IntervalBound {
        bound_type: PositiveInfinity,
        is_inclusive: True,
      },
    },
    today,
  )
}

test within_day_unbounded_lower() {
  !attest.within_day(
    Interval {
      lower_bound: IntervalBound {
        bound_type: NegativeInfinity,
        is_inclusive: True,
      },
      upper_bound: bound(today * day_ms + 10, False),
    },
    today,
  )
}

test within_day_everything() {
  !attest.within_day(interval.everything, today)
}

test within_day_other_day() {
  !attest.within_day(
    testkit.validity(today * day_ms + 10, today * day_ms + 20),
    today + 1,
  )
}

// ----------------------------------------------------------------------------- SPEC §6.2 item 2

test well_formed_baseline() {
  attest.well_formed(a0)
}

test well_formed_rejects_each_field() {
  list.all(
    [
      Attestation { ..a0, survey_tx_id: #"00" },
      Attestation { ..a0, issuer: #"0011" },
      Attestation { ..a0, voter: #"" },
      Attestation { ..a0, proof_c: #"00" },
      Attestation { ..a0, proof_a: a0.proof_b },
      Attestation { ..a0, proof_b: a0.proof_a },
      Attestation { ..a0, survey_index: -1 },
      Attestation { ..a0, survey_index: 65536 },
      Attestation { ..a0, nullifier: -1 },
      Attestation { ..a0, nullifier: q },
      Attestation { ..a0, today: -1 },
      Attestation { ..a0, today: 4294967296 },
    ],
    fn(att) { !attest.well_formed(att) },
  )
}

test well_formed_accepts_bounds() {
  and {
    attest.well_formed(Attestation { ..a0, survey_index: 65535 }),
    attest.well_formed(Attestation { ..a0, nullifier: q - 1 }),
    attest.well_formed(Attestation { ..a0, nullifier: 0 }),
    attest.well_formed(Attestation { ..a0, today: 4294967295 }),
  }
}

// ----------------------------------------------------------------------------- SPEC §6.2 item 1

test find_issuer_baseline() {
  attest.find_issuer(
    [registry(fixtures.sim_issuer_datum)],
    policy,
    fixtures.sim_issuer,
  ) == fixtures.sim_issuer_datum
}

test find_issuer_among_other_reference_inputs() {
  let other = testkit.wallet_input(testkit.out_ref(0x1, 3))
  attest.find_issuer(
    [other, registry(fixtures.sim_issuer_datum), other],
    policy,
    fixtures.sim_issuer,
  ) == fixtures.sim_issuer_datum
}

test find_issuer_missing() fail {
  attest.find_issuer([], policy, fixtures.sim_issuer) == fixtures.sim_issuer_datum
}

test find_issuer_wrong_policy() fail {
  attest.find_issuer(
    [registry(fixtures.sim_issuer_datum)],
    testkit.registry_hash,
    fixtures.sim_issuer,
  ) == fixtures.sim_issuer_datum
}

test find_issuer_datum_hash_rejected() fail {
  let input = registry(fixtures.sim_issuer_datum)
  let output = Output {
    ..input.output,
    datum: DatumHash(
      #"0000000000000000000000000000000000000000000000000000000000000000",
    ),
  }
  attest.find_issuer([Input { ..input, output }], policy, fixtures.sim_issuer) == fixtures.sim_issuer_datum
}

test find_issuer_no_datum_rejected() fail {
  let input = registry(fixtures.sim_issuer_datum)
  let output = Output { ..input.output, datum: NoDatum }
  attest.find_issuer([Input { ..input, output }], policy, fixtures.sim_issuer) == fixtures.sim_issuer_datum
}

test find_issuer_malformed_datum_rejected() fail {
  let input = testkit.registry_input(policy, fixtures.sim_issuer, 42)
  attest.find_issuer([input], policy, fixtures.sim_issuer) == fixtures.sim_issuer_datum
}

test datum_in_field_rejects_each_integer() {
  let d = fixtures.sim_issuer_datum
  and {
    attest.datum_in_field(d),
    !attest.datum_in_field(IssuerDatum { ..d, ipk_x: d.ipk_x + q }),
    !attest.datum_in_field(IssuerDatum { ..d, ipk_y: -1 }),
    !attest.datum_in_field(IssuerDatum { ..d, prf_base_x: q }),
    !attest.datum_in_field(IssuerDatum { ..d, prf_base_y: d.prf_base_y + q }),
    !attest.datum_in_field(IssuerDatum { ..d, revocation_root: q }),
  }
}

// ----------------------------------------------------------------------------- prepare (items 1–5)

/// `True` iff `attest.prepare` accepts `att` in `t`: on success it returns the 8 public inputs,
/// otherwise it halts. The negative tests below are `fail` tests on `prepared(..)`. An Aiken
/// `fail` test passes when its body halts AND when it returns `False`, so the body must be `True`
/// on acceptance: comparing with a value `prepare` never returns, e.g. `[]`, would make the test
/// pass whatever `prepare` does.
fn prepared(att: Attestation, t: Transaction) -> Bool {
  list.length(attest.prepare(policy, att, t)) == 8
}

/// The whole public-input derivation agrees with the Python reference: `sim_inputs_0` was
/// computed by scripts/gen_fixtures.py from h2c_ref.py.
test prepare_baseline_matches_reference_inputs() {
  // also guards the `fail` tests below: `prepared` is `True` for the baseline
  and {
    attest.prepare(policy, a0, tx([a0.voter])) == fixtures.sim_inputs_0,
    prepared(a0, tx([a0.voter])),
  }
}

test prepare_all_fixtures() {
  list.all(
    [
      (fixtures.sim_attestation_1, fixtures.sim_inputs_1),
      (fixtures.sim_attestation_2, fixtures.sim_inputs_2),
      (fixtures.sim_attestation_3, fixtures.sim_inputs_3),
    ],
    fn(case) {
      let (att, inputs) = case
      attest.prepare(policy, att, tx([att.voter])) == inputs
    },
  )
}

test prepare_public_input_order() {
  // [ipk.x, statement, nullifier, H(ipk).x, H(ipk).y, H(ctx).x, H(ctx).y, today]
  expect [ipk_x,
        st, n, hx, hy, cx, cy, d] = attest.prepare(policy, a0, tx([a0.voter]))
  and {
    ipk_x == fixtures.sim_issuer_datum.ipk_x,
    st == attest.statement(a0.survey_tx_id, a0.survey_index, a0.voter),
    n == a0.nullifier,
    hx == fixtures.sim_issuer_datum.prf_base_x,
    hy == fixtures.sim_issuer_datum.prf_base_y,
    cx == a0.h2c.x8,
    cy == a0.h2c.y8,
    d == today,
  }
}

test prepare_voter_not_signing() fail {
  prepared(a0, tx([testkit.wallet_key]))
}

test prepare_no_signers() fail {
  prepared(a0, tx([]))
}

test prepare_missing_registry() fail {
  prepared(a0, Transaction { ..tx([a0.voter]), reference_inputs: [] })
}

/// `prf_base_x + q` is public input 3 shifted by `q`, which the pairing check alone would accept
/// (`datum_plus_q_passes_pairing_but_not_prepare`); only `datum_in_field` rejects it.
test prepare_datum_out_of_range() fail {
  let d = fixtures.sim_issuer_datum
  let t = testkit.attest_tx(
    registry(IssuerDatum { ..d, prf_base_x: d.prf_base_x + q }),
    [a0.voter],
    today,
  )
  prepared(a0, t)
}

test prepare_datum_revocation_root_out_of_range() fail {
  let d = fixtures.sim_issuer_datum
  let t = testkit.attest_tx(
    registry(IssuerDatum { ..d, revocation_root: q }),
    [a0.voter],
    today,
  )
  prepared(a0, t)
}

test prepare_nullifier_out_of_range() fail {
  prepared(Attestation { ..a0, nullifier: a0.nullifier + q }, tx([a0.voter]))
}

test prepare_today_out_of_range() fail {
  prepared(Attestation { ..a0, today: 4294967296 }, tx([a0.voter]))
}

test prepare_index_out_of_range() fail {
  prepared(Attestation { ..a0, survey_index: 65536 }, tx([a0.voter]))
}

test prepare_validity_before_day() fail {
  prepared(
    a0,
    with_range(testkit.validity(today * day_ms - 1, today * day_ms + 10)),
  )
}

test prepare_validity_after_day() fail {
  prepared(
    a0,
    with_range(testkit.validity(today * day_ms, ( today + 1 ) * day_ms + 1)),
  )
}

test prepare_validity_unbounded() fail {
  prepared(a0, with_range(interval.after(today * day_ms)))
}

test prepare_validity_full_day_ok() {
  attest.prepare(
    policy,
    a0,
    with_range(testkit.validity(today * day_ms, ( today + 1 ) * day_ms)),
  ) == fixtures.sim_inputs_0
}

test prepare_bad_h2c_hint() fail {
  let h = a0.h2c
  prepared(
    Attestation { ..a0, h2c: H2CHint { ..h, x: q - h.x } },
    tx([a0.voter]),
  )
}

test prepare_hint_of_another_survey() fail {
  // the hint of survey index 1 presented for survey index 0
  prepared(
    Attestation { ..a0, h2c: fixtures.sim_attestation_1.h2c },
    tx([a0.voter]),
  )
}

/// Why `datum_in_field` matters: with `prf_base_x + q` in the datum the pairing check alone still
/// passes, so without the range check one issuer entry would have two encodings.
test datum_plus_q_passes_pairing_but_not_prepare() {
  let d = fixtures.sim_issuer_datum
  let shifted = list.indexed_map(
    fixtures.sim_inputs_0,
    fn(i, x) {
      if i == 3 {
        x + q
      } else {
        x
      }
    },
  )
  and {
    groth16.verify(fixtures.sim_vk, shifted, a0.proof_a, a0.proof_b, a0.proof_c),
    !attest.datum_in_field(IssuerDatum { ..d, prf_base_x: d.prf_base_x + q }),
  }
}

// ----------------------------------------------------------------------------- verify (items 1–6)

test verify_simulated_baseline() {
  attest.verify(policy, fixtures.sim_vk, a0, tx([a0.voter]))
}

test verify_other_signing_voter_rejected() {
  // a different key that does sign: the statement changes, so the proof fails
  let other = fixtures.sim_attestation_1.voter
  !attest.verify(
    policy,
    fixtures.sim_vk,
    Attestation { ..a0, voter: other },
    tx([other]),
  )
}

test verify_other_today_rejected() {
  // a different day inside its own validity window: public input 7 changes
  let t = testkit.attest_tx(
    registry(fixtures.sim_issuer_datum),
    [a0.voter],
    today + 1,
  )
  !attest.verify(
    policy,
    fixtures.sim_vk,
    Attestation { ..a0, today: today + 1 },
    t,
  )
}

test verify_other_nullifier_rejected() {
  !attest.verify(
    policy,
    fixtures.sim_vk,
    Attestation { ..a0, nullifier: a0.nullifier + 1 },
    tx([a0.voter]),
  )
}

test verify_proof_of_another_attestation_rejected() {
  let a1 = fixtures.sim_attestation_1
  !attest.verify(
    policy,
    fixtures.sim_vk,
    Attestation {
      ..a0,
      proof_a: a1.proof_a,
      proof_b: a1.proof_b,
      proof_c: a1.proof_c,
    },
    tx([a0.voter]),
  )
}

/// Why the range check matters: with `nullifier + q` the pairing check alone still passes, so
/// without `well_formed` one proof would yield two distinct nullifier encodings.
test nullifier_plus_q_passes_pairing_but_not_prepare() {
  let shifted = list.indexed_map(
    fixtures.sim_inputs_0,
    fn(i, x) {
      if i == 2 {
        x + q
      } else {
        x
      }
    },
  )
  and {
    groth16.verify(fixtures.sim_vk, shifted, a0.proof_a, a0.proof_b, a0.proof_c),
    !attest.well_formed(Attestation { ..a0, nullifier: a0.nullifier + q }),
  }
}

// ----------------------------------------------------------------------------- verify_all

const a1: Attestation = fixtures.sim_attestation_1

const a2: Attestation = fixtures.sim_attestation_2

const a3: Attestation = fixtures.sim_attestation_3

fn all_four() -> List<Attestation> {
  [a0, a1, a2, a3]
}

fn four_signers() -> Transaction {
  tx([a0.voter, a1.voter, a2.voter, a3.voter])
}

/// `atts` with entry `i` replaced by `att`.
fn replace(
  atts: List<Attestation>,
  i: Int,
  att: Attestation,
) -> List<Attestation> {
  list.indexed_map(
    atts,
    fn(j, x) {
      if j == i {
        att
      } else {
        x
      }
    },
  )
}

test verify_all_four() {
  attest.verify_all(policy, fixtures.sim_vk, all_four(), four_signers())
}

test verify_all_each_entry_alone() {
  list.all(
    all_four(),
    fn(att) {
      attest.verify_all(policy, fixtures.sim_vk, [att], tx([att.voter]))
    },
  )
}

test verify_all_empty_list_is_true() {
  // the handler rejects an empty redeemer itself (`expect [_, ..]`)
  attest.verify_all(policy, fixtures.sim_vk, [], tx([]))
}

/// One entry whose proof does not verify (wrong nullifier, still in range) makes the whole list
/// fail, wherever it is; the others are honest.
test verify_all_rejects_a_bad_entry_at_any_position() {
  list.all(
    [0, 1, 2, 3],
    fn(i) {
      expect Some(att) = list.at(all_four(), i)
      let bad = Attestation { ..att, nullifier: ( att.nullifier + 1 ) % q }
      !attest.verify_all(
        policy,
        fixtures.sim_vk,
        replace(all_four(), i, bad),
        four_signers(),
      )
    },
  )
}

/// Every entry is checked, also after a bad one: the same entry twice is accepted, a proof moved
/// to the wrong entry is not.
test verify_all_checks_every_entry() {
  and {
    attest.verify_all(policy, fixtures.sim_vk, [a0, a0], tx([a0.voter])),
    !attest.verify_all(
      policy,
      fixtures.sim_vk,
      [
        a0,
        Attestation {
          ..a1,
          proof_a: a2.proof_a,
          proof_b: a2.proof_b,
          proof_c: a2.proof_c,
        },
      ],
      four_signers(),
    ),
  }
}

/// A key without exactly 9 IC points (SPEC §6.2) makes every call fail.
test verify_all_rejects_8_ic_points() fail {
  let vk = fixtures.sim_vk
  attest.verify_all(
    policy,
    VerifyingKey { ..vk, ic: list.take(vk.ic, 8) },
    [a0],
    tx([a0.voter]),
  )
}

test verify_all_rejects_10_ic_points() fail {
  let vk = fixtures.sim_vk
  attest.verify_all(
    policy,
    VerifyingKey { ..vk, ic: list.concat(vk.ic, [a0.proof_a]) },
    [a0],
    tx([a0.voter]),
  )
}

/// The decompressed-once path (`verify_all`) and the generic Groth16 check agree on every
/// fixture: accepted with its own public inputs, rejected with another entry's proof.
test verify_all_agrees_with_generic_groth16() {
  list.all(
    all_four(),
    fn(att) {
      let t = tx([att.voter])
      let inputs = attest.prepare(policy, att, t)
      let other = Attestation { ..att, proof_c: a0.proof_a }
      and {
        attest.verify_all(policy, fixtures.sim_vk, [att], t) == groth16.verify(
          fixtures.sim_vk,
          inputs,
          att.proof_a,
          att.proof_b,
          att.proof_c,
        ),
        attest.verify_all(policy, fixtures.sim_vk, [other], t) == groth16.verify(
          fixtures.sim_vk,
          inputs,
          other.proof_a,
          other.proof_b,
          other.proof_c,
        ),
      }
    },
  )
}
