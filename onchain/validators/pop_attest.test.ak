//// Handler tests of `pop_attest` (SPEC §6.2) with the TEST-ONLY simulated 8-input verifying key
//// (`fixtures.sim_*`, scripts/g16sim.py): the baseline passes every check including the pairing
//// equation, and each negative test changes one thing. The simulated key also allows proofs for
//// the attacker's public inputs in the double-vote attacks below, which a real key does not. The
//// end-to-end tests with pop-core's real proof and verifying key are in validators/e2e.test.ak.

use aiken/interval
use cardano/address.{Script}
use cardano/certificate.{
  AlwaysAbstain, DelegateCredential, DelegateVote, RegisterAndDelegateCredential,
  RegisterCredential, UnregisterCredential,
}
use cardano/script_context.{Minting, ScriptContext, Spending}
use cardano/transaction.{Transaction}
use pop/attest
use pop/constants.{day_ms, q}
use pop/fixtures
use pop/groth16
use pop/testkit
use pop/types.{Attestation, H2CHint, IssuerDatum}
use pop_attest

const policy = fixtures.sim_registry_policy

const today = fixtures.sim_today

const a0: Attestation = fixtures.sim_attestation_0

const a1: Attestation = fixtures.sim_attestation_1

const a2: Attestation = fixtures.sim_attestation_2

const a3: Attestation = fixtures.sim_attestation_3

fn tx(signers: List<ByteArray>) -> Transaction {
  testkit.attest_tx(
    testkit.registry_input(
      policy,
      fixtures.sim_issuer,
      fixtures.sim_issuer_datum,
    ),
    signers,
    today,
  )
}

/// A vote transaction whose registry reference input carries `datum`.
fn tx_with_datum(datum: IssuerDatum, signers: List<ByteArray>) -> Transaction {
  testkit.attest_tx(
    testkit.registry_input(policy, fixtures.sim_issuer, datum),
    signers,
    today,
  )
}

fn withdraw(redeemer: List<Attestation>, tx: Transaction) -> Bool {
  pop_attest.pop_attest.withdraw(
    policy,
    fixtures.sim_vk,
    redeemer,
    testkit.attest_credential,
    tx,
  )
}

// ----------------------------------------------------------------------------- accept

test withdraw_one_attestation() {
  withdraw([a0], tx([a0.voter]))
}

test withdraw_three_attestations() {
  withdraw([a0, a1, a2], tx([a0.voter, a1.voter, a2.voter]))
}

/// Four entries: the most that fit in one transaction's CPU budget (COSTS.md §1).
test withdraw_four_attestations() {
  withdraw([a0, a1, a2, a3], tx([a0.voter, a1.voter, a2.voter, a3.voter]))
}

test withdraw_amount_is_not_checked() {
  // a third party may have made the reward balance non-zero; the full balance is withdrawn
  withdraw(
    [a0],
    Transaction {
      ..tx([a0.voter]),
      withdrawals: [Pair(testkit.attest_credential, 1_234_567)],
    },
  )
}

test withdraw_whole_day_validity() {
  withdraw(
    [a0],
    Transaction {
      ..tx([a0.voter]),
      validity_range: testkit.validity(today * day_ms, ( today + 1 ) * day_ms),
    },
  )
}

// ----------------------------------------------------------------------------- reject

test withdraw_empty_redeemer() fail {
  withdraw([], tx([]))
}

test withdraw_one_bad_entry_rejects_all() fail {
  withdraw(
    [a0, Attestation { ..a1, nullifier: a1.nullifier + 1 }],
    tx([a0.voter, a1.voter]),
  )
}

test withdraw_first_entry_bad() fail {
  withdraw(
    [Attestation { ..a0, nullifier: a0.nullifier + 1 }, a1],
    tx([a0.voter, a1.voter]),
  )
}

test withdraw_last_of_four_bad() fail {
  withdraw(
    [a0, a1, a2, Attestation { ..a3, nullifier: a3.nullifier + 1 }],
    tx([a0.voter, a1.voter, a2.voter, a3.voter]),
  )
}

test withdraw_missing_registry_reference() fail {
  withdraw([a0], Transaction { ..tx([a0.voter]), reference_inputs: [] })
}

test withdraw_wrong_registry_policy() fail {
  pop_attest.pop_attest.withdraw(
    testkit.registry_hash,
    fixtures.sim_vk,
    [a0],
    testkit.attest_credential,
    tx([a0.voter]),
  )
}

test withdraw_voter_not_signing() fail {
  withdraw([a0], tx([a1.voter]))
}

test withdraw_nullifier_out_of_range() fail {
  // the pairing check alone would accept nullifier + q (attest.test.ak)
  withdraw([Attestation { ..a0, nullifier: a0.nullifier + q }], tx([a0.voter]))
}

test withdraw_today_out_of_range() fail {
  withdraw([Attestation { ..a0, today: 4_294_967_296 }], tx([a0.voter]))
}

test withdraw_survey_index_out_of_range() fail {
  withdraw([Attestation { ..a0, survey_index: 65_536 }], tx([a0.voter]))
}

test withdraw_validity_starts_before_day() fail {
  withdraw(
    [a0],
    Transaction {
      ..tx([a0.voter]),
      validity_range: testkit.validity(
        today * day_ms - 1,
        today * day_ms + 1000,
      ),
    },
  )
}

test withdraw_validity_ends_after_day() fail {
  withdraw(
    [a0],
    Transaction {
      ..tx([a0.voter]),
      validity_range: testkit.validity(
        today * day_ms,
        ( today + 1 ) * day_ms + 1,
      ),
    },
  )
}

test withdraw_validity_unbounded() fail {
  withdraw(
    [a0],
    Transaction {
      ..tx([a0.voter]),
      validity_range: interval.after(today * day_ms),
    },
  )
}

test withdraw_bad_h2c_hint() fail {
  let h = a0.h2c
  withdraw(
    [Attestation { ..a0, h2c: H2CHint { ..h, y8: h.y8 + q } }],
    tx([a0.voter]),
  )
}

/// Datum integers must be canonical (SPEC §6.2 item 2). `prf_base_x + q` is public input 3
/// shifted by `q`, which the pairing check alone accepts (attest.test.ak,
/// `datum_plus_q_passes_pairing_but_not_prepare`), so only the range check rejects it. The
/// registry never stores such a datum (`datum_ok`); this is the re-check of SPEC §6.2.
test withdraw_datum_prf_base_out_of_range() fail {
  let d = fixtures.sim_issuer_datum
  withdraw(
    [a0],
    tx_with_datum(IssuerDatum { ..d, prf_base_x: d.prf_base_x + q }, [a0.voter]),
  )
}

test withdraw_datum_revocation_root_out_of_range() fail {
  let d = fixtures.sim_issuer_datum
  withdraw(
    [a0],
    tx_with_datum(IssuerDatum { ..d, revocation_root: q }, [a0.voter]),
  )
}

test withdraw_other_signing_voter() fail {
  // the proof is bound to a0.voter through the statement
  withdraw([Attestation { ..a0, voter: a1.voter }], tx([a1.voter]))
}

test withdraw_other_survey() fail {
  // a1's survey with a0's proof (hints are honest for a1's survey)
  withdraw(
    [Attestation { ..a0, survey_index: a1.survey_index, h2c: a1.h2c }],
    tx([a0.voter]),
  )
}

/// The −H(ctx) double-vote attempt: hint for the other square root and nullifier `q − n`, with a
/// proof that verifies for exactly these public inputs (first test). Only the hash-to-curve
/// `greatest` check stands in the way (second test).
test attack_minus_h_proof_itself_verifies() {
  let a = fixtures.sim_attack_minus_h
  groth16.verify(
    fixtures.sim_vk,
    fixtures.sim_attack_minus_h_inputs,
    a.proof_a,
    a.proof_b,
    a.proof_c,
  )
}

/// The attacker's public inputs are exactly those `prepare` would derive from the attack
/// attestation if its hint were accepted: so without the hint check the validator would accept.
fn inputs_if_hint_accepted(att: Attestation) -> List<Int> {
  attest.public_inputs(
    fixtures.sim_issuer_datum,
    attest.statement(att.survey_tx_id, att.survey_index, att.voter),
    att.nullifier,
    (att.h2c.x8, att.h2c.y8),
    att.today,
  )
}

test attack_minus_h_inputs_are_what_prepare_would_derive() {
  let a = fixtures.sim_attack_minus_h
  and {
    inputs_if_hint_accepted(a) == fixtures.sim_attack_minus_h_inputs,
    a.nullifier == q - a0.nullifier,
    a.voter == a0.voter,
  }
}

test attack_minus_h_rejected() fail {
  withdraw([fixtures.sim_attack_minus_h], tx([a0.voter]))
}

/// The skip-a-valid-counter double-vote attempt: the hint skips the honest counter of a0's survey
/// (with a fake skip value; no valid one exists) and lands on a later valid point `H(ctx)'`, so
/// the same person gets the fresh nullifier `x([K]·H(ctx)')`. The simulated proof verifies for
/// exactly these public inputs (first test); only the skip proof stands in the way (second test;
/// h2c.test.ak `neg_skip_valid_counter_fails_only_the_honest_counters_skip` shows the same for
/// the h2c vectors).
test attack_skip_valid_counter_proof_itself_verifies() {
  let a = fixtures.sim_attack_skip_valid_counter
  and {
    groth16.verify(
      fixtures.sim_vk,
      fixtures.sim_attack_skip_valid_counter_inputs,
      a.proof_a,
      a.proof_b,
      a.proof_c,
    ),
    inputs_if_hint_accepted(a) == fixtures.sim_attack_skip_valid_counter_inputs,
    a.voter == a0.voter,
    a.survey_index == a0.survey_index,
    a.h2c.counter > a0.h2c.counter,
    a.nullifier != a0.nullifier,
    a.nullifier != q - a0.nullifier,
  }
}

test attack_skip_valid_counter_rejected() fail {
  withdraw([fixtures.sim_attack_skip_valid_counter], tx([a0.voter]))
}

test withdraw_wrong_vk() fail {
  // the real 5-input ShowVRC key: len(ic) = 6 ≠ 8 + 1
  pop_attest.pop_attest.withdraw(
    policy,
    fixtures.vrc5_vk,
    [a0],
    testkit.attest_credential,
    tx([a0.voter]),
  )
}

// ----------------------------------------------------------------------------- publish

test publish_register_ok() {
  pop_attest.pop_attest.publish(
    policy,
    fixtures.sim_vk,
    Void,
    RegisterCredential { credential: testkit.attest_credential, deposit: Never },
    transaction.placeholder,
  )
}

test publish_unregister_rejected() {
  !pop_attest.pop_attest.publish(
    policy,
    fixtures.sim_vk,
    Void,
    UnregisterCredential {
      credential: testkit.attest_credential,
      refund: Never,
    },
    transaction.placeholder,
  )
}

test publish_delegate_rejected() {
  !pop_attest.pop_attest.publish(
    policy,
    fixtures.sim_vk,
    Void,
    DelegateCredential {
      credential: testkit.attest_credential,
      delegate: DelegateVote(AlwaysAbstain),
    },
    transaction.placeholder,
  )
}

test publish_register_and_delegate_rejected() {
  !pop_attest.pop_attest.publish(
    policy,
    fixtures.sim_vk,
    Void,
    RegisterAndDelegateCredential {
      credential: testkit.attest_credential,
      delegate: DelegateVote(AlwaysAbstain),
      deposit: 2_000_000,
    },
    transaction.placeholder,
  )
}

// ----------------------------------------------------------------------------- other purposes

test spend_purpose_fails() fail {
  pop_attest.pop_attest.else(
    policy,
    fixtures.sim_vk,
    ScriptContext {
      transaction: transaction.placeholder,
      redeemer: Void,
      info: Spending { output: testkit.out_ref(0x1, 0), datum: None },
    },
  )
}

test mint_purpose_fails() fail {
  pop_attest.pop_attest.else(
    policy,
    fixtures.sim_vk,
    ScriptContext {
      transaction: transaction.placeholder,
      redeemer: Void,
      info: Minting(#"c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadb"),
    },
  )
}

test credential_is_a_script() {
  // sanity of the test fixture itself
  when testkit.attest_credential is {
    Script(_) -> True
    _ -> False
  }
}
