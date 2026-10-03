//// Groth16 verifier tests with a REAL arkworks proof of zkbk's ShowVRC circuit (5 public inputs,
//// fixtures `vrc5_*`) and with the test-only 8-input key (`sim_*`), including the
//// decompressed-once path `vk_x_8` + `pairing_ok` that `pop_attest` runs per attestation.

use aiken/builtin
use aiken/collection/list
use pop/constants.{q}
use pop/fixtures.{
  vrc5_inputs, vrc5_proof_a, vrc5_proof_b, vrc5_proof_c, vrc5_vk,
}
use pop/groth16
use pop/types.{VerifyingKey}

fn vrc5(inputs: List<Int>) -> Bool {
  groth16.verify(vrc5_vk, inputs, vrc5_proof_a, vrc5_proof_b, vrc5_proof_c)
}

/// `inputs` with `delta` added at position `i`.
fn shift(inputs: List<Int>, i: Int, delta: Int) -> List<Int> {
  list.indexed_map(
    inputs,
    fn(j, x) {
      if j == i {
        x + delta
      } else {
        x
      }
    },
  )
}

test real_proof_verifies() {
  vrc5(vrc5_inputs)
}

test wrong_input_rejected_at_every_position() {
  list.all([0, 1, 2, 3, 4], fn(i) { !vrc5(shift(vrc5_inputs, i, 1)) })
}

/// MALLEABILITY: `scalar_mul` reduces mod q, so `x + q` (and `x − q`) verify like `x`. This is
/// why `pop_attest` range-checks every public input (SPEC §2.3) before calling `verify`.
test input_plus_q_passes_groth16() {
  vrc5(shift(vrc5_inputs, 2, q)) && vrc5(shift(vrc5_inputs, 4, -q))
}

test fewer_inputs_rejected() {
  expect [_, ..four] = vrc5_inputs
  !vrc5(four)
}

test more_inputs_rejected() {
  !vrc5(list.concat(vrc5_inputs, [0]))
}

test empty_ic_rejected() {
  !groth16.verify(
    VerifyingKey { ..vrc5_vk, ic: [] },
    [],
    vrc5_proof_a,
    vrc5_proof_b,
    vrc5_proof_c,
  )
}

test swapped_a_and_c_rejected() {
  !groth16.verify(
    vrc5_vk,
    vrc5_inputs,
    vrc5_proof_c,
    vrc5_proof_b,
    vrc5_proof_a,
  )
}

test other_vk_rejected() {
  // the real proof under the simulated key (vk lengths differ: 9 vs 6 IC points)
  !groth16.verify(
    fixtures.sim_vk,
    list.concat(vrc5_inputs, [0, 0, 0]),
    vrc5_proof_a,
    vrc5_proof_b,
    vrc5_proof_c,
  )
}

test non_point_bytes_fail() fail {
  // a 48-byte string that is not a compressed G1 point: uncompress halts
  groth16.verify(
    vrc5_vk,
    vrc5_inputs,
    #"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    vrc5_proof_b,
    vrc5_proof_c,
  )
}

test combine_matches_manual_sum() {
  // ic0 + x0·ic1 + x1·ic2 computed by hand
  expect [ic0, ic1, ic2, ..] = vrc5_vk.ic
  expect [x0, x1, ..] = vrc5_inputs
  let manual = builtin.bls12_381_g1_add(
    builtin.bls12_381_g1_add(
      builtin.bls12_381_g1_uncompress(ic0),
      builtin.bls12_381_g1_scalar_mul(x0, builtin.bls12_381_g1_uncompress(ic1)),
    ),
    builtin.bls12_381_g1_scalar_mul(x1, builtin.bls12_381_g1_uncompress(ic2)),
  )
  builtin.bls12_381_g1_equal(
    groth16.combine(builtin.bls12_381_g1_uncompress(ic0), [ic1, ic2], [x0, x1]),
    manual,
  )
}

// ----------------------------------------------------------------------------- 8 inputs (simulated)

test simulated_8_input_proof_verifies() {
  let a = fixtures.sim_attestation_0
  groth16.verify(
    fixtures.sim_vk,
    fixtures.sim_inputs_0,
    a.proof_a,
    a.proof_b,
    a.proof_c,
  )
}

test simulated_8_input_proof_binds_every_input() {
  let a = fixtures.sim_attestation_0
  list.all(
    [0, 1, 2, 3, 4, 5, 6, 7],
    fn(i) {
      !groth16.verify(
        fixtures.sim_vk,
        shift(fixtures.sim_inputs_0, i, 1),
        a.proof_a,
        a.proof_b,
        a.proof_c,
      )
    },
  )
}

// ----------------------------------------------------------------------------- decompressed once

/// `vk_x_8` with the IC points of `vk` decompressed here (fails unless `vk.ic` has 9 points).
fn vk_x_8_of(vk: VerifyingKey, inputs: List<Int>) -> G1Element {
  expect [ic0,
        ic1,
        ic2,
        ic3,
        ic4,
        ic5, ic6, ic7, ic8] = list.map(vk.ic, builtin.bls12_381_g1_uncompress)
  groth16.vk_x_8(ic0, ic1, ic2, ic3, ic4, ic5, ic6, ic7, ic8, inputs)
}

/// The path `pop_attest` takes per attestation: `pairing_ok` with the key decompressed once.
fn hoisted(inputs: List<Int>, a: ByteArray, b: ByteArray, c: ByteArray) -> Bool {
  let vk = fixtures.sim_vk
  groth16.pairing_ok(
    groth16.alpha_beta(vk),
    builtin.bls12_381_g2_uncompress(vk.gamma),
    builtin.bls12_381_g2_uncompress(vk.delta),
    vk_x_8_of(vk, inputs),
    a,
    b,
    c,
  )
}

test vk_x_8_matches_combine() {
  let vk = fixtures.sim_vk
  expect [ic0, ..ics] = vk.ic
  list.all(
    [
      fixtures.sim_inputs_0,
      fixtures.sim_inputs_1,
      shift(fixtures.sim_inputs_2, 7, 1),
      [0, 0, 0, 0, 0, 0, 0, 0],
      [1, 2, 3, 4, 5, 6, 7, q - 1],
    ],
    fn(inputs) {
      builtin.bls12_381_g1_equal(
        vk_x_8_of(vk, inputs),
        groth16.combine(builtin.bls12_381_g1_uncompress(ic0), ics, inputs),
      )
    },
  )
}

// `vk_x_8` returns a point or halts, so these `fail` tests are `True` exactly on acceptance.
test vk_x_8_rejects_7_inputs() fail {
  let p = vk_x_8_of(fixtures.sim_vk, list.take(fixtures.sim_inputs_0, 7))
  builtin.bls12_381_g1_equal(p, p)
}

test vk_x_8_rejects_9_inputs() fail {
  let p = vk_x_8_of(fixtures.sim_vk, list.concat(fixtures.sim_inputs_0, [0]))
  builtin.bls12_381_g1_equal(p, p)
}

/// The hoisted path and the generic `verify` give the same verdict on the honest inputs and on
/// the inputs changed at each of the 8 positions, for each simulated attestation.
test hoisted_path_agrees_with_verify() {
  list.all(
    [
      (fixtures.sim_attestation_0, fixtures.sim_inputs_0),
      (fixtures.sim_attestation_1, fixtures.sim_inputs_1),
      (fixtures.sim_attestation_3, fixtures.sim_inputs_3),
    ],
    fn(case) {
      let (att, inputs) = case
      and {
        hoisted(inputs, att.proof_a, att.proof_b, att.proof_c),
        list.all(
          [0, 1, 2, 3, 4, 5, 6, 7],
          fn(i) {
            let changed = shift(inputs, i, 1)
            !hoisted(changed, att.proof_a, att.proof_b, att.proof_c) && !groth16.verify(
              fixtures.sim_vk,
              changed,
              att.proof_a,
              att.proof_b,
              att.proof_c,
            )
          },
        ),
      }
    },
  )
}

test hoisted_path_input_plus_q_passes() {
  // like `verify`, the hoisted path does not range-check (attest.prepare does)
  let a = fixtures.sim_attestation_0
  hoisted(shift(fixtures.sim_inputs_0, 2, q), a.proof_a, a.proof_b, a.proof_c)
}

test pairing_ok_rejects_swapped_a_and_c() {
  let a = fixtures.sim_attestation_0
  !hoisted(fixtures.sim_inputs_0, a.proof_c, a.proof_b, a.proof_a)
}
