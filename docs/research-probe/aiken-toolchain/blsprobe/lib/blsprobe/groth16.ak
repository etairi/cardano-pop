//// Minimal Groth16 verifier over BLS12-381 for proofs produced by arkworks (ark-groth16 0.5).
////
//// Encoding: every point is a ZCash/IETF *compressed* point as produced by arkworks
//// `serialize_compressed` (G1: 48 bytes, G2: 96 bytes). Public inputs are plain integers that
//// must lie in [0, r).
////
//// Equation (arkworks): e(A, B) = e(alpha, beta) * e(vk_x, gamma) * e(C, delta), with
//// vk_x = IC_0 + sum_i x_i * IC_{i+1}. Plutus' `bls12_381_final_verify(l, r)` checks
//// FE(l) == FE(r), so no point negation is needed.

use aiken/builtin
use aiken/collection/list

/// Order r of G1/G2 (= modulus of the BLS12-381 scalar field Fr).
pub const scalar_field_order: Int =
  52435875175126190479447740508185965837690552500527637822603658699938581184513

pub type VerificationKey {
  alpha_g1: ByteArray,
  beta_g2: ByteArray,
  gamma_g2: ByteArray,
  delta_g2: ByteArray,
  ic: List<ByteArray>,
}

pub type Proof {
  a: ByteArray,
  b: ByteArray,
  c: ByteArray,
}

fn in_field(x: Int) -> Bool {
  x >= 0 && x < scalar_field_order
}

/// vk_x with one scalar multiplication + one addition per public input.
pub fn vk_x_scalar_mul(ic: List<ByteArray>, inputs: List<Int>) -> G1Element {
  expect [ic0, ..ics] = ic
  do_vk_x(builtin.bls12_381_g1_uncompress(ic0), ics, inputs)
}

fn do_vk_x(acc: G1Element, ics: List<ByteArray>, inputs: List<Int>) -> G1Element {
  when ics is {
    [] -> {
      expect [] = inputs
      acc
    }
    [ic, ..rest_ic] -> {
      expect [x, ..rest_x] = inputs
      expect in_field(x)
      do_vk_x(
        builtin.bls12_381_g1_add(
          acc,
          builtin.bls12_381_g1_scalar_mul(x, builtin.bls12_381_g1_uncompress(ic)),
        ),
        rest_ic,
        rest_x,
      )
    }
  }
}

/// vk_x with the CIP-0133 multi-scalar-multiplication builtin. The builtin zips (truncates to
/// the shorter list), so the lengths MUST be checked explicitly.
pub fn vk_x_msm(ic: List<ByteArray>, inputs: List<Int>) -> G1Element {
  expect [ic0, ..ics] = ic
  expect list.length(ics) == list.length(inputs)
  expect list.all(inputs, in_field)
  builtin.bls12_381_g1_add(
    builtin.bls12_381_g1_uncompress(ic0),
    builtin.bls12_381_g1_multi_scalar_mul(
      inputs,
      list.map(ics, builtin.bls12_381_g1_uncompress),
    ),
  )
}

/// The 4-Miller-loop pairing-product check, given decompressed points.
pub fn pairing_check(
  a: G1Element,
  b: G2Element,
  c: G1Element,
  alpha: G1Element,
  beta: G2Element,
  gamma: G2Element,
  delta: G2Element,
  vk_x: G1Element,
) -> Bool {
  let lhs = builtin.bls12_381_miller_loop(a, b)
  let rhs =
    builtin.bls12_381_mul_miller_loop_result(
      builtin.bls12_381_mul_miller_loop_result(
        builtin.bls12_381_miller_loop(alpha, beta),
        builtin.bls12_381_miller_loop(vk_x, gamma),
      ),
      builtin.bls12_381_miller_loop(c, delta),
    )
  builtin.bls12_381_final_verify(lhs, rhs)
}

/// Full verification, vk_x computed with per-input scalar multiplications.
pub fn verify(vk: VerificationKey, proof: Proof, inputs: List<Int>) -> Bool {
  pairing_check(
    builtin.bls12_381_g1_uncompress(proof.a),
    builtin.bls12_381_g2_uncompress(proof.b),
    builtin.bls12_381_g1_uncompress(proof.c),
    builtin.bls12_381_g1_uncompress(vk.alpha_g1),
    builtin.bls12_381_g2_uncompress(vk.beta_g2),
    builtin.bls12_381_g2_uncompress(vk.gamma_g2),
    builtin.bls12_381_g2_uncompress(vk.delta_g2),
    vk_x_scalar_mul(vk.ic, inputs),
  )
}

/// Full verification, vk_x computed with the multi-scalar-multiplication builtin.
pub fn verify_msm(vk: VerificationKey, proof: Proof, inputs: List<Int>) -> Bool {
  pairing_check(
    builtin.bls12_381_g1_uncompress(proof.a),
    builtin.bls12_381_g2_uncompress(proof.b),
    builtin.bls12_381_g1_uncompress(proof.c),
    builtin.bls12_381_g1_uncompress(vk.alpha_g1),
    builtin.bls12_381_g2_uncompress(vk.beta_g2),
    builtin.bls12_381_g2_uncompress(vk.gamma_g2),
    builtin.bls12_381_g2_uncompress(vk.delta_g2),
    vk_x_msm(vk.ic, inputs),
  )
}

