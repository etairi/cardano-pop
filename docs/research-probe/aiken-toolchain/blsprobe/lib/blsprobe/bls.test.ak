//// Tests: (a) bilinearity with the BLS12-381 builtins, cross-checks against arkworks, a real
//// arkworks Groth16 proof verified on-chain-style, and (b) cost probes for single primitives.
////
//// Cost probes come in pairs that differ by (roughly) one builtin call; the difference of the
//// two `aiken check` costs is the marginal cost of that primitive in compiled Aiken (builtin
//// cost + a few CEK machine steps of 16_000 cpu / 100 mem each).

use aiken/builtin
use aiken/collection/list
use aiken/crypto/bls12_381/g1
use aiken/crypto/bls12_381/g2
use aiken/crypto/bls12_381/pairing
use aiken/crypto/bls12_381/scalar
use blsprobe/groth16.{Proof, VerificationKey}
use blsprobe/vectors

// Compressed generators (same bytes as g1.generator / g2.generator).
const g1b: ByteArray =
  #"97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"

const g2b: ByteArray =
  #"93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"

// A 255-bit scalar (r - 1).
const s255: Int =
  52435875175126190479447740508185965837690552500527637822603658699938581184512

const b64: ByteArray =
  #"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"

// blake2b_256(b64), computed with Python's hashlib.
const h_b64: ByteArray =
  #"10d8e6d534b00939843fe9dcc4dae48cdf008f6b8b2b82b156f5404d874887f5"

// h_b64 read as a big-endian integer.
const h_b64_be: Int =
  7620237693001451352687621385030625486966140614996911560673193769027630565365

const vk: VerificationKey =
  VerificationKey {
    alpha_g1: vectors.vk_alpha_g1,
    beta_g2: vectors.vk_beta_g2,
    gamma_g2: vectors.vk_gamma_g2,
    delta_g2: vectors.vk_delta_g2,
    ic: vectors.vk_ic,
  }

const proof: Proof =
  Proof { a: vectors.proof_a, b: vectors.proof_b, c: vectors.proof_c }

// ------------------------------------------------------------------ (a) bilinearity

test bilinearity_a_p_q() {
  let p = builtin.bls12_381_g1_uncompress(g1b)
  let q = builtin.bls12_381_g2_uncompress(g2b)
  let a = vectors.scalar_a
  builtin.bls12_381_final_verify(
    builtin.bls12_381_miller_loop(builtin.bls12_381_g1_scalar_mul(a, p), q),
    builtin.bls12_381_miller_loop(p, builtin.bls12_381_g2_scalar_mul(a, q)),
  )
}

test bilinearity_detects_wrong_scalar() {
  let p = builtin.bls12_381_g1_uncompress(g1b)
  let q = builtin.bls12_381_g2_uncompress(g2b)
  let a = vectors.scalar_a
  !builtin.bls12_381_final_verify(
    builtin.bls12_381_miller_loop(builtin.bls12_381_g1_scalar_mul(a, p), q),
    builtin.bls12_381_miller_loop(p, builtin.bls12_381_g2_scalar_mul(a + 1, q)),
  )
}

test bilinearity_ab() {
  // e([a]P, [b]Q) == e([a*b mod r]P, Q)
  let p = builtin.bls12_381_g1_uncompress(g1b)
  let q = builtin.bls12_381_g2_uncompress(g2b)
  let a = vectors.scalar_a
  let b = s255
  let ab = a * b % groth16.scalar_field_order
  builtin.bls12_381_final_verify(
    builtin.bls12_381_miller_loop(
      builtin.bls12_381_g1_scalar_mul(a, p),
      builtin.bls12_381_g2_scalar_mul(b, q),
    ),
    builtin.bls12_381_miller_loop(builtin.bls12_381_g1_scalar_mul(ab, p), q),
  )
}

test bilinearity_stdlib_api() {
  let a = scalar.from_int(vectors.scalar_a)
  pairing.final_exponentiation(
    pairing.miller_loop(g1.scale(g1.generator, a), g2.generator),
    pairing.miller_loop(g1.generator, g2.scale(g2.generator, a)),
  )
}

test stdlib_neg_and_mul() {
  // e(P, Q) * e(-P, Q) == e(0?, ..) is not expressible; instead: e(P,Q)*e(-P,Q) == e(P,Q)*e(P,-Q)
  let p = g1.decompress(g1b)
  let q = g2.decompress(g2b)
  pairing.final_exponentiation(
    pairing.mul(pairing.miller_loop(p, q), pairing.miller_loop(g1.neg(p), q)),
    pairing.mul(pairing.miller_loop(p, q), pairing.miller_loop(p, g2.neg(q))),
  )
}

// ------------------------------------------------------------------ cross-checks vs arkworks

test g1_scalar_mul_matches_arkworks() {
  let p = builtin.bls12_381_g1_uncompress(g1b)
  builtin.bls12_381_g1_compress(builtin.bls12_381_g1_scalar_mul(vectors.scalar_a, p)) == vectors.a_times_g1
}

test g2_scalar_mul_matches_arkworks() {
  let q = builtin.bls12_381_g2_uncompress(g2b)
  builtin.bls12_381_g2_compress(builtin.bls12_381_g2_scalar_mul(vectors.scalar_a, q)) == vectors.a_times_g2
}

test generator_constants_match() {
  g1.compress(g1.generator) == g1b && g2.compress(g2.generator) == g2b
}

test scalar_mul_reduces_mod_r() {
  // the builtin reduces the scalar modulo r: [a + r]P == [a]P and [a - r]P == [a]P
  let p = builtin.bls12_381_g1_uncompress(g1b)
  let a = vectors.scalar_a
  let r = groth16.scalar_field_order
  builtin.bls12_381_g1_equal(
    builtin.bls12_381_g1_scalar_mul(a + r, p),
    builtin.bls12_381_g1_scalar_mul(a, p),
  ) && builtin.bls12_381_g1_equal(
    builtin.bls12_381_g1_scalar_mul(a - r, p),
    builtin.bls12_381_g1_scalar_mul(a, p),
  )
}

test public_inputs_le_bytes_decode() {
  // arkworks serializes Fr as 32 bytes little-endian -> bytearray_to_integer(False, _)
  list.map(vectors.public_inputs_le, fn(b) { builtin.bytearray_to_integer(False, b) }) == vectors.public_inputs
}

// ------------------------------------------------------------------ Groth16 (real arkworks proof)

test groth16_vk_x_matches_arkworks() {
  builtin.bls12_381_g1_compress(
    groth16.vk_x_scalar_mul(vectors.vk_ic, vectors.public_inputs),
  ) == vectors.expected_vk_x
}

test groth16_vk_x_msm_matches_arkworks() {
  builtin.bls12_381_g1_compress(groth16.vk_x_msm(vectors.vk_ic, vectors.public_inputs)) == vectors.expected_vk_x
}

test groth16_verify_scalar_mul() {
  groth16.verify(vk, proof, vectors.public_inputs)
}

test groth16_verify_msm() {
  groth16.verify_msm(vk, proof, vectors.public_inputs)
}

test groth16_rejects_wrong_public_input() {
  expect [x0, ..rest] = vectors.public_inputs
  !groth16.verify(vk, proof, [x0 + 1, ..rest])
}

test groth16_rejects_swapped_a_c() {
  !groth16.verify(vk, Proof { a: proof.c, b: proof.b, c: proof.a }, vectors.public_inputs)
}

test groth16_input_plus_r_rejected_by_range_check() fail {
  expect [x0, ..rest] = vectors.public_inputs
  groth16.verify(vk, proof, [x0 + groth16.scalar_field_order, ..rest])
}

test groth16_input_plus_r_passes_without_range_check() {
  // MALLEABILITY DEMO: without the [0, r) check, x and x + r give the same vk_x.
  expect [x0, ..rest] = vectors.public_inputs
  expect [ic0, ic1, ..ics] = vectors.vk_ic
  let shifted =
    builtin.bls12_381_g1_add(
      builtin.bls12_381_g1_uncompress(ic0),
      builtin.bls12_381_g1_scalar_mul(
        x0 + groth16.scalar_field_order,
        builtin.bls12_381_g1_uncompress(ic1),
      ),
    )
  let honest =
    builtin.bls12_381_g1_add(
      builtin.bls12_381_g1_uncompress(ic0),
      builtin.bls12_381_g1_scalar_mul(x0, builtin.bls12_381_g1_uncompress(ic1)),
    )
  builtin.bls12_381_g1_equal(shifted, honest) && list.length(ics) == list.length(
    rest,
  )
}

test groth16_msm_length_mismatch_rejected() fail {
  // without the explicit length check the MSM builtin would silently drop the extra input
  groth16.verify_msm(vk, proof, list.concat(vectors.public_inputs, [42]))
}

// ------------------------------------------------------------------ (b) cost probes
// All inputs are produced at run time (uncompress / blake2b are never constant-folded by
// the optimiser), so the measured costs are those of real evaluation.

test cost_00_true() {
  True
}

// G1 uncompress: _2 has one more uncompress than _1.
test cost_g1_uncompress_1() {
  let p = builtin.bls12_381_g1_uncompress(g1b)
  builtin.bls12_381_g1_equal(p, p)
}

test cost_g1_uncompress_2() {
  builtin.bls12_381_g1_equal(
    builtin.bls12_381_g1_uncompress(g1b),
    builtin.bls12_381_g1_uncompress(g1b),
  )
}

// G2 uncompress.
test cost_g2_uncompress_1() {
  let q = builtin.bls12_381_g2_uncompress(g2b)
  builtin.bls12_381_g2_equal(q, q)
}

test cost_g2_uncompress_2() {
  builtin.bls12_381_g2_equal(
    builtin.bls12_381_g2_uncompress(g2b),
    builtin.bls12_381_g2_uncompress(g2b),
  )
}

// G1 scalar multiplication by a 255-bit scalar: compare with cost_g1_uncompress_1.
test cost_g1_scale_255bit() {
  let p = builtin.bls12_381_g1_uncompress(g1b)
  let r = builtin.bls12_381_g1_scalar_mul(s255, p)
  builtin.bls12_381_g1_equal(r, r)
}

// G1 scalar multiplication by a 64-bit scalar (size dependence).
test cost_g1_scale_64bit() {
  let p = builtin.bls12_381_g1_uncompress(g1b)
  let r = builtin.bls12_381_g1_scalar_mul(18446744073709551615, p)
  builtin.bls12_381_g1_equal(r, r)
}

// G1 add: compare with cost_g1_uncompress_1.
test cost_g1_add() {
  let p = builtin.bls12_381_g1_uncompress(g1b)
  let r = builtin.bls12_381_g1_add(p, p)
  builtin.bls12_381_g1_equal(r, r)
}

// G1 neg: compare with cost_g1_uncompress_1.
test cost_g1_neg() {
  let p = builtin.bls12_381_g1_uncompress(g1b)
  let r = builtin.bls12_381_g1_neg(p)
  builtin.bls12_381_g1_equal(r, r)
}

// Miller loop: _2 has one more Miller loop than _1.
test cost_miller_loop_1() {
  let p = builtin.bls12_381_g1_uncompress(g1b)
  let q = builtin.bls12_381_g2_uncompress(g2b)
  let m = builtin.bls12_381_miller_loop(p, q)
  builtin.bls12_381_final_verify(m, m)
}

test cost_miller_loop_2() {
  let p = builtin.bls12_381_g1_uncompress(g1b)
  let q = builtin.bls12_381_g2_uncompress(g2b)
  builtin.bls12_381_final_verify(
    builtin.bls12_381_miller_loop(p, q),
    builtin.bls12_381_miller_loop(p, q),
  )
}

// Multiplication of Miller-loop results: compare with cost_miller_loop_1.
test cost_mul_ml_result() {
  let p = builtin.bls12_381_g1_uncompress(g1b)
  let q = builtin.bls12_381_g2_uncompress(g2b)
  let m = builtin.bls12_381_miller_loop(p, q)
  let n = builtin.bls12_381_mul_miller_loop_result(m, m)
  builtin.bls12_381_final_verify(n, n)
}

// blake2b_256 over 64 bytes: _2 has one more hash than _1.
test cost_blake2b_256_64b_1() {
  builtin.equals_bytearray(builtin.blake2b_256(b64), h_b64)
}

test cost_blake2b_256_64b_2() {
  builtin.equals_bytearray(builtin.blake2b_256(b64), builtin.blake2b_256(b64))
}

// bytearray_to_integer (big-endian) on 32 bytes. The bytes come from blake2b so that the call
// cannot be constant-folded. Compare _1 against _0 (same shape, length instead of decoding).
test cost_bytearray_to_integer_32b_0() {
  let h = builtin.blake2b_256(b64)
  builtin.equals_integer(builtin.length_of_bytearray(h), 32)
}

test cost_bytearray_to_integer_32b_1() {
  let h = builtin.blake2b_256(b64)
  builtin.equals_integer(builtin.bytearray_to_integer(True, h), h_b64_be)
}

// Full 4-pairing product check with every point decompressed (3 proof points + 4 VK points),
// vk_x supplied pre-computed (1 more G1 decompression).
test cost_pairing_check_4ml() {
  groth16.pairing_check(
    builtin.bls12_381_g1_uncompress(vectors.proof_a),
    builtin.bls12_381_g2_uncompress(vectors.proof_b),
    builtin.bls12_381_g1_uncompress(vectors.proof_c),
    builtin.bls12_381_g1_uncompress(vectors.vk_alpha_g1),
    builtin.bls12_381_g2_uncompress(vectors.vk_beta_g2),
    builtin.bls12_381_g2_uncompress(vectors.vk_gamma_g2),
    builtin.bls12_381_g2_uncompress(vectors.vk_delta_g2),
    builtin.bls12_381_g1_uncompress(vectors.expected_vk_x),
  )
}

// vk_x alone, 5 public inputs: per-input scalar mul vs MSM builtin.
test cost_vk_x_5_inputs_scalar_mul() {
  builtin.bls12_381_g1_equal(
    groth16.vk_x_scalar_mul(vectors.vk_ic, vectors.public_inputs),
    builtin.bls12_381_g1_uncompress(vectors.expected_vk_x),
  )
}

test cost_vk_x_5_inputs_msm() {
  builtin.bls12_381_g1_equal(
    groth16.vk_x_msm(vectors.vk_ic, vectors.public_inputs),
    builtin.bls12_381_g1_uncompress(vectors.expected_vk_x),
  )
}
