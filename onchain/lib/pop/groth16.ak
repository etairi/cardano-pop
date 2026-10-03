//// Groth16 verification over BLS12-381 for proofs made by arkworks (ark-groth16 0.5), SPEC §6.2
//// item 6:
////
////     e(A, B) = e(α, β) · e(vk_x, γ) · e(C, δ),   vk_x = ic₀ + Σᵢ xᵢ·icᵢ₊₁.
////
//// `bls12_381_final_verify(l, r)` compares two Miller-loop results after the final
//// exponentiation, so no point is negated. Design choices, each measured (see COSTS.md):
//// * four Miller loops: `e(α, β)` cannot be a compile-time constant, because a
////   `MillerLoopResult` has no flat or Data encoding (`aiken build` rejects such a constant);
//// * every point arrives compressed; `uncompress` fails on bytes that are not a point of the
////   prime-order subgroup (CIP-0381);
//// * `vk_x` uses one `scalar_mul` + `add` per input: cheaper than the multi-scalar-mul builtin
////   below about 7 inputs in Aiken 1.1.24 (whose `List<G1Element>` is Data-encoded);
//// * NO range check of the inputs: `bls12_381_G1_scalarMul` reduces its scalar mod `q`, so
////   `x` and `x + q` verify identically. Callers must range-check (SPEC §2.3); `pop_attest`
////   does, in `attest.prepare`.
////
//// Two entry points share the pairing equation `pairing_ok`:
//// * `verify`: any number of inputs, decompresses the whole key on every call;
//// * `vk_x_8` + `pairing_ok` with a key decompressed by the caller: what `pop_attest` runs per
////   attestation (`attest.verify_all`), so that a transaction with several attestations
////   decompresses `α, β, γ, δ, ic₀ … ic₈` and computes `e(α, β)` once, not once per entry.
////   The decompressed points travel as separate function parameters: a `List<G1Element>` is
////   Data-encoded, and keeping the IC points in one measured about 0.43×10⁹ CPU more per entry
////   (COSTS.md §5).

use aiken/builtin
use aiken/collection/list
use pop/types.{VerifyingKey}

/// `True` iff the compressed proof `(a, b, c)` verifies for `inputs` under `vk`. Returns `False`
/// when `len(vk.ic) ≠ len(inputs) + 1`; fails if a point does not decompress.
pub fn verify(
  vk: VerifyingKey,
  inputs: List<Int>,
  a: ByteArray,
  b: ByteArray,
  c: ByteArray,
) -> Bool {
  if list.length(vk.ic) != list.length(inputs) + 1 {
    False
  } else {
    expect [ic0, ..ics] = vk.ic
    pairing_ok(
      alpha_beta(vk),
      builtin.bls12_381_g2_uncompress(vk.gamma),
      builtin.bls12_381_g2_uncompress(vk.delta),
      combine(builtin.bls12_381_g1_uncompress(ic0), ics, inputs),
      a,
      b,
      c,
    )
  }
}

/// `e(α, β)` as a Miller-loop result (the final exponentiation is shared by `pairing_ok`).
pub fn alpha_beta(vk: VerifyingKey) -> MillerLoopResult {
  builtin.bls12_381_miller_loop(
    builtin.bls12_381_g1_uncompress(vk.alpha),
    builtin.bls12_381_g2_uncompress(vk.beta),
  )
}

/// The Groth16 equation for the compressed proof `(a, b, c)`, given the decompressed parts of the
/// key, `alpha_beta = miller_loop(α, β)` (see `alpha_beta`), and `vk_x`:
/// `e(A, B) = e(α, β) · e(vk_x, γ) · e(C, δ)`. Fails if `a`, `b` or `c` does not decompress.
pub fn pairing_ok(
  alpha_beta: MillerLoopResult,
  gamma: G2Element,
  delta: G2Element,
  vk_x: G1Element,
  a: ByteArray,
  b: ByteArray,
  c: ByteArray,
) -> Bool {
  builtin.bls12_381_final_verify(
    builtin.bls12_381_miller_loop(
      builtin.bls12_381_g1_uncompress(a),
      builtin.bls12_381_g2_uncompress(b),
    ),
    builtin.bls12_381_mul_miller_loop_result(
      builtin.bls12_381_mul_miller_loop_result(
        alpha_beta,
        builtin.bls12_381_miller_loop(vk_x, gamma),
      ),
      builtin.bls12_381_miller_loop(builtin.bls12_381_g1_uncompress(c), delta),
    ),
  )
}

/// `acc + Σᵢ xs[i]·ics[i]` with one scalar multiplication and one addition per term. The lists
/// must have equal lengths (fails otherwise).
pub fn combine(acc: G1Element, ics: List<ByteArray>, xs: List<Int>) -> G1Element {
  when ics is {
    [] -> {
      expect [] = xs
      acc
    }
    [ic, ..rest_ics] -> {
      expect [x, ..rest_xs] = xs
      combine(
        builtin.bls12_381_g1_add(
          acc,
          builtin.bls12_381_g1_scalar_mul(
            x,
            builtin.bls12_381_g1_uncompress(ic),
          ),
        ),
        rest_ics,
        rest_xs,
      )
    }
  }
}

/// `vk_x = ic₀ + Σᵢ xᵢ·icᵢ₊₁` for the 8 public inputs of the attestation circuit (SPEC §5.2), with
/// the 9 IC points already decompressed (the same sum, in the same order, as `combine`). Fails
/// unless `inputs` has exactly 8 elements.
pub fn vk_x_8(
  ic0: G1Element,
  ic1: G1Element,
  ic2: G1Element,
  ic3: G1Element,
  ic4: G1Element,
  ic5: G1Element,
  ic6: G1Element,
  ic7: G1Element,
  ic8: G1Element,
  inputs: List<Int>,
) -> G1Element {
  expect [x0, x1, x2, x3, x4, x5, x6, x7] = inputs
  let s0 = term(ic0, x0, ic1)
  let s1 = term(s0, x1, ic2)
  let s2 = term(s1, x2, ic3)
  let s3 = term(s2, x3, ic4)
  let s4 = term(s3, x4, ic5)
  let s5 = term(s4, x5, ic6)
  let s6 = term(s5, x6, ic7)
  term(s6, x7, ic8)
}

/// `acc + x·ic`.
fn term(acc: G1Element, x: Int, ic: G1Element) -> G1Element {
  builtin.bls12_381_g1_add(acc, builtin.bls12_381_g1_scalar_mul(x, ic))
}
