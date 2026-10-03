//// Cross-check of vectors_generated.ak, run by pop-core gen-vectors in a scratch project that
//// is deleted afterwards. Written from docs/SPEC.md v1.2 (§2.2 hint verification, §2.3
//// circuit_id and H(ipk), §5.1 statement, §6 record layouts, §6.1 Register datum checks with the
//// small-order test of v1.2, §6.2 Groth16 equation) using only aiken/builtin, as an independent
//// implementation of what pop_attest and issuer_registry compute. It is NOT the on-chain
//// validators.

use aiken/builtin
use vectors_generated as v

const jubjub_d: Int =
  19257038036680949359750312669786877991949435402254120286184196891950884077233

type VerifyingKey {
  alpha: ByteArray,
  beta: ByteArray,
  gamma: ByteArray,
  delta: ByteArray,
  ic: List<ByteArray>,
}

type H2CHint {
  counter: Int,
  skips: List<Int>,
  x: Int,
  x2: Int,
  y2: Int,
  x4: Int,
  y4: Int,
  x8: Int,
  y8: Int,
}

type Attestation {
  survey_tx_id: ByteArray,
  survey_index: Int,
  issuer: ByteArray,
  voter: ByteArray,
  today: Int,
  nullifier: Int,
  h2c: H2CHint,
  proof_a: ByteArray,
  proof_b: ByteArray,
  proof_c: ByteArray,
}

type IssuerDatum {
  ipk_x: Int,
  ipk_y: Int,
  prf_base_x: Int,
  prf_base_y: Int,
  revocation_root: Int,
  admin: ByteArray,
  info: ByteArray,
}

type OutputReference {
  transaction_id: ByteArray,
  output_index: Int,
}

type RegistryMint {
  Register { seed: OutputReference, prf_hint: H2CHint }
  Retire
}

// ------------------------------------------------------------------ helpers

fn modq(x: Int) -> Int {
  builtin.mod_integer(x, v.q)
}

fn cat(a: ByteArray, b: ByteArray) -> ByteArray {
  builtin.append_bytearray(a, b)
}

fn be2(n: Int) -> ByteArray {
  builtin.integer_to_bytearray(True, 2, n)
}

fn len(xs: List<Int>) -> Int {
  when xs is {
    [] -> 0
    [_, ..rest] -> 1 + len(rest)
  }
}

fn concat_all(xs: List<ByteArray>) -> ByteArray {
  when xs is {
    [] -> #""
    [x, ..rest] -> cat(x, concat_all(rest))
  }
}

// ------------------------------------------------------------------ SPEC §2.2

fn h2c_digest(input: ByteArray, counter: Int) -> ByteArray {
  let pre = cat(
    cat(
      builtin.integer_to_bytearray(False, 8, builtin.length_of_bytearray(input)),
      input,
    ),
    builtin.integer_to_bytearray(False, 4, counter),
  )
  cat(
    builtin.blake2b_256(cat(cat(v.t_h2c, #"00"), pre)),
    builtin.blake2b_256(cat(cat(v.t_h2c, #"01"), pre)),
  )
}

fn y_of(dig: ByteArray) -> Int {
  modq(builtin.bytearray_to_integer(False, builtin.slice_bytearray(0, 63, dig)))
}

fn greatest_of(dig: ByteArray) -> Bool {
  builtin.mod_integer(builtin.index_bytearray(dig, 63), 2) == 1
}

fn skips_ok(input: ByteArray, c: Int, skips: List<Int>) -> Bool {
  when skips is {
    [] -> True
    [s, ..rest] -> {
      let y = y_of(h2c_digest(input, c))
      let yy = modq(y * y)
      let ok = if yy == 1 {
        True
      } else {
        modq(modq(s * s) * modq(1 + jubjub_d * yy)) == modq(7 * ( yy - 1 ))
      }
      ok && skips_ok(input, c + 1, rest)
    }
  }
}

fn double_ok(x: Int, y: Int, nx: Int, ny: Int) -> Bool {
  let xx = modq(x * x)
  let yy = modq(y * y)
  and {
    nx >= 0,
    nx < v.q,
    ny >= 0,
    ny < v.q,
    modq(nx * ( yy - xx )) == modq(2 * x * y),
    modq(ny * ( 2 + xx - yy )) == modq(yy + xx),
  }
}

fn verify_hint(input: ByteArray, h: H2CHint) -> Bool {
  let dig = h2c_digest(input, h.counter)
  let y = y_of(dig)
  let yy = modq(y * y)
  and {
    h.counter >= 0,
    h.counter <= 32,
    len(h.skips) == h.counter,
    skips_ok(input, 0, h.skips),
    h.x > 0,
    h.x < v.q,
    modq(modq(h.x * h.x) * modq(1 + jubjub_d * yy)) == modq(yy - 1),
    h.x > ( v.q - 1 ) / 2 == greatest_of(dig),
    double_ok(h.x, y, h.x2, h.y2),
    double_ok(h.x2, h.y2, h.x4, h.y4),
    double_ok(h.x4, h.y4, h.x8, h.y8),
    !(h.x8 == 0 && h.y8 == 1),
  }
}

// ------------------------------------------------------------------ SPEC §5.1, §6

fn statement(tx_id: ByteArray, index: Int, voter: ByteArray) -> Int {
  builtin.bytearray_to_integer(
    False,
    builtin.slice_bytearray(
      0,
      31,
      builtin.blake2b_256(cat(cat(cat(v.t_stmt, tx_id), be2(index)), voter)),
    ),
  )
}

fn ctx_bytes(tx_id: ByteArray, index: Int) -> ByteArray {
  cat(cat(v.t_ctx, tx_id), be2(index))
}

fn lincomb(acc: G1Element, ics: List<ByteArray>, xs: List<Int>) -> G1Element {
  when ics is {
    [] -> {
      expect [] = xs
      acc
    }
    [ic, ..rest_ics] -> {
      expect [x, ..rest_xs] = xs
      lincomb(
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

/// e(A, B) = e(alpha, beta) · e(vk_x, gamma) · e(C, delta), vk_x = ic_0 + Σ x_i · ic_{i+1}.
/// No range check here (the tests below show why pop_attest needs one).
fn groth16(
  vk: VerifyingKey,
  a: ByteArray,
  b: ByteArray,
  c: ByteArray,
  xs: List<Int>,
) -> Bool {
  expect [ic0, ..ics] = vk.ic
  let vk_x = lincomb(builtin.bls12_381_g1_uncompress(ic0), ics, xs)
  let lhs = builtin.bls12_381_miller_loop(
    builtin.bls12_381_g1_uncompress(a),
    builtin.bls12_381_g2_uncompress(b),
  )
  let rhs = builtin.bls12_381_mul_miller_loop_result(
    builtin.bls12_381_mul_miller_loop_result(
      builtin.bls12_381_miller_loop(
        builtin.bls12_381_g1_uncompress(vk.alpha),
        builtin.bls12_381_g2_uncompress(vk.beta),
      ),
      builtin.bls12_381_miller_loop(
        vk_x,
        builtin.bls12_381_g2_uncompress(vk.gamma),
      ),
    ),
    builtin.bls12_381_miller_loop(
      builtin.bls12_381_g1_uncompress(c),
      builtin.bls12_381_g2_uncompress(vk.delta),
    ),
  )
  builtin.bls12_381_final_verify(lhs, rhs)
}

// ------------------------------------------------------------------ records from the vectors

fn vk() -> VerifyingKey {
  VerifyingKey {
    alpha: v.vk_alpha,
    beta: v.vk_beta,
    gamma: v.vk_gamma,
    delta: v.vk_delta,
    ic: v.vk_ic,
  }
}

fn hint() -> H2CHint {
  H2CHint {
    counter: v.h2c_counter,
    skips: v.h2c_skips,
    x: v.h2c_x,
    x2: v.h2c_x2,
    y2: v.h2c_y2,
    x4: v.h2c_x4,
    y4: v.h2c_y4,
    x8: v.h2c_x8,
    y8: v.h2c_y8,
  }
}

fn attestation() -> Attestation {
  Attestation {
    survey_tx_id: v.att_survey_tx_id,
    survey_index: v.att_survey_index,
    issuer: v.att_issuer,
    voter: v.att_voter,
    today: v.att_today,
    nullifier: v.att_nullifier,
    h2c: hint(),
    proof_a: v.att_proof_a,
    proof_b: v.att_proof_b,
    proof_c: v.att_proof_c,
  }
}

fn register_hint() -> H2CHint {
  H2CHint {
    counter: v.registry_register_prf_hint_counter,
    skips: v.registry_register_prf_hint_skips,
    x: v.registry_register_prf_hint_x,
    x2: v.registry_register_prf_hint_x2,
    y2: v.registry_register_prf_hint_y2,
    x4: v.registry_register_prf_hint_x4,
    y4: v.registry_register_prf_hint_y4,
    x8: v.registry_register_prf_hint_x8,
    y8: v.registry_register_prf_hint_y8,
  }
}

fn register_seed() -> OutputReference {
  OutputReference {
    transaction_id: v.registry_register_seed_tx_id,
    output_index: v.registry_register_seed_index,
  }
}

fn datum() -> IssuerDatum {
  IssuerDatum {
    ipk_x: v.issuer_ipk_x,
    ipk_y: v.issuer_ipk_y,
    prf_base_x: v.issuer_prf_base_x,
    prf_base_y: v.issuer_prf_base_y,
    revocation_root: v.issuer_revocation_root,
    admin: v.issuer_admin,
    info: v.issuer_info,
  }
}

// ------------------------------------------------------------------ tests

test vk_cbor_is_serialise_data() {
  builtin.serialise_data(vk()) == v.vk_cbor
}

test issuer_datum_cbor_is_serialise_data() {
  builtin.serialise_data(datum()) == v.issuer_datum_cbor
}

test attestation_cbor_is_serialise_data() {
  builtin.serialise_data(attestation()) == v.attestation_cbor
}

test redeemer_cbor_is_serialise_data() {
  builtin.serialise_data([attestation()]) == v.redeemer_cbor
}

test empty_list_and_constructor_encodings() {
  let empty: List<Int> = []
  let case0 = H2CHint {
    counter: v.h2c_case0_counter,
    skips: v.h2c_case0_skips,
    x: v.h2c_case0_x,
    x2: v.h2c_case0_x2,
    y2: v.h2c_case0_y2,
    x4: v.h2c_case0_x4,
    y4: v.h2c_case0_y4,
    x8: v.h2c_case0_x8,
    y8: v.h2c_case0_y8,
  }
  and {
    builtin.serialise_data(empty) == #"80",
    builtin.serialise_data(Retire) == #"d87a80",
    v.h2c_case0_counter == 0,
    builtin.serialise_data(case0) == v.h2c_case0_cbor,
  }
}

test asset_name_matches() {
  and {
    builtin.blake2b_256(
      cat(
        cat(v.t_asset, v.registry_register_seed_tx_id),
        be2(v.registry_register_seed_index),
      ),
    ) == v.registry_register_asset_name,
    v.issuer_asset_name == v.registry_register_asset_name,
    v.att_issuer == v.registry_register_asset_name,
  }
}

// ------------------------------------------------------------------ SPEC §6.1 Register

test register_redeemer_cbor_is_serialise_data() {
  and {
    builtin.serialise_data(
      Register { seed: register_seed(), prf_hint: register_hint() },
    ) == v.registry_register_mint_cbor,
    builtin.serialise_data(register_hint()) == v.registry_register_prf_hint_cbor,
  }
}

test register_datum_is_the_entry() {
  and {
    builtin.serialise_data(datum()) == v.registry_register_datum_cbor,
    v.registry_register_datum_cbor == v.issuer_datum_cbor,
    v.registry_register_info == v.issuer_info,
    builtin.length_of_bytearray(v.registry_register_info) == 64,
    v.registry_register_admin == v.issuer_admin,
    builtin.length_of_bytearray(v.issuer_admin) == 28,
  }
}

/// (prf_base_x, prf_base_y) = verify_hint(T_IPK ‖ LE32(ipk_x), prf_hint).
test register_hint_gives_the_datum_prf_base() {
  let h = register_hint()
  let input = cat(
    v.t_ipk,
    builtin.integer_to_bytearray(False, 32, v.issuer_ipk_x),
  )
  and {
    input == v.registry_register_input,
    verify_hint(input, h),
    h.x8 == v.issuer_prf_base_x,
    h.y8 == v.issuer_prf_base_y,
  }
}

/// The skip proofs of the Register hint (gen-vectors draws the sample issuer until its hint has
/// at least two skips): a wrong witness, or a counter claimed one lower, is rejected; s + q and
/// q − s are accepted (only s² mod q matters, SPEC §2.2).
test register_hint_skips_are_checked() {
  let h = register_hint()
  let input = v.registry_register_input
  when h.skips is {
    [s0, ..rest] -> and {
        h.counter >= 1,
        verify_hint(input, h),
        !verify_hint(input, H2CHint { ..h, skips: [modq(s0 + 1), ..rest] }),
        verify_hint(input, H2CHint { ..h, skips: [s0 + v.q, ..rest] }),
        verify_hint(input, H2CHint { ..h, skips: [modq(v.q - s0), ..rest] }),
        !verify_hint(
          input,
          H2CHint { ..h, counter: h.counter - 1, skips: rest },
        ),
      }
    [] -> fail @"the sample issuer's H(ipk) hint should have skips"
  }
}

/// (ipk_x, ipk_y) on Jubjub: a·x² + y² = 1 + d·x²·y² with a = −1, and not of small order (SPEC
/// v1.2 §6.1: x ≠ 0, y ≠ 0, x² + y² ≢ 0); all datum integers in [0, q).
test register_ipk_on_curve_not_small_order_and_in_range() {
  let xx = modq(v.issuer_ipk_x * v.issuer_ipk_x)
  let yy = modq(v.issuer_ipk_y * v.issuer_ipk_y)
  and {
    modq(yy - xx) == modq(1 + jubjub_d * modq(xx * yy)),
    v.issuer_ipk_x != 0,
    v.issuer_ipk_y != 0,
    modq(xx + yy) != 0,
    v.issuer_ipk_x >= 0,
    v.issuer_ipk_x < v.q,
    v.issuer_ipk_y >= 0,
    v.issuer_ipk_y < v.q,
    v.issuer_prf_base_x >= 0,
    v.issuer_prf_base_x < v.q,
    v.issuer_prf_base_y >= 0,
    v.issuer_prf_base_y < v.q,
    v.issuer_revocation_root == 0,
  }
}

/// The copycat base −H(ipk): no hint verifies to it. With the honest hint the output differs;
/// the other-root hint (q − x, and the negated doublings) yields exactly −H(ipk) and satisfies
/// every equation but the root-sign check, so verify_hint rejects it.
test register_rejects_the_minus_h_copycat() {
  let h = register_hint()
  let other_root = H2CHint {
    ..h,
    x: v.q - h.x,
    x2: v.q - h.x2,
    x4: v.q - h.x4,
    x8: v.q - h.x8,
  }
  let dig = h2c_digest(v.registry_register_input, h.counter)
  let y = y_of(dig)
  let yy = modq(y * y)
  and {
    v.registry_register_neg_minus_h_prf_base_x == v.q - v.issuer_prf_base_x,
    v.registry_register_neg_minus_h_prf_base_y == v.issuer_prf_base_y,
    verify_hint(v.registry_register_input, h),
    h.x8 != v.registry_register_neg_minus_h_prf_base_x,
    other_root.x8 == v.registry_register_neg_minus_h_prf_base_x,
    other_root.y8 == v.registry_register_neg_minus_h_prf_base_y,
    // every equation of the other-root hint holds ...
    modq(modq(other_root.x * other_root.x) * modq(1 + jubjub_d * yy)) == modq(
      yy - 1,
    ),
    double_ok(other_root.x, y, other_root.x2, other_root.y2),
    double_ok(other_root.x2, other_root.y2, other_root.x4, other_root.y4),
    double_ok(other_root.x4, other_root.y4, other_root.x8, other_root.y8),
    // ... except the root sign, so the hint is rejected
    other_root.x > ( v.q - 1 ) / 2 != greatest_of(dig),
    !verify_hint(v.registry_register_input, other_root),
    builtin.serialise_data(
      IssuerDatum {
        ..datum(),
        prf_base_x: v.registry_register_neg_minus_h_prf_base_x,
        info: "copycat",
      },
    ) == v.registry_register_neg_minus_h_datum_cbor,
  }
}

test circuit_id_matches() {
  builtin.blake2b_256(
    cat(
      cat(cat(cat(cat(v.vk_alpha, v.vk_beta), v.vk_gamma), v.vk_delta), be2(8)),
      concat_all(v.vk_ic),
    ),
  ) == v.circuit_id
}

test ctx_and_statement_match() {
  and {
    ctx_bytes(v.att_survey_tx_id, v.att_survey_index) == v.ctx_bytes,
    statement(v.att_survey_tx_id, v.att_survey_index, v.att_voter) == v.statement,
  }
}

test main_hint_verifies_and_gives_h_ctx() {
  let h = hint()
  and {
    verify_hint(v.ctx_bytes, h),
    h.counter == 2,
  }
}

test public_inputs_derivation() {
  let h = hint()
  [
    v.issuer_ipk_x,
    statement(v.att_survey_tx_id, v.att_survey_index, v.att_voter),
    v.att_nullifier,
    v.issuer_prf_base_x,
    v.issuer_prf_base_y,
    h.x8,
    h.y8,
    v.att_today,
  ] == v.public_inputs
}

test h2c_cases_verify() {
  and {
    verify_hint(
      v.h2c_case0_input,
      H2CHint {
        counter: v.h2c_case0_counter,
        skips: v.h2c_case0_skips,
        x: v.h2c_case0_x,
        x2: v.h2c_case0_x2,
        y2: v.h2c_case0_y2,
        x4: v.h2c_case0_x4,
        y4: v.h2c_case0_y4,
        x8: v.h2c_case0_x8,
        y8: v.h2c_case0_y8,
      },
    ),
    verify_hint(
      v.h2c_case1_input,
      H2CHint {
        counter: v.h2c_case1_counter,
        skips: v.h2c_case1_skips,
        x: v.h2c_case1_x,
        x2: v.h2c_case1_x2,
        y2: v.h2c_case1_y2,
        x4: v.h2c_case1_x4,
        y4: v.h2c_case1_y4,
        x8: v.h2c_case1_x8,
        y8: v.h2c_case1_y8,
      },
    ),
    verify_hint(
      v.h2c_case2_input,
      H2CHint {
        counter: v.h2c_case2_counter,
        skips: v.h2c_case2_skips,
        x: v.h2c_case2_x,
        x2: v.h2c_case2_x2,
        y2: v.h2c_case2_y2,
        x4: v.h2c_case2_x4,
        y4: v.h2c_case2_y4,
        x8: v.h2c_case2_x8,
        y8: v.h2c_case2_y8,
      },
    ),
    verify_hint(
      v.h2c_case3_input,
      H2CHint {
        counter: v.h2c_case3_counter,
        skips: v.h2c_case3_skips,
        x: v.h2c_case3_x,
        x2: v.h2c_case3_x2,
        y2: v.h2c_case3_y2,
        x4: v.h2c_case3_x4,
        y4: v.h2c_case3_y4,
        x8: v.h2c_case3_x8,
        y8: v.h2c_case3_y8,
      },
    ),
    verify_hint(
      v.h2c_case4_input,
      H2CHint {
        counter: v.h2c_case4_counter,
        skips: v.h2c_case4_skips,
        x: v.h2c_case4_x,
        x2: v.h2c_case4_x2,
        y2: v.h2c_case4_y2,
        x4: v.h2c_case4_x4,
        y4: v.h2c_case4_y4,
        x8: v.h2c_case4_x8,
        y8: v.h2c_case4_y8,
      },
    ),
  }
}

test tampered_hints_rejected() {
  let h = hint()
  expect [s0, s1] = h.skips
  and {
    !verify_hint(v.ctx_bytes, H2CHint { ..h, x: v.q - h.x }),
    !verify_hint(v.ctx_bytes, H2CHint { ..h, x: h.x + v.q }),
    !verify_hint(v.ctx_bytes, H2CHint { ..h, x2: modq(h.x2 + 1) }),
    !verify_hint(v.ctx_bytes, H2CHint { ..h, y4: modq(h.y4 + 1) }),
    !verify_hint(v.ctx_bytes, H2CHint { ..h, x8: modq(h.x8 + 1) }),
    !verify_hint(v.ctx_bytes, H2CHint { ..h, y8: h.y8 + v.q }),
    !verify_hint(v.ctx_bytes, H2CHint { ..h, skips: [modq(s0 + 1), s1] }),
    !verify_hint(v.ctx_bytes, H2CHint { ..h, skips: [s0] }),
    !verify_hint(v.ctx_bytes, H2CHint { ..h, counter: 1, skips: [s0] }),
    verify_hint(v.ctx_bytes, H2CHint { ..h, skips: [s0 + v.q, v.q - s1] }),
  }
}

test groth16_accepts_the_attestation() {
  groth16(vk(), v.att_proof_a, v.att_proof_b, v.att_proof_c, v.public_inputs)
}

test groth16_rejects_wrong_today() {
  !groth16(
    vk(),
    v.att_proof_a,
    v.att_proof_b,
    v.att_proof_c,
    v.neg_wrong_today_public_inputs,
  )
}

test groth16_rejects_wrong_voter() {
  !groth16(
    vk(),
    v.att_proof_a,
    v.att_proof_b,
    v.att_proof_c,
    v.neg_wrong_voter_public_inputs,
  )
}

/// Without the range check, nullifier + q passes the pairing check (scalarMul reduces mod q):
/// this is why pop_attest must check 0 <= nullifier < q.
test nullifier_plus_q_needs_the_range_check() {
  and {
    v.neg_nullifier_plus_q_nullifier >= v.q,
    groth16(
      vk(),
      v.att_proof_a,
      v.att_proof_b,
      v.att_proof_c,
      v.neg_nullifier_plus_q_public_inputs,
    ),
  }
}
