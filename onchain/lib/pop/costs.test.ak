//// Cost probes for COSTS.md. Aiken's optimizer folds computations on constants (a test
//// `x * x % q == c` with constant `x` costs one machine step), so every probe takes its inputs
//// through `hide`, whose result depends on a `serialise_data` call that is never folded, and is
//// paired with a baseline that does the same decoding without the measured work:
//// `cost(component) = cost(probe) − cost(baseline)`.
////
//// The validators' end-to-end costs on full ScriptContexts come from scripts/eval_ctx.py.

use aiken/builtin
use aiken/collection/list
use pop/fixtures.{H2CVector}
use pop/groth16
use pop/h2c
use pop/registry
use pop/types.{H2CHint, IssuerDatum, VerifyingKey}
use pop/vectors_generated as v

fn hide(d: Data) -> Data {
  if builtin.length_of_bytearray(builtin.serialise_data(d)) > 0 {
    d
  } else {
    fail
  }
}

// ----------------------------------------------------------------------------- hash_to_curve_b256

fn h2c_probe(v: H2CVector) -> Bool {
  expect v: H2CVector = hide(v)
  let (x, _) = h2c.verify(v.input, v.hint)
  x > 0
}

fn h2c_baseline(v: H2CVector) -> Bool {
  expect v: H2CVector = hide(v)
  v.hint.x8 > 0
}

test cost_h2c_counter_0_baseline() {
  h2c_baseline(fixtures.h2c_survey_index_0_counter_0)
}

test cost_h2c_counter_0() {
  h2c_probe(fixtures.h2c_survey_index_0_counter_0)
}

test cost_h2c_counter_1_baseline() {
  h2c_baseline(fixtures.h2c_survey_index_1_counter_1)
}

test cost_h2c_counter_1() {
  h2c_probe(fixtures.h2c_survey_index_1_counter_1)
}

test cost_h2c_counter_3_baseline() {
  h2c_baseline(fixtures.h2c_survey_index_15_counter_3)
}

test cost_h2c_counter_3() {
  h2c_probe(fixtures.h2c_survey_index_15_counter_3)
}

test cost_h2c_counter_2_baseline() {
  h2c_baseline(fixtures.h2c_survey_index_14_counter_2)
}

test cost_h2c_counter_2() {
  h2c_probe(fixtures.h2c_survey_index_14_counter_2)
}

/// `H(ctx)` of pop-core's real attestation (counter 2).
const real_h_ctx =
  H2CVector {
    name: "real attestation H(ctx)",
    input: v.ctx_bytes,
    hint: H2CHint {
      counter: v.h2c_counter,
      skips: v.h2c_skips,
      x: v.h2c_x,
      x2: v.h2c_x2,
      y2: v.h2c_y2,
      x4: v.h2c_x4,
      y4: v.h2c_y4,
      x8: v.h2c_x8,
      y8: v.h2c_y8,
    },
    hx: v.h2c_x8,
    hy: v.h2c_y8,
  }

/// `H(ipk)` of pop-core's Register vector (counter 2; input `T_IPK ‖ LE32(ipk_x)`, 49 bytes).
const real_h_ipk =
  H2CVector {
    name: "real Register H(ipk)",
    input: v.registry_register_input,
    hint: H2CHint {
      counter: v.registry_register_prf_hint_counter,
      skips: v.registry_register_prf_hint_skips,
      x: v.registry_register_prf_hint_x,
      x2: v.registry_register_prf_hint_x2,
      y2: v.registry_register_prf_hint_y2,
      x4: v.registry_register_prf_hint_x4,
      y4: v.registry_register_prf_hint_y4,
      x8: v.registry_register_prf_hint_x8,
      y8: v.registry_register_prf_hint_y8,
    },
    hx: v.issuer_prf_base_x,
    hy: v.issuer_prf_base_y,
  }

test cost_h2c_real_h_ctx_baseline() {
  h2c_baseline(real_h_ctx)
}

test cost_h2c_real_h_ctx() {
  h2c_probe(real_h_ctx)
}

test cost_h2c_real_h_ipk_baseline() {
  h2c_baseline(real_h_ipk)
}

test cost_h2c_real_h_ipk() {
  h2c_probe(real_h_ipk)
}

test cost_h2c_counter_12_baseline() {
  h2c_baseline(fixtures.h2c_survey_index_1392_counter_12)
}

test cost_h2c_counter_12() {
  h2c_probe(fixtures.h2c_survey_index_1392_counter_12)
}

// ----------------------------------------------------------------------------- registry: small order

// SPEC v1.2 §6.1: `registry.not_small_order` on a datum's `ipk`, as Register evaluates it inside
// an `and` (the key is of large order, so all three clauses run). The baseline decodes the same
// datum and evaluates the same final clause.

fn small_order_probe(d: IssuerDatum) -> Bool {
  expect d: IssuerDatum = hide(d)
  and {
    registry.not_small_order(d.ipk_x, d.ipk_y),
    d.revocation_root == 0,
  }
}

fn small_order_baseline(d: IssuerDatum) -> Bool {
  expect d: IssuerDatum = hide(d)
  d.revocation_root == 0
}

/// pop-core's sample issuer (its Register vector).
const real_issuer_datum =
  IssuerDatum {
    ipk_x: v.issuer_ipk_x,
    ipk_y: v.issuer_ipk_y,
    prf_base_x: v.issuer_prf_base_x,
    prf_base_y: v.issuer_prf_base_y,
    revocation_root: v.issuer_revocation_root,
    admin: v.issuer_admin,
    info: v.issuer_info,
  }

test cost_small_order_fixture_issuer_baseline() {
  small_order_baseline(fixtures.sim_issuer_datum)
}

test cost_small_order_fixture_issuer() {
  small_order_probe(fixtures.sim_issuer_datum)
}

test cost_small_order_real_issuer_baseline() {
  small_order_baseline(real_issuer_datum)
}

test cost_small_order_real_issuer() {
  small_order_probe(real_issuer_datum)
}

// ----------------------------------------------------------------------------- Groth16

/// A Groth16 instance, decoded from Data like a parameter + redeemer would be.
type Groth16Case {
  vk: VerifyingKey,
  inputs: List<Int>,
  a: ByteArray,
  b: ByteArray,
  c: ByteArray,
}

const vrc5_case =
  Groth16Case {
    vk: fixtures.vrc5_vk,
    inputs: fixtures.vrc5_inputs,
    a: fixtures.vrc5_proof_a,
    b: fixtures.vrc5_proof_b,
    c: fixtures.vrc5_proof_c,
  }

const sim8_case =
  Groth16Case {
    vk: fixtures.sim_vk,
    inputs: fixtures.sim_inputs_0,
    a: fixtures.sim_attestation_0.proof_a,
    b: fixtures.sim_attestation_0.proof_b,
    c: fixtures.sim_attestation_0.proof_c,
  }

/// pop-core's real attestation proof under the real verifying key (artifacts/keys).
const real8_case =
  Groth16Case {
    vk: VerifyingKey {
      alpha: v.vk_alpha,
      beta: v.vk_beta,
      gamma: v.vk_gamma,
      delta: v.vk_delta,
      ic: v.vk_ic,
    },
    inputs: v.public_inputs,
    a: v.att_proof_a,
    b: v.att_proof_b,
    c: v.att_proof_c,
  }

fn g16_probe(case: Groth16Case) -> Bool {
  expect g: Groth16Case = hide(case)
  groth16.verify(g.vk, g.inputs, g.a, g.b, g.c)
}

fn g16_baseline(case: Groth16Case) -> Bool {
  expect g: Groth16Case = hide(case)
  builtin.length_of_bytearray(g.a) == 48
}

test cost_groth16_5_inputs_baseline() {
  g16_baseline(vrc5_case)
}

/// Real arkworks proof of zkbk's ShowVRC circuit.
test cost_groth16_5_inputs() {
  g16_probe(vrc5_case)
}

test cost_groth16_8_inputs_baseline() {
  g16_baseline(sim8_case)
}

/// Test-only simulated proof (same cost as a real one with inputs of the same sizes).
test cost_groth16_8_inputs() {
  g16_probe(sim8_case)
}

test cost_groth16_8_inputs_real_baseline() {
  g16_baseline(real8_case)
}

/// The real attestation circuit's key and proof.
test cost_groth16_8_inputs_real() {
  g16_probe(real8_case)
}

/// `ic₀ + Σ_{i<k} xᵢ·icᵢ₊₁` on the real 5-input key: the per-input marginal of vk_x.
fn vk_x_prefix(k: Int) -> Bool {
  expect g: Groth16Case = hide(vrc5_case)
  expect [ic0, ..ics] = g.vk.ic
  let p = groth16.combine(
    builtin.bls12_381_g1_uncompress(ic0),
    list.take(ics, k),
    list.take(g.inputs, k),
  )
  builtin.bls12_381_g1_equal(p, p)
}

test cost_vk_x_0_inputs() {
  vk_x_prefix(0)
}

test cost_vk_x_1_input() {
  vk_x_prefix(1)
}

test cost_vk_x_2_inputs() {
  vk_x_prefix(2)
}

test cost_vk_x_3_inputs() {
  vk_x_prefix(3)
}

test cost_vk_x_4_inputs() {
  vk_x_prefix(4)
}

test cost_vk_x_5_inputs() {
  vk_x_prefix(5)
}
