//// End-to-end tests with the REAL vectors of pop-core: `pop/vectors_generated` is a verbatim copy
//// of artifacts/vectors/vectors_generated.ak, written by `pop-core gen-vectors` (SPEC v1.1; SPEC
//// v1.2 changed no vector, it only added Register's small-order check, which the sample issuer's
//// key of prime order passes). It holds a real Groth16 proof of the attestation circuit (8 public
//// inputs) under the real verifying key of artifacts/keys, the registry entry of pop-core's
//// sample issuer and that entry's Register vector (its `H(ipk)` hint has counter 2, so the skip
//// proofs run).
////
//// The transactions chain like on the ledger: `register_tx` mints the entry's NFT into the
//// registry output, and the vote transaction references exactly that output. Both validators run
//// through their handlers (modules under lib/ cannot import validators, hence this file).
//// Negative tests use a body that is `True` exactly when the handler accepts (an Aiken `fail`
//// test also passes when its body returns `False`). pop-core's negative variants, its copycat
//// datum and the tampered proofs each have a companion test showing which check rejects them.

use aiken/builtin
use aiken/collection/list
use aiken/crypto/bls12_381/g1
use aiken/crypto/bls12_381/g2
use aiken/primitive/bytearray
use cardano/assets
use cardano/transaction.{Input, OutputReference, Transaction}
use issuer_registry
use pop/attest
use pop/constants.{day_ms}
use pop/groth16
use pop/h2c
use pop/registry
use pop/testkit
use pop/types.{Attestation, H2CHint, IssuerDatum, Register, VerifyingKey}
use pop/vectors_generated as v
use pop_attest

// ----------------------------------------------------------------------------- the vectors as records

/// Registry policy id (= script hash) in these tests: the handlers take it as a parameter, and
/// `pop_attest` is applied to the same value.
const policy = testkit.registry_hash

/// The real verifying key (the `pop_attest` parameter `vk`).
const vk: VerifyingKey =
  VerifyingKey {
    alpha: v.vk_alpha,
    beta: v.vk_beta,
    gamma: v.vk_gamma,
    delta: v.vk_delta,
    ic: v.vk_ic,
  }

/// The registry entry of pop-core's sample issuer.
const issuer_datum: IssuerDatum =
  IssuerDatum {
    ipk_x: v.issuer_ipk_x,
    ipk_y: v.issuer_ipk_y,
    prf_base_x: v.issuer_prf_base_x,
    prf_base_y: v.issuer_prf_base_y,
    revocation_root: v.issuer_revocation_root,
    admin: v.issuer_admin,
    info: v.issuer_info,
  }

const seed =
  OutputReference {
    transaction_id: v.registry_register_seed_tx_id,
    output_index: v.registry_register_seed_index,
  }

/// The `H(ipk)` hint of the Register redeemer.
const prf_hint: H2CHint =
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

/// The real attestation (redeemer entry).
const att: Attestation =
  Attestation {
    survey_tx_id: v.att_survey_tx_id,
    survey_index: v.att_survey_index,
    issuer: v.att_issuer,
    voter: v.att_voter,
    today: v.att_today,
    nullifier: v.att_nullifier,
    h2c: H2CHint {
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
    proof_a: v.att_proof_a,
    proof_b: v.att_proof_b,
    proof_c: v.att_proof_c,
  }

// ----------------------------------------------------------------------------- transactions

/// The Register transaction of the entry: spends the seed, mints the NFT, locks it with `datum`
/// at the registry script, signed by the vector's `admin`.
fn register_tx(datum: IssuerDatum) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [testkit.wallet_input(seed)],
    outputs: [
      testkit.registry_output(policy, v.registry_register_asset_name, datum),
    ],
    mint: assets.from_asset(policy, v.registry_register_asset_name, 1),
    extra_signatories: [v.registry_register_admin],
  }
}

fn register(datum: IssuerDatum) -> Bool {
  issuer_registry.issuer_registry.mint(
    Register { seed, prf_hint },
    policy,
    register_tx(datum),
  )
}

/// The registry UTxO that `register_tx(issuer_datum)` creates (its output 0).
fn registry_utxo() -> Input {
  expect [out] = register_tx(issuer_datum).outputs
  Input {
    output_reference: OutputReference {
      transaction_id: #"5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e",
      output_index: 0,
    },
    output: out,
  }
}

/// A vote transaction on day `today`: the registry UTxO as reference input, signed by `signers`,
/// valid during the vector's interval `[today·D, (today+1)·D)` (inclusive lower bound, exclusive
/// upper bound, as Conway builds it), i.e. the whole day.
fn vote_tx_on(today: Int, signers: List<ByteArray>) -> Transaction {
  Transaction {
    ..testkit.attest_tx(registry_utxo(), signers, today),
    validity_range: testkit.validity(today * day_ms, ( today + 1 ) * day_ms),
  }
}

fn vote_tx(signers: List<ByteArray>) -> Transaction {
  vote_tx_on(v.att_today, signers)
}

fn withdraw(redeemer: List<Attestation>, tx: Transaction) -> Bool {
  pop_attest.pop_attest.withdraw(
    policy,
    vk,
    redeemer,
    testkit.attest_credential,
    tx,
  )
}

/// The Groth16 check alone on `inputs`, with the proof of `a`.
fn pairing(inputs: List<Int>, a: Attestation) -> Bool {
  groth16.verify(vk, inputs, a.proof_a, a.proof_b, a.proof_c)
}

// ----------------------------------------------------------------------------- the vectors

test vectors_use_this_projects_constants() {
  and {
    v.q == constants.q,
    v.t_h2c == constants.t_h2c,
    v.t_ctx == constants.t_ctx,
    v.t_ipk == constants.t_ipk,
    v.t_stmt == constants.t_stmt,
    v.t_asset == constants.t_asset,
  }
}

/// pop-core's CBOR is `serialise_data` of this project's types: same field order, constructor
/// indices and integer/bytes encodings (SPEC §6), for every record a transaction carries.
test vectors_cbor_is_serialise_data_of_the_onchain_types() {
  let redeemer: List<Attestation> = [att]
  and {
    builtin.serialise_data(vk) == v.vk_cbor,
    builtin.serialise_data(issuer_datum) == v.issuer_datum_cbor,
    v.registry_register_datum_cbor == v.issuer_datum_cbor,
    builtin.serialise_data(att) == v.attestation_cbor,
    builtin.serialise_data(redeemer) == v.redeemer_cbor,
    builtin.serialise_data(prf_hint) == v.registry_register_prf_hint_cbor,
    builtin.serialise_data(Register { seed, prf_hint }) == v.registry_register_mint_cbor,
  }
}

/// SPEC §2.3: `circuit_id = B256(alpha ‖ beta ‖ gamma ‖ delta ‖ BE2(n) ‖ ic_0 ‖ … ‖ ic_n)` with
/// `n = 8` public inputs, so `len(ic) = 9` as `pop_attest` requires.
test vk_shape_and_circuit_id() {
  let preimage = list.foldl(
    vk.ic,
    bytearray.concat(
      bytearray.concat(
        bytearray.concat(vk.alpha, vk.beta),
        bytearray.concat(vk.gamma, vk.delta),
      ),
      builtin.integer_to_bytearray(True, 2, 8),
    ),
    fn(ic, acc) { bytearray.concat(acc, ic) },
  )
  and {
    list.length(vk.ic) == 9,
    builtin.blake2b_256(preimage) == v.circuit_id,
    v.circuit_id == #"36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c",
  }
}

// ----------------------------------------------------------------------------- Register (issuer_registry)

/// What the chain derives from the Register vector is what pop-core computed.
test register_vector_derivations() {
  and {
    registry.asset_name(seed) == v.registry_register_asset_name,
    v.registry_register_asset_name == v.issuer_asset_name,
    v.issuer_asset_name == att.issuer,
    registry.ipk_input(v.issuer_ipk_x) == v.registry_register_input,
    h2c.verify(v.registry_register_input, prf_hint) == (
      v.issuer_prf_base_x,
      v.issuer_prf_base_y,
    ),
    // two skipped counters: the skip proofs are exercised
    prf_hint.counter == 2,
    registry.on_curve(v.issuer_ipk_x, v.issuer_ipk_y),
    registry.not_small_order(v.issuer_ipk_x, v.issuer_ipk_y),
    v.registry_register_admin == v.issuer_admin,
    v.registry_register_info == v.issuer_info,
  }
}

test register_vector_accepted() {
  register(issuer_datum)
}

/// The vector's copycat entry: pop-core's sample issuer key with the base `−H(ipk)`.
const copycat: IssuerDatum =
  IssuerDatum {
    ..issuer_datum,
    prf_base_x: v.registry_register_neg_minus_h_prf_base_x,
    prf_base_y: v.registry_register_neg_minus_h_prf_base_y,
    info: "copycat",
  }

test register_copycat_minus_h_rejected() fail {
  register(copycat)
}

/// ... rejected because the hint verifies to `H(ipk)`, not to the datum's `−H(ipk)`; every other
/// Register check passes (and pop-core's CBOR of the copycat datum is this datum).
test register_copycat_fails_only_the_prf_base_check() {
  and {
    builtin.serialise_data(copycat) == v.registry_register_neg_minus_h_datum_cbor,
    copycat.prf_base_x == constants.q - v.issuer_prf_base_x,
    copycat.prf_base_y == v.issuer_prf_base_y,
    registry.datum_ok(copycat),
    registry.on_curve(copycat.ipk_x, copycat.ipk_y),
    registry.not_small_order(copycat.ipk_x, copycat.ipk_y),
    !registry.prf_base_ok(copycat, prf_hint),
    registry.prf_base_ok(issuer_datum, prf_hint),
  }
}

// ----------------------------------------------------------------------------- attestation (pop_attest)

/// The statement, the context bytes and `H(ctx)` derived on-chain are pop-core's.
test attestation_derivations() {
  expect [_, _, _, _, _, h_ctx_x, h_ctx_y, _] = v.public_inputs
  and {
    attest.ctx_bytes(att.survey_tx_id, att.survey_index) == v.ctx_bytes,
    attest.statement(att.survey_tx_id, att.survey_index, att.voter) == v.statement,
    h2c.verify(v.ctx_bytes, att.h2c) == (h_ctx_x, h_ctx_y),
    // the vector's validity interval is the whole day `today`
    v.validity_lower_ms == att.today * day_ms,
    v.validity_upper_ms == ( att.today + 1 ) * day_ms,
  }
}

/// `pop_attest` derives exactly the public inputs the prover used (SPEC §5.2), from the redeemer
/// entry, the registry datum and the hints.
test public_inputs_match_the_prover() {
  attest.prepare(policy, att, vote_tx([att.voter])) == v.public_inputs
}

test real_proof_verifies() {
  pairing(v.public_inputs, att)
}

/// The real attestation is accepted by `pop_attest.withdraw` in a vote transaction that references
/// the registry UTxO created by the accepted Register transaction.
test register_then_vote() {
  and {
    register(issuer_datum),
    withdraw([att], vote_tx([att.voter])),
  }
}

/// Also within a narrower window of the day (testkit: `[today·D + 1 h, today·D + 2 h)`) and with
/// other signers present.
test real_attestation_accepted_variants() {
  and {
    withdraw([att], testkit.attest_tx(registry_utxo(), [att.voter], att.today)),
    withdraw([att], vote_tx([testkit.wallet_key, att.voter])),
  }
}

/// The same attestation four times: what scripts/eval_ctx.py measures for 1-4 entries.
test real_attestation_four_entries() {
  withdraw([att, att, att, att], vote_tx([att.voter]))
}

// ----------------------------------------------------------------------------- rejected attestations

/// pop-core's `neg_wrong_today`: `today + 1` with the same proof, in a transaction valid on that
/// day, so only the Groth16 check fails (next test).
test wrong_today_rejected() fail {
  let a = Attestation { ..att, today: v.neg_wrong_today_today }
  withdraw([a], vote_tx_on(a.today, [a.voter]))
}

test wrong_today_fails_only_the_pairing() {
  let a = Attestation { ..att, today: v.neg_wrong_today_today }
  and {
    a.today == att.today + 1,
    attest.prepare(policy, a, vote_tx_on(a.today, [a.voter])) == v.neg_wrong_today_public_inputs,
    !pairing(v.neg_wrong_today_public_inputs, a),
  }
}

/// `today + 1` in a transaction valid on `today`: the validity check rejects it first.
test wrong_today_outside_the_validity_interval_rejected() fail {
  withdraw(
    [Attestation { ..att, today: v.neg_wrong_today_today }],
    vote_tx([att.voter]),
  )
}

/// pop-core's `neg_wrong_voter`: another voting key, which signs, with the same proof. The
/// statement binds `kh`, so only the Groth16 check fails (next test).
test wrong_voter_rejected() fail {
  let a = Attestation { ..att, voter: v.neg_wrong_voter_voter }
  withdraw([a], vote_tx([a.voter]))
}

test wrong_voter_fails_only_the_pairing() {
  let a = Attestation { ..att, voter: v.neg_wrong_voter_voter }
  and {
    attest.prepare(policy, a, vote_tx([a.voter])) == v.neg_wrong_voter_public_inputs,
    !pairing(v.neg_wrong_voter_public_inputs, a),
  }
}

/// The attestation's own voter must sign.
test voter_not_signing_rejected() fail {
  withdraw([att], vote_tx([v.neg_wrong_voter_voter]))
}

/// pop-core's `neg_nullifier_plus_q`: the pairing check alone ACCEPTS it (scalar multiplication
/// reduces mod `q`; next test), so only the range check `0 ≤ nullifier < q` stops a second
/// nullifier for the same credential and survey.
test nullifier_plus_q_rejected() fail {
  withdraw(
    [Attestation { ..att, nullifier: v.neg_nullifier_plus_q_nullifier }],
    vote_tx([att.voter]),
  )
}

test nullifier_plus_q_passes_the_pairing_alone() {
  and {
    v.neg_nullifier_plus_q_nullifier == att.nullifier + constants.q,
    pairing(v.neg_nullifier_plus_q_public_inputs, att),
    !attest.well_formed(
      Attestation { ..att, nullifier: v.neg_nullifier_plus_q_nullifier },
    ),
  }
}

/// Proofs changed into other valid points, so that decompression succeeds and only the pairing
/// equation can reject them: `−A`, `C + G`, `A` and `C` swapped, `−B`.
fn tampered_proofs() -> List<Attestation> {
  let a = g1.decompress(att.proof_a)
  let c = g1.decompress(att.proof_c)
  [
    Attestation { ..att, proof_a: g1.compress(g1.neg(a)) },
    Attestation { ..att, proof_c: g1.compress(g1.add(c, g1.generator)) },
    Attestation { ..att, proof_a: att.proof_c, proof_c: att.proof_a },
    Attestation {
      ..att,
      proof_b: g2.compress(g2.neg(g2.decompress(att.proof_b))),
    },
  ]
}

test tampered_proofs_are_points_and_fail_the_pairing() {
  let tampered = tampered_proofs()
  and {
    list.length(tampered) == 4,
    list.all(
      tampered,
      fn(t) {
        and {
          t.proof_a != att.proof_a || t.proof_b != att.proof_b || t.proof_c != att.proof_c,
          attest.prepare(policy, t, vote_tx([t.voter])) == v.public_inputs,
          !pairing(v.public_inputs, t),
        }
      },
    ),
  }
}

test tampered_proof_a_negated_rejected() fail {
  expect [t, ..] = tampered_proofs()
  withdraw([t], vote_tx([att.voter]))
}

test tampered_proof_c_shifted_rejected() fail {
  expect [_, t, ..] = tampered_proofs()
  withdraw([t], vote_tx([att.voter]))
}

test tampered_proof_a_c_swapped_rejected() fail {
  expect [_, _, t, ..] = tampered_proofs()
  withdraw([t], vote_tx([att.voter]))
}

test tampered_proof_b_negated_rejected() fail {
  expect [_, _, _, t] = tampered_proofs()
  withdraw([t], vote_tx([att.voter]))
}

/// One tampered entry among four rejects the whole redeemer.
test last_of_four_tampered_rejected() fail {
  expect [t, ..] = tampered_proofs()
  withdraw([att, att, att, t], vote_tx([att.voter]))
}

/// `pop_attest` applied to another registry policy finds no issuer entry: the reference input
/// holds the right asset name under `policy`, not under that one.
test registry_entry_of_another_policy_rejected() fail {
  pop_attest.pop_attest.withdraw(
    #"0101010101010101010101010101010101010101010101010101010101",
    vk,
    [att],
    testkit.attest_credential,
    vote_tx([att.voter]),
  )
}
