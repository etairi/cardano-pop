//// The Python Plutus Data encoder (scripts/plutus_data.py), which produces the `aiken blueprint
//// apply` parameters and the redeemers/datums used in scripts/eval_ctx.py, is byte-identical to
//// the ledger encoding as computed by `serialise_data` (SPEC §2.3: byte strings over 64 bytes are
//// chunked). pop-core's CBOR of the real vectors is checked in validators/e2e.test.ak.

use aiken/builtin
use cardano/transaction.{OutputReference}
use pop/fixtures
use pop/types.{Register}

test vk_parameter_cbor_matches_serialise_data() {
  builtin.serialise_data(fixtures.sim_vk) == fixtures.sim_vk_cbor
}

test redeemer_cbor_matches_serialise_data() {
  let redeemer: Data = [fixtures.sim_attestation_0]
  builtin.serialise_data(redeemer) == fixtures.sim_redeemer_cbor
}

test issuer_datum_cbor_matches_serialise_data() {
  builtin.serialise_data(fixtures.sim_issuer_datum) == fixtures.sim_issuer_datum_cbor
}

test register_redeemer_cbor_matches_serialise_data() {
  builtin.serialise_data(
    Register {
      seed: OutputReference {
        transaction_id: fixtures.sim_seed_tx_id,
        output_index: fixtures.sim_seed_index,
      },
      prf_hint: fixtures.sim_issuer_prf_hint,
    },
  ) == fixtures.sim_register_redeemer_cbor
}

test policy_parameter_cbor() {
  // `581c` ‖ 28 bytes: the argument of the first `aiken blueprint apply` of pop_attest
  builtin.serialise_data(fixtures.sim_registry_policy) == builtin.append_bytearray(
    #"581c",
    fixtures.sim_registry_policy,
  )
}
