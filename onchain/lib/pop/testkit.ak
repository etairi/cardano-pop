//// Transaction builders for the tests: the unit tests, and the end-to-end tests with pop-core's
//// real vectors (`validators/e2e.test.ak`, on `lib/pop/vectors_generated.ak`). Nothing here is used
//// by the validators.

use aiken/crypto.{VerificationKeyHash}
use aiken/interval.{Finite, Interval, IntervalBound}
use aiken/primitive/bytearray
use cardano/address.{Credential, Script}
use cardano/assets.{AssetName, PolicyId}
use cardano/transaction.{
  InlineDatum, Input, NoDatum, Output, OutputReference, Transaction,
}
use pop/constants.{day_ms}

/// Reward credential of `pop_attest` in tests (any script hash: `withdraw` does not read it).
pub const attest_credential: Credential =
  Script(#"c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadb")

/// Script hash (= policy id) of `issuer_registry` in the registry tests.
pub const registry_hash: PolicyId =
  #"1e9e1e9e1e9e1e9e1e9e1e9e1e9e1e9e1e9e1e9e1e9e1e9e1e9e1e9e"

/// A key hash for wallets in tests.
pub const wallet_key: VerificationKeyHash =
  #"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"

/// An output reference whose transaction id is 32 copies of `byte`.
pub fn out_ref(byte: Int, index: Int) -> OutputReference {
  OutputReference {
    transaction_id: bytearray.replicate(32, byte),
    output_index: index,
  }
}

/// `[lower, upper)` as Conway builds it from `invalid_before` / `invalid_hereafter`.
pub fn validity(lower: Int, upper: Int) -> Interval {
  Interval {
    lower_bound: IntervalBound { bound_type: Finite(lower), is_inclusive: True },
    upper_bound: IntervalBound {
      bound_type: Finite(upper),
      is_inclusive: False,
    },
  }
}

/// The output of a registry UTxO: the NFT `(policy, name)` and 2 ADA at the script `policy`,
/// with inline `datum`.
pub fn registry_output(policy: PolicyId, name: AssetName, datum: Data) -> Output {
  Output {
    address: address.from_script(policy),
    value: assets.merge(
      assets.from_lovelace(2_000_000),
      assets.from_asset(policy, name, 1),
    ),
    datum: InlineDatum(datum),
    reference_script: None,
  }
}

/// A registry UTxO (see `registry_output`) at output reference `#aa…aa#0`.
pub fn registry_input(policy: PolicyId, name: AssetName, datum: Data) -> Input {
  Input {
    output_reference: out_ref(0xaa, 0),
    output: registry_output(policy, name, datum),
  }
}

/// A plain wallet UTxO (fee or seed input).
pub fn wallet_input(ref: OutputReference) -> Input {
  Input {
    output_reference: ref,
    output: Output {
      address: address.from_verification_key(wallet_key),
      value: assets.from_lovelace(10_000_000),
      datum: NoDatum,
      reference_script: None,
    },
  }
}

/// A vote transaction on day `today`: `registry` as reference input, signed by `signers`,
/// withdrawing 0 from `attest_credential`, valid during `[today·D + 1 h, today·D + 2 h)`.
pub fn attest_tx(
  registry: Input,
  signers: List<VerificationKeyHash>,
  today: Int,
) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [wallet_input(out_ref(0xee, 0))],
    reference_inputs: [registry],
    extra_signatories: signers,
    withdrawals: [Pair(attest_credential, 0)],
    validity_range: validity(
      today * day_ms + 3_600_000,
      today * day_ms + 7_200_000,
    ),
  }
}
