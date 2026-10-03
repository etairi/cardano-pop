//// `pop_attest` (SPEC §6.2): the personhood attestation verifier, run through the withdraw-zero
//// pattern. A vote transaction withdraws from this script's (registered) reward account; the
//// ledger then runs `withdraw` with the redeemer, a non-empty `List<Attestation>`. Each entry
//// proves, with a Groth16 proof of the attestation circuit (SPEC §5.3), that the holder of a
//// personhood credential from a registered issuer binds the key `voter` to the survey, derived
//// the survey nullifier, and is an adult with an unexpired credential on day `today`.
////
//// Parameters: `registry_policy`, the `issuer_registry` policy id, and `vk`, the verifying key of
//// the attestation circuit (8 public inputs, so `len(vk.ic) = 9`).
////
//// * `withdraw`: every entry passes SPEC §6.2 items 1–6 (`attest.verify_all`, which decompresses
////   the verifying key once per transaction). The withdrawn amount is NOT checked: anyone can
////   make the reward balance non-zero, and the ledger requires withdrawing the full balance, so a
////   zero-only rule could be used to block voting.
//// * `publish`: only `RegisterCredential` (the one-time registration with deposit). Every other
////   certificate is rejected; above all unregistration, which would let anyone take the deposit
////   and disable the verifier.
//// * any other purpose fails.

use cardano/address.{Credential}
use cardano/assets.{PolicyId}
use cardano/certificate.{Certificate, RegisterCredential}
use cardano/transaction.{Transaction}
use pop/attest
use pop/types.{Attestation, VerifyingKey}

validator pop_attest(registry_policy: PolicyId, vk: VerifyingKey) {
  withdraw(redeemer: List<Attestation>, _account: Credential, self: Transaction) {
    expect [_, ..] = redeemer
    attest.verify_all(registry_policy, vk, redeemer, self)
  }

  publish(_redeemer: Data, certificate: Certificate, _self: Transaction) {
    when certificate is {
      RegisterCredential { .. } -> True
      _ -> False
    }
  }

  else(_) {
    fail
  }
}
