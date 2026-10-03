use aiken/collection/dict
use aiken/collection/list
use aiken/crypto.{VerificationKeyHash}
use cardano/address.{Script}
use cardano/assets.{PolicyId}
use cardano/transaction.{InlineDatum, OutputReference, Transaction}
use blsprobe/pop.{IssuerRegistryDatum, registry_asset_name}

/// Issuer registry: a one-shot NFT (mint handler) locked at this same script (spend handler),
/// carrying an `IssuerRegistryDatum` inline datum that only `admin` can update.
validator registry(seed: OutputReference, admin: VerificationKeyHash) {
  mint(_redeemer: Data, policy_id: PolicyId, self: Transaction) {
    // one-shot: the seed UTxO must be consumed, exactly one registry token minted
    expect list.any(self.inputs, fn(input) { input.output_reference == seed })
    expect [Pair(name, quantity)] =
      dict.to_pairs(assets.tokens(self.mint, policy_id))
    and {
      name == registry_asset_name,
      quantity == 1,
    }
  }

  spend(
    datum: Option<IssuerRegistryDatum>,
    _redeemer: Data,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(_current) = datum
    expect list.has(self.extra_signatories, admin)
    expect Some(own_input) = transaction.find_input(self.inputs, own_ref)
    let own_address = own_input.output.address
    // mint policy id == this validator's hash == payment credential of its address
    expect Script(own_hash) = own_address.payment_credential
    expect Some(continuing) =
      list.find(self.outputs, fn(output) { output.address == own_address })
    expect InlineDatum(raw) = continuing.datum
    expect _updated: IssuerRegistryDatum = raw
    assets.quantity_of(continuing.value, own_hash, registry_asset_name) == 1
  }

  else(_) {
    fail
  }
}
