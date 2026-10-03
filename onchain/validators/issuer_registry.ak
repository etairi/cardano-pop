//// `issuer_registry` (SPEC v1.2 §6.1): the on-chain root of trust for personhood-credential
//// issuers. One UTxO per registry entry, at this script's address, holding the entry's NFT of
//// this policy and an inline `IssuerDatum`. Unparameterized: policy id = script hash = payment
//// credential of the registry address.
////
//// * mint `Register { seed, prf_hint }`: one-shot NFT `B256(T_ASSET ‖ seed)`, locked at the
////   script with a well-formed datum, signed by the datum's `admin`, whose `ipk` is a point of
////   Jubjub that is not of small order (SPEC v1.2) and whose `prf_base` is
////   `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk_x))`, checked from `prf_hint`
////   (`registry.register_ok`);
//// * mint `Retire`: burns only (each burn also spends the registry UTxO, so `Close` applies);
//// * spend `Update` / `Close` on a registry UTxO: signed by its `admin`; `Update` re-locks the
////   NFT with the issuer keys and `admin` unchanged, `Close` burns it;
//// * Register and Update keep the NFT alone in its output and without a reference script
////   (`registry.nft_output_datum`);
//// * spend of an output without a registry NFT: always allowed (junk is never locked);
//// * any other purpose fails.

use aiken/collection/dict
use cardano/address.{Script}
use cardano/assets.{PolicyId}
use cardano/transaction.{OutputReference, Transaction}
use pop/registry
use pop/types.{
  Close, IssuerDatum, Register, RegistryMint, RegistrySpend, Retire, Update,
}

validator issuer_registry {
  mint(redeemer: RegistryMint, policy_id: PolicyId, self: Transaction) {
    when redeemer is {
      Register { seed, prf_hint } ->
        registry.register_ok(policy_id, seed, prf_hint, self)
      Retire -> registry.retire_ok(policy_id, self.mint)
    }
  }

  spend(
    datum: Option<Data>,
    redeemer: RegistrySpend,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(own_input) = transaction.find_input(self.inputs, own_ref)
    // The spent output sits at this script, so its payment credential is our hash (= policy id).
    expect Script(own_hash) = own_input.output.address.payment_credential
    when dict.to_pairs(assets.tokens(own_input.output.value, own_hash)) is {
      // No registry NFT: junk sent to the registry address may always be spent.
      [] -> True
      [Pair(name, 1)] -> {
        expect Some(raw) = datum
        expect current: IssuerDatum = raw
        expect registry.signed_by(self, current.admin)
        when redeemer is {
          Update ->
            registry.update_ok(
              current,
              registry.nft_output_datum(self.outputs, own_hash, name),
            )
          Close -> assets.quantity_of(self.mint, own_hash, name) == -1
        }
      }
      // Several NFTs or a quantity other than 1: unreachable under the registry invariant.
      _ -> False
    }
  }

  else(_) {
    fail
  }
}
