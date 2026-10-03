//// Types and helpers shared by the PoP validators (scratch / syntax demo).

use aiken/builtin
use aiken/primitive/bytearray
use blsprobe/groth16.{Proof}

/// Asset name of the issuer-registry NFT.
pub const registry_asset_name: ByteArray = "issuer-registry"

/// Inline datum of the issuer-registry UTxO (read as a reference input).
pub type IssuerRegistryDatum {
  /// x-coordinate of the issuer's Jubjub public key (public input #0).
  issuer_pk_x: Int,
  /// PRF base point H(ipk) on Jubjub (public inputs #3, #4).
  prf_base_x: Int,
  prf_base_y: Int,
  /// Root of the revocation structure (not used by the toy circuit).
  revocation_root: ByteArray,
}

/// Redeemer of the withdraw-zero vote check.
pub type VoteRedeemer {
  /// Canonical bytes of the vote (e.g. the CIP-179 response payload). Scripts cannot read
  /// transaction metadata, so the vote must travel in the redeemer; the off-chain tally
  /// checks that the label-17 metadata matches it.
  payload: ByteArray,
  /// Context pseudonym / nullifier (public input #2).
  nullifier: Int,
  proof: Proof,
}

/// Statement digest = little-endian integer of the first 31 bytes of blake2b_256(payload)
/// (same convention as zkbk's `hash_statement`: hash, zero byte 31, read little-endian).
pub fn statement_digest(payload: ByteArray) -> Int {
  builtin.bytearray_to_integer(
    False,
    bytearray.take(builtin.blake2b_256(payload), 31),
  )
}
