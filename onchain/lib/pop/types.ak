//// On-chain data types of docs/SPEC.md v1.2 §6 (unchanged since v1.1). Field order and
//// constructor indices are normative: they fix the Plutus Data encoding every off-chain component
//// produces.
////
//// Curve points are compressed `ByteArray`s (ZCash/IETF format, arkworks
//// `serialize_compressed`): `G1Element`/`G2Element` have no Data encoding, so they cannot appear
//// in datums, redeemers or parameters and are decompressed explicitly where used.

use cardano/transaction.{OutputReference}

/// Inline datum of an issuer-registry UTxO (SPEC §6.1). Encoding:
/// `Constr 0 [ipk_x, ipk_y, prf_base_x, prf_base_y, revocation_root, admin, info]`.
pub type IssuerDatum {
  /// Issuer Schnorr/Jubjub public key `ipk` (affine coordinates; `ipk_x` is public input 0).
  /// Register checks that it is a point of Jubjub that is not of small order (SPEC v1.2 §6.1).
  ipk_x: Int,
  ipk_y: Int,
  /// `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk_x))` (public inputs 3, 4). Register verifies
  /// it from the redeemer's `prf_hint`, and Update keeps it, so every registry entry carries the
  /// true `H(ipk)` (SPEC §2.3, §6.1).
  prf_base_x: Int,
  prf_base_y: Int,
  /// Root of the issuer's revocation list (paper §5.4; SPEC §4), `0` until revocation exists.
  revocation_root: Int,
  /// Payment key hash (28 bytes) that must sign the registration, updates and the close.
  admin: ByteArray,
  /// Not interpreted on-chain. SPEC §3.1: the issuer's authorization of this entry, a zkbk
  /// Schnorr signature under `ipk` on `T_AUTH ‖ asset_name ‖ admin`, checked by tooling (§8).
  info: ByteArray,
}

/// Redeemer of the `issuer_registry` mint handler (SPEC §6.1).
pub type RegistryMint {
  /// `Constr 0 [seed, prf_hint]`: mint the NFT
  /// `B256(T_ASSET ‖ seed.transaction_id ‖ BE2(seed.output_index))`; `prf_hint` is the hint
  /// (SPEC §2.2) from which the datum's `prf_base = H(ipk)` is verified.
  Register { seed: OutputReference, prf_hint: H2CHint }
  /// `Constr 1 []`: burn only.
  Retire
}

/// Redeemer of the `issuer_registry` spend handler (SPEC §6.1).
pub type RegistrySpend {
  /// `Constr 0 []`: replace the datum, keeping the issuer keys and `admin`.
  Update
  /// `Constr 1 []`: burn the NFT.
  Close
}

/// Groth16 verifying key (SPEC §6.2), compressed points:
/// `Constr 0 [alpha (G1, 48 B), beta (G2, 96 B), gamma (G2), delta (G2), ic (List of G1)]`,
/// `len(ic)` = number of public inputs + 1 (9 for the attestation circuit).
pub type VerifyingKey {
  alpha: ByteArray,
  beta: ByteArray,
  gamma: ByteArray,
  delta: ByteArray,
  ic: List<ByteArray>,
}

/// Hints from which the chain checks `H = hash_to_curve_b256(input)` (SPEC §2.2):
/// `Constr 0 [counter, skips, x, x2, y2, x4, y4, x8, y8]` with `len(skips) = counter`. Used for
/// `H(ctx)` in every `Attestation` and for `H(ipk)` in the registry's `Register` redeemer.
/// `(x, y)` is the candidate point of the chosen counter (`y` is recomputed on-chain),
/// `(x2, y2) = [2](x, y)`, `(x4, y4) = [4](x, y)` and `H = (x8, y8) = [8](x, y)`.
pub type H2CHint {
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

/// One personhood attestation for the key `voter` in survey `(survey_tx_id, survey_index)`
/// (SPEC §5, §6.2). The `pop_attest` withdraw redeemer is a non-empty `List<Attestation>`.
pub type Attestation {
  /// CIP-179 `survey_ref` (SPEC §5.1).
  survey_tx_id: ByteArray,
  survey_index: Int,
  /// Asset name (32 bytes) of the issuer's registry NFT.
  issuer: ByteArray,
  /// `kh`: 28-byte payment key hash of the voting key; must sign the transaction.
  voter: ByteArray,
  /// Day number of the vote (public input 7).
  today: Int,
  /// `x([K]·H(ctx))` (public input 2).
  nullifier: Int,
  /// Hints for `H(ctx)` (public inputs 5, 6).
  h2c: H2CHint,
  /// Groth16 proof, compressed: A (G1), B (G2), C (G1).
  proof_a: ByteArray,
  proof_b: ByteArray,
  proof_c: ByteArray,
}
