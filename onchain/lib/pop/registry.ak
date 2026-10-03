//// Issuer-registry rules (SPEC v1.2 §6.1) as pure functions, used by
//// `validators/issuer_registry.ak`.
////
//// Invariant kept by these rules: every registry NFT sits alone (no other token of the policy)
//// in one output whose payment credential is the registry script, with no reference script and
//// an inline `IssuerDatum` whose integers are canonical, whose `ipk` is a point of Jubjub that is
//// not of small order, and whose `prf_base` is exactly
//// `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk_x))`: Register checks all of this
//// (`register_ok`), and Update keeps `ipk`, `prf_base` and `admin` (`update_ok`). The NFT is
//// unique because its asset name hashes the spent seed UTxO. So a reference input holding
//// `(registry_policy, name)` is the issuer entry for `name`, and its `H(ipk)` is the true one.
////
//// Why `prf_base` is checked here (SPEC §1.2, §9): the attestation circuit evaluates the
//// pseudonym `x([K]·B)` on the base `B = (prf_base_x, prf_base_y)` taken from this datum. With any
//// base other than the true `H(ipk)`, for example `−H(ipk)` or `[2]·H(ipk)` in a copycat entry
//// that lists an honest issuer's `ipk`, every holder of that issuer gets further valid
//// nullifiers per survey (`q − N` for `−H(ipk)`, a third one for `[2]·H(ipk)`).
////
//// Why `ipk` must not be of small order (SPEC v1.2 §6.1, §10): the circuit binds the issuer key
//// only through `ipk_x` (public input 0) and takes the key itself as a witness that it forces
//// into the prime-order subgroup, where `x = 0` is the identity. Under the identity anyone can
//// make zkbk Schnorr signatures, so an entry with `ipk_x = 0` (the identity or `(0, −1)`) would
//// let anyone forge credentials, and hence attestations, for any number of PRF keys. The other 6
//// points of small order admit no attestation (no subgroup point has their `x`), and no honest
//// key is one of them; Register refuses all 8 (`not_small_order`). Keys outside the prime-order
//// subgroup that are not of small order pass and are harmless (SPEC §6.1): with a torsion part of
//// order 4 or 8 no subgroup point has their `x`, so the circuit is unsatisfiable, and the twin
//// `(x, −y)` of an honest key has that key's `x`, hence its `H(ipk)` and its attestations.
////
//// "Alone" keeps a registry UTxO from holding two NFTs, which the spend handler could never
//// move again; "no reference script" keeps the admin from raising every voter's fee, because
//// Conway charges the reference-script fee for the scripts of reference inputs too
//// (cardano-ledger `txNonDistinctRefScriptsSize` sums over reference and spending inputs), and
//// every vote transaction references this UTxO.

use aiken/builtin
use aiken/collection/dict
use aiken/collection/list
use aiken/crypto.{VerificationKeyHash}
use aiken/primitive/bytearray
use cardano/address.{Script}
use cardano/assets.{AssetName, Assets, PolicyId}
use cardano/transaction.{InlineDatum, Output, OutputReference, Transaction}
use pop/constants.{jubjub_d, key_hash_length, q, t_asset, t_ipk}
use pop/h2c
use pop/types.{H2CHint, IssuerDatum}

/// Registry NFT asset name minted from `seed`:
/// `B256(T_ASSET ‖ seed.transaction_id ‖ BE2(seed.output_index))`. Fails if
/// `output_index ∉ [0, 65536)` (BE2 is undefined there).
pub fn asset_name(seed: OutputReference) -> AssetName {
  builtin.blake2b_256(
    bytearray.concat(
      t_asset,
      bytearray.concat(
        seed.transaction_id,
        builtin.integer_to_bytearray(True, 2, seed.output_index),
      ),
    ),
  )
}

/// `0 ≤ x < q`.
pub fn in_field(x: Int) -> Bool {
  0 <= x && x < q
}

/// Register-time datum checks: every integer in `[0, q)` and `len(admin) = 28`.
pub fn datum_ok(d: IssuerDatum) -> Bool {
  and {
    in_field(d.ipk_x),
    in_field(d.ipk_y),
    in_field(d.prf_base_x),
    in_field(d.prf_base_y),
    in_field(d.revocation_root),
    bytearray.length(d.admin) == key_hash_length,
  }
}

/// `(x, y)` is a point of Jubjub: `a·x² + y² ≡ 1 + d·x²·y² (mod q)` with `a = −1` (SPEC
/// preamble). Every point counts, including the 8 points of small order, which
/// `not_small_order` excludes at Register.
pub fn on_curve(x: Int, y: Int) -> Bool {
  let xx = x * x % q
  let yy = y * y % q
  ( yy - xx - 1 - jubjub_d * xx % q * yy ) % q == 0
}

/// `(x, y)` is not of small order (SPEC v1.2 §6.1): `x ≠ 0`, `y ≠ 0` and
/// `x² + y² ≢ 0 (mod q)`. For a point of Jubjub (`a = −1`) this holds exactly when
/// `[8]·(x, y) ≠ O`: `x = 0` gives the identity `(0, 1)` and `(0, −1)` of order 2, `y = 0` the
/// two points `(±√−1, 0)` of order 4, and `x² + y² = 0` the four points of order 8, whose
/// doubles have `y = 0`; no other point has `x = 0`, `y = 0` or `x² + y² = 0` (checked against
/// the 8-torsion in `scripts/h2c_ref.py selftest`). Call it on a curve point with coordinates in
/// `[0, q)` (`register_ok` checks `datum_ok` and `on_curve` first), so no operand is negative.
pub fn not_small_order(x: Int, y: Int) -> Bool {
  and {
    x != 0,
    y != 0,
    ( x * x + y * y ) % q != 0,
  }
}

/// `T_IPK ‖ LE32(ipk_x)`, the input of `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk_x))` (SPEC
/// §2.3). Fails unless `0 ≤ ipk_x < 2²⁵⁶` (`datum_ok` ensures `ipk_x < q` first).
pub fn ipk_input(ipk_x: Int) -> ByteArray {
  bytearray.concat(t_ipk, builtin.integer_to_bytearray(False, 32, ipk_x))
}

/// The datum's `prf_base` is `H(ipk)`: `prf_hint` verifies for `ipk_input(d.ipk_x)` (SPEC §2.2)
/// and its output is `(d.prf_base_x, d.prf_base_y)`. Returns `False` if the hint verifies to
/// another point; fails if the hint does not verify. `H(ipk)` depends on `ipk_x` only, as does
/// the circuit (SPEC §5.3 item 2 binds the issuer key through its x-coordinate).
pub fn prf_base_ok(d: IssuerDatum, prf_hint: H2CHint) -> Bool {
  h2c.verify(ipk_input(d.ipk_x), prf_hint) == (d.prf_base_x, d.prf_base_y)
}

/// Update-time datum checks: `ipk_x, ipk_y, prf_base_x, prf_base_y, admin` unchanged and the new
/// `revocation_root` in `[0, q)`; `info` may change.
pub fn update_ok(old: IssuerDatum, new: IssuerDatum) -> Bool {
  and {
    new.ipk_x == old.ipk_x,
    new.ipk_y == old.ipk_y,
    new.prf_base_x == old.prf_base_x,
    new.prf_base_y == old.prf_base_y,
    new.admin == old.admin,
    in_field(new.revocation_root),
  }
}

/// The inline `IssuerDatum` of the single output that carries the NFT `(policy_id, name)`, after
/// checking that this output pays to the script `policy_id`, holds no other token of the policy
/// and carries no reference script. Fails otherwise (also if no or several outputs carry the
/// NFT, or the datum does not decode).
pub fn nft_output_datum(
  outputs: List<Output>,
  policy_id: PolicyId,
  name: AssetName,
) -> IssuerDatum {
  expect [out] = list.filter(
    outputs,
    fn(o) { assets.quantity_of(o.value, policy_id, name) > 0 },
  )
  expect out.address.payment_credential == Script(policy_id)
  expect only_nft(out.value, policy_id, name)
  expect out.reference_script == None
  expect InlineDatum(raw) = out.datum
  expect datum: IssuerDatum = raw
  datum
}

/// The only tokens of `policy_id` in `value` are exactly one `name`.
pub fn only_nft(value: Assets, policy_id: PolicyId, name: AssetName) -> Bool {
  when dict.to_pairs(assets.tokens(value, policy_id)) is {
    [Pair(n, quantity)] -> n == name && quantity == 1
    _ -> False
  }
}

/// `Register { seed, prf_hint }` (SPEC v1.2 §6.1): `seed` is spent; exactly one token of
/// `policy_id` is minted, named `asset_name(seed)`; one output carries it (alone, without a
/// reference script; see `nft_output_datum`) at the script's payment credential with an inline
/// `IssuerDatum` that passes `datum_ok` and whose `admin` signs, whose `ipk` is on Jubjub
/// (`on_curve`) and not of small order (`not_small_order`), and whose `prf_base` is `H(ipk)`,
/// verified from `prf_hint` (`prf_base_ok`). The checks run in this order, so `not_small_order`
/// and `ipk_input` only see coordinates in `[0, q)`; a `prf_hint` that does not verify makes
/// this function fail.
pub fn register_ok(
  policy_id: PolicyId,
  seed: OutputReference,
  prf_hint: H2CHint,
  tx: Transaction,
) -> Bool {
  let name = asset_name(seed)
  expect list.any(tx.inputs, fn(input) { input.output_reference == seed })
  expect only_nft(tx.mint, policy_id, name)
  let datum = nft_output_datum(tx.outputs, policy_id, name)
  and {
    datum_ok(datum),
    signed_by(tx, datum.admin),
    on_curve(datum.ipk_x, datum.ipk_y),
    not_small_order(datum.ipk_x, datum.ipk_y),
    prf_base_ok(datum, prf_hint),
  }
}

/// `Retire` (SPEC §6.1): the transaction only burns tokens of `policy_id`.
pub fn retire_ok(policy_id: PolicyId, mint: Assets) -> Bool {
  dict.foldl(
    assets.tokens(mint, policy_id),
    True,
    fn(_name, quantity, ok) { ok && quantity < 0 },
  )
}

/// `key` is among the transaction's required signers.
pub fn signed_by(tx: Transaction, key: VerificationKeyHash) -> Bool {
  list.has(tx.extra_signatories, key)
}
