//// The checks `pop_attest` runs for each `Attestation` (SPEC §5.1, §5.2, §6.2), as pure functions
//// so they can be tested without a proof: `prepare` runs every check except the pairing equation
//// and returns the Groth16 public-input vector; `verify_all` (the `withdraw` handler's body) adds
//// the pairing check for every entry of a redeemer, decompressing the verifying key once;
//// `verify` is `verify_all` for one entry.
////
//// Binding (paper [CGLMPS26] Fig. 3, `IssueVRC` in context `ctx`): the statement digest binds the
//// proof to `(survey_ref, kh)`; `H(ctx)` is derived from `survey_ref` here, never taken from the
//// prover; `ipk` and `H(ipk)` come from the registry datum, never from the redeemer (a
//// prover-chosen PRF base would yield unlimited nullifiers).

use aiken/builtin
use aiken/collection/list
use aiken/interval.{Finite, Interval}
use aiken/primitive/bytearray
use cardano/assets.{PolicyId}
use cardano/transaction.{InlineDatum, Input, Transaction}
use pop/constants.{
  asset_name_length, day_ms, g1_length, g2_length, key_hash_length,
  survey_index_limit, t_ctx, t_stmt, today_limit, tx_id_length,
}
use pop/groth16
use pop/h2c
use pop/registry.{in_field}
use pop/types.{Attestation, IssuerDatum, VerifyingKey}

/// `BE2(survey_index)`; fails outside `[0, 65536)`.
pub fn be2(n: Int) -> ByteArray {
  builtin.integer_to_bytearray(True, 2, n)
}

/// `ctx_bytes = T_CTX ‖ survey_tx_id ‖ BE2(survey_index)`; `H(ctx) = hash_to_curve_b256(ctx_bytes)`
/// (SPEC §5.1).
pub fn ctx_bytes(survey_tx_id: ByteArray, survey_index: Int) -> ByteArray {
  bytearray.concat(t_ctx, bytearray.concat(survey_tx_id, be2(survey_index)))
}

/// `statement = int_le(B256(T_STMT ‖ survey_tx_id ‖ BE2(survey_index) ‖ kh)[0..31])`, a 248-bit
/// integer (SPEC §5.1). The circuit checks the holder's Schnorr signature on `LE32(statement)`.
pub fn statement(
  survey_tx_id: ByteArray,
  survey_index: Int,
  voter: ByteArray,
) -> Int {
  let digest = builtin.blake2b_256(
    bytearray.concat(
      t_stmt,
      bytearray.concat(survey_tx_id, bytearray.concat(be2(survey_index), voter)),
    ),
  )
  builtin.bytearray_to_integer(False, bytearray.take(digest, 31))
}

/// Field lengths and ranges of SPEC §6.2 item 2 for the redeemer part: byte lengths as declared,
/// `0 ≤ survey_index < 65536`, `0 ≤ nullifier < q`, `0 ≤ today < 2³²`.
pub fn well_formed(att: Attestation) -> Bool {
  and {
    bytearray.length(att.survey_tx_id) == tx_id_length,
    bytearray.length(att.issuer) == asset_name_length,
    bytearray.length(att.voter) == key_hash_length,
    bytearray.length(att.proof_a) == g1_length,
    bytearray.length(att.proof_b) == g2_length,
    bytearray.length(att.proof_c) == g1_length,
    0 <= att.survey_index,
    att.survey_index < survey_index_limit,
    in_field(att.nullifier),
    0 <= att.today,
    att.today < today_limit,
  }
}

/// SPEC §6.2 item 4: both bounds finite, `lower ≥ today·D`, and `upper ≤ (today+1)·D` for an
/// exclusive upper bound or `upper < (today+1)·D` for an inclusive one. Conway translates
/// `invalid_before` to an inclusive lower bound and `invalid_hereafter` to an exclusive upper
/// bound, so a transaction valid within day `today` has `today·D ≤ lower` and
/// `upper ≤ (today+1)·D`. The lower bound is compared as written whatever its flag (an exclusive
/// lower bound is only stricter).
pub fn within_day(range: Interval, today: Int) -> Bool {
  let start = today * day_ms
  let end = start + day_ms
  when range.lower_bound.bound_type is {
    Finite(lower) ->
      when range.upper_bound.bound_type is {
        Finite(upper) -> and {
            lower >= start,
            if range.upper_bound.is_inclusive {
              upper < end
            } else {
              upper <= end
            },
          }
        _ -> False
      }
    _ -> False
  }
}

/// SPEC §6.2 item 1: the inline `IssuerDatum` of the reference input holding the registry NFT
/// `(registry_policy, issuer)`. Fails if there is none or its datum is not an inline
/// `IssuerDatum`.
pub fn find_issuer(
  reference_inputs: List<Input>,
  registry_policy: PolicyId,
  issuer: ByteArray,
) -> IssuerDatum {
  expect Some(input) = list.find(
    reference_inputs,
    fn(i) { assets.quantity_of(i.output.value, registry_policy, issuer) > 0 },
  )
  expect InlineDatum(raw) = input.output.datum
  expect datum: IssuerDatum = raw
  datum
}

/// SPEC §6.2 item 2, datum part: the datum integers are in `[0, q)` (the registry enforces this
/// too; re-checked because public inputs must be canonical, SPEC §2.3).
pub fn datum_in_field(d: IssuerDatum) -> Bool {
  and {
    in_field(d.ipk_x),
    in_field(d.ipk_y),
    in_field(d.prf_base_x),
    in_field(d.prf_base_y),
    in_field(d.revocation_root),
  }
}

/// The Groth16 public inputs in allocation order (SPEC §5.2):
/// `[ipk.x, statement, nullifier, H(ipk).x, H(ipk).y, H(ctx).x, H(ctx).y, today]`.
pub fn public_inputs(
  issuer: IssuerDatum,
  statement: Int,
  nullifier: Int,
  h_ctx: (Int, Int),
  today: Int,
) -> List<Int> {
  let (h_ctx_x, h_ctx_y) = h_ctx
  [
    issuer.ipk_x,
    statement,
    nullifier,
    issuer.prf_base_x,
    issuer.prf_base_y,
    h_ctx_x,
    h_ctx_y,
    today,
  ]
}

/// Every check of SPEC §6.2 for `att` except the pairing equation (items 1–5): well-formed
/// fields, `voter` signs, the validity interval lies within day `today`, the issuer entry exists
/// with in-range integers, and `H(ctx)` verifies from the hints. Returns the public inputs
/// (§5.2) or fails.
pub fn prepare(
  registry_policy: PolicyId,
  att: Attestation,
  tx: Transaction,
) -> List<Int> {
  expect well_formed(att)
  expect list.has(tx.extra_signatories, att.voter)
  expect within_day(tx.validity_range, att.today)
  let issuer = find_issuer(tx.reference_inputs, registry_policy, att.issuer)
  expect datum_in_field(issuer)
  let h_ctx = h2c.verify(ctx_bytes(att.survey_tx_id, att.survey_index), att.h2c)
  public_inputs(
    issuer,
    statement(att.survey_tx_id, att.survey_index, att.voter),
    att.nullifier,
    h_ctx,
    att.today,
  )
}

/// SPEC §6.2 items 1–6 for one attestation: `verify_all` with the single entry `att`.
pub fn verify(
  registry_policy: PolicyId,
  vk: VerifyingKey,
  att: Attestation,
  tx: Transaction,
) -> Bool {
  verify_all(registry_policy, vk, [att], tx)
}

/// SPEC §6.2 items 1–6 for every entry of `atts` (`True` for `[]`; the handler requires a
/// non-empty list): `prepare`, then the Groth16 check under `vk`. Fails unless `vk.ic` has the 9
/// points of the 8-input attestation circuit (SPEC §6.2), or if a point does not decompress.
///
/// `α, β, γ, δ, ic₀ … ic₈` are decompressed and `e(α, β)` is computed once per call instead of
/// once per entry, which saves about 1.0×10⁹ CPU per further entry (COSTS.md §1, §5).
pub fn verify_all(
  registry_policy: PolicyId,
  vk: VerifyingKey,
  atts: List<Attestation>,
  tx: Transaction,
) -> Bool {
  expect [ic0, ic1, ic2, ic3, ic4, ic5, ic6, ic7, ic8] = vk.ic
  verify_each(
    registry_policy,
    tx,
    atts,
    groth16.alpha_beta(vk),
    builtin.bls12_381_g2_uncompress(vk.gamma),
    builtin.bls12_381_g2_uncompress(vk.delta),
    builtin.bls12_381_g1_uncompress(ic0),
    builtin.bls12_381_g1_uncompress(ic1),
    builtin.bls12_381_g1_uncompress(ic2),
    builtin.bls12_381_g1_uncompress(ic3),
    builtin.bls12_381_g1_uncompress(ic4),
    builtin.bls12_381_g1_uncompress(ic5),
    builtin.bls12_381_g1_uncompress(ic6),
    builtin.bls12_381_g1_uncompress(ic7),
    builtin.bls12_381_g1_uncompress(ic8),
  )
}

/// The per-entry loop of `verify_all`. The decompressed key travels as parameters of this
/// recursive function, so it is computed once by construction (a function's arguments are
/// evaluated once, before the call). Measured alternatives (COSTS.md §5,
/// measurements/verify_all_variants.txt): `let`-bound points captured by a `list.all` closure
/// cost exactly the same with Aiken v1.1.24, but whether a `let` stays outside a closure is an
/// optimizer decision; keeping the IC points in a `List<G1Element>` costs about 0.43×10⁹ CPU more
/// per entry (the list is Data-encoded, so the points are recompressed and decompressed again).
fn verify_each(
  registry_policy: PolicyId,
  tx: Transaction,
  atts: List<Attestation>,
  alpha_beta: MillerLoopResult,
  gamma: G2Element,
  delta: G2Element,
  ic0: G1Element,
  ic1: G1Element,
  ic2: G1Element,
  ic3: G1Element,
  ic4: G1Element,
  ic5: G1Element,
  ic6: G1Element,
  ic7: G1Element,
  ic8: G1Element,
) -> Bool {
  when atts is {
    [] -> True
    [att, ..rest] -> and {
        groth16.pairing_ok(
          alpha_beta,
          gamma,
          delta,
          groth16.vk_x_8(
            ic0,
            ic1,
            ic2,
            ic3,
            ic4,
            ic5,
            ic6,
            ic7,
            ic8,
            prepare(registry_policy, att, tx),
          ),
          att.proof_a,
          att.proof_b,
          att.proof_c,
        ),
        verify_each(
          registry_policy,
          tx,
          rest,
          alpha_beta,
          gamma,
          delta,
          ic0,
          ic1,
          ic2,
          ic3,
          ic4,
          ic5,
          ic6,
          ic7,
          ic8,
        ),
      }
  }
}
