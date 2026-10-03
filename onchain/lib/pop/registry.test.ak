//// Registry pure functions (SPEC v1.2 §6.1). Handler tests are in
//// validators/issuer_registry.test.ak.

use aiken/collection/list
use aiken/primitive/bytearray
use cardano/assets
use cardano/transaction.{OutputReference}
use pop/constants.{q, t_ipk}
use pop/fixtures
use pop/registry
use pop/testkit
use pop/types.{H2CHint, IssuerDatum}

test asset_names_match_reference() {
  list.all(
    fixtures.asset_name_vectors,
    fn(v) {
      let (tx_id, index, name) = v
      registry.asset_name(
        OutputReference { transaction_id: tx_id, output_index: index },
      ) == name
    },
  )
}

test asset_name_of_the_fixture_issuer() {
  registry.asset_name(
    OutputReference {
      transaction_id: fixtures.sim_seed_tx_id,
      output_index: fixtures.sim_seed_index,
    },
  ) == fixtures.sim_issuer
}

// `asset_name` returns 32 bytes or halts, so this `fail` test is `True` exactly on acceptance.
test asset_name_rejects_index_65536() fail {
  bytearray.length(registry.asset_name(testkit.out_ref(1, 65536))) == 32
}

test asset_name_is_32_bytes() {
  bytearray.length(registry.asset_name(testkit.out_ref(1, 65535))) == 32
}

// ----------------------------------------------------------------------------- H(ipk) and ipk

test ipk_input_matches_reference() {
  registry.ipk_input(fixtures.sim_issuer_datum.ipk_x) == fixtures.sim_ipk_input
}

test ipk_input_is_t_ipk_and_le32() {
  and {
    registry.ipk_input(1) == bytearray.concat(
      t_ipk,
      #"0100000000000000000000000000000000000000000000000000000000000000",
    ),
    registry.ipk_input(0x102) == bytearray.concat(
      t_ipk,
      #"0201000000000000000000000000000000000000000000000000000000000000",
    ),
    bytearray.length(registry.ipk_input(q - 1)) == 49,
  }
}

// `ipk_input` returns 49 bytes or halts, so this `fail` test is `True` exactly on acceptance.
test ipk_input_rejects_negative() fail {
  bytearray.length(registry.ipk_input(-1)) == 49
}

test prf_base_ok_baseline() {
  registry.prf_base_ok(fixtures.sim_issuer_datum, fixtures.sim_issuer_prf_hint)
}

test prf_base_ok_returns_false_for_another_point() {
  // the hint verifies, to H(ipk); the datum claims another base
  let d = fixtures.sim_issuer_datum
  let h = fixtures.sim_issuer_prf_hint
  and {
    !registry.prf_base_ok(IssuerDatum { ..d, prf_base_x: q - d.prf_base_x }, h),
    !registry.prf_base_ok(IssuerDatum { ..d, prf_base_y: q - d.prf_base_y }, h),
    !registry.prf_base_ok(IssuerDatum { ..d, prf_base_x: d.prf_base_x + q }, h),
  }
}

// A hint for another input halts `h2c.verify` (here the H(ctx) hint of a survey).
test prf_base_ok_halts_on_a_foreign_hint() fail {
  let h: H2CHint = fixtures.h2c_survey_index_0_counter_0.hint
  let d = fixtures.sim_issuer_datum
  registry.prf_base_ok(
    IssuerDatum { ..d, prf_base_x: h.x8, prf_base_y: h.y8 },
    h,
  )
}

test on_curve_accepts_curve_points() {
  let d = fixtures.sim_issuer_datum
  and {
    registry.on_curve(d.ipk_x, d.ipk_y),
    registry.on_curve(d.prf_base_x, d.prf_base_y),
    // the twin (x, −y) and the points of order 1 and 2 (Register then refuses small orders)
    registry.on_curve(d.ipk_x, q - d.ipk_y),
    registry.on_curve(0, 1),
    registry.on_curve(0, q - 1),
    list.all(fixtures.h2c_vectors, fn(v) { registry.on_curve(v.hx, v.hy) }),
  }
}

test on_curve_rejects_other_points() {
  let d = fixtures.sim_issuer_datum
  and {
    !registry.on_curve(d.ipk_x, d.ipk_y + 1),
    !registry.on_curve(d.ipk_x + 1, d.ipk_y),
    !registry.on_curve(0, 0),
    !registry.on_curve(1, 1),
    !registry.on_curve(
      fixtures.reg_neg_off_curve_ipk.ipk_x,
      fixtures.reg_neg_off_curve_ipk.ipk_y,
    ),
  }
}

// ----------------------------------------------------------------------------- small order (SPEC v1.2)

/// The 8 points of the 8-torsion (gen_fixtures.py checks `[8]·P = O` and each order) are on the
/// curve and of small order.
test not_small_order_rejects_the_8_torsion() {
  list.all(
    fixtures.reg_small_order_cases,
    fn(oc) {
      let c = oc.2nd
      registry.on_curve(c.ipk_x, c.ipk_y) && !registry.not_small_order(
        c.ipk_x,
        c.ipk_y,
      )
    },
  )
}

/// Each clause is needed: `x = 0` catches exactly the points of order 1 and 2, `y = 0` those of
/// order 4, and `x² + y² ≡ 0` those of order 8 (each torsion point fails exactly one clause).
test not_small_order_clauses_split_the_8_torsion_by_order() {
  list.all(
    fixtures.reg_small_order_cases,
    fn(oc) {
      let (order, c) = oc
      let x_zero = c.ipk_x == 0
      let y_zero = c.ipk_y == 0
      let sum_zero = ( c.ipk_x * c.ipk_x + c.ipk_y * c.ipk_y ) % q == 0
      if order <= 2 {
        x_zero && !y_zero && !sum_zero
      } else if order == 4 {
        !x_zero && y_zero && !sum_zero
      } else {
        order == 8 && !x_zero && !y_zero && sum_zero
      }
    },
  )
}

/// Curve points of large order pass: of prime order `ℓ` (issuer keys, `H(ipk)`, the `H(ctx)`
/// outputs of the vectors), the twin `(x, −y)` (order `2·ℓ`) and the mixed-order keys (orders
/// `4·ℓ`, `8·ℓ`). `not_small_order` is no subgroup check.
test not_small_order_accepts_points_of_large_order() {
  let d = fixtures.sim_issuer_datum
  let points = [
    (d.ipk_x, d.ipk_y),
    (d.prf_base_x, d.prf_base_y),
    (d.ipk_x, q - d.ipk_y),
    (fixtures.reg_ok_prime_order.ipk_x, fixtures.reg_ok_prime_order.ipk_y),
    (fixtures.reg_ok_twin.ipk_x, fixtures.reg_ok_twin.ipk_y),
    (fixtures.reg_ok_mixed_order4.ipk_x, fixtures.reg_ok_mixed_order4.ipk_y),
    (fixtures.reg_ok_mixed_order8.ipk_x, fixtures.reg_ok_mixed_order8.ipk_y),
    ..list.map(fixtures.h2c_vectors, fn(v) { (v.hx, v.hy) })
  ]
  list.all(
    points,
    fn(p) {
      registry.on_curve(p.1st, p.2nd) && registry.not_small_order(p.1st, p.2nd)
    },
  )
}

// ----------------------------------------------------------------------------- datum, NFT

test datum_ok_baseline() {
  registry.datum_ok(fixtures.sim_issuer_datum)
}

test datum_ok_rejects_each_field() {
  let d = fixtures.sim_issuer_datum
  list.all(
    [
      IssuerDatum { ..d, ipk_x: q },
      IssuerDatum { ..d, ipk_y: -1 },
      IssuerDatum { ..d, prf_base_x: d.prf_base_x + q },
      IssuerDatum { ..d, prf_base_y: q },
      IssuerDatum { ..d, revocation_root: q },
      IssuerDatum { ..d, revocation_root: -1 },
      IssuerDatum { ..d, admin: #"00" },
      IssuerDatum { ..d, admin: #"" },
    ],
    fn(bad) { !registry.datum_ok(bad) },
  )
}

test update_ok_allows_revocation_root_and_info() {
  let d = fixtures.sim_issuer_datum
  registry.update_ok(d, IssuerDatum { ..d, revocation_root: q - 1, info: "v2" })
}

test update_ok_rejects_immutable_changes() {
  let d = fixtures.sim_issuer_datum
  list.all(
    [
      IssuerDatum { ..d, ipk_x: 1 },
      IssuerDatum { ..d, ipk_y: 1 },
      IssuerDatum { ..d, prf_base_x: 1 },
      IssuerDatum { ..d, prf_base_y: 1 },
      IssuerDatum { ..d, admin: testkit.wallet_key },
      IssuerDatum { ..d, revocation_root: q },
      IssuerDatum { ..d, revocation_root: -1 },
    ],
    fn(new) { !registry.update_ok(d, new) },
  )
}

test only_nft() {
  let p = testkit.registry_hash
  and {
    registry.only_nft(assets.from_asset(p, "a", 1), p, "a"),
    registry.only_nft(
      assets.merge(assets.from_lovelace(5), assets.from_asset(p, "a", 1)),
      p,
      "a",
    ),
    !registry.only_nft(assets.from_asset(p, "a", 2), p, "a"),
    !registry.only_nft(assets.from_asset(p, "b", 1), p, "a"),
    !registry.only_nft(
      assets.merge(assets.from_asset(p, "a", 1), assets.from_asset(p, "b", 1)),
      p,
      "a",
    ),
    !registry.only_nft(assets.from_lovelace(5), p, "a"),
  }
}

test retire_ok_only_burns() {
  let p = testkit.registry_hash
  and {
    registry.retire_ok(p, assets.from_asset(p, "a", -1)),
    registry.retire_ok(
      p,
      assets.merge(assets.from_asset(p, "a", -1), assets.from_asset(p, "b", -1)),
    ),
    !registry.retire_ok(p, assets.from_asset(p, "a", 1)),
    !registry.retire_ok(
      p,
      assets.merge(assets.from_asset(p, "a", -1), assets.from_asset(p, "b", 1)),
    ),
  }
}
