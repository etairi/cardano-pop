//// On-chain check of `H = hash_to_curve_b256(input)` from prover-supplied hints (SPEC §2.2).
////
//// Plutus has BLAKE2b-256 but no BLAKE2b-512 and no Jubjub arithmetic, so the chain cannot run
//// the try-and-increment loop of zkbk `ddh::hash_to_curve` itself. It recomputes every digest
//// and checks the prover's field elements with integer arithmetic mod `q`, without inversions or
//// square roots:
////
//// * for each skipped counter `c`: `y_c² ≡ 1`, or `skips[c]² · (1 + d·y_c²) ≡ g·(y_c² − 1)`,
////   which proves `u_c = (y_c² − 1)/(1 + d·y_c²)` is a non-residue (no point with that `y`);
//// * for the chosen counter: `0 < x < q`, `x²·(1 + d·y²) ≡ y² − 1` (the point is on Jubjub)
////   and `(x > (q−1)/2) == greatest` (arkworks' choice of root);
//// * three doublings `(x, y) → (x2, y2) → (x4, y4) → (x8, y8)` (cofactor clearing), each a
////   cross-multiplied doubling formula with canonical outputs, and `(x8, y8) ≠ (0, 1)`.
////
//// Uniqueness: if the checks pass, `(x8, y8)` is exactly what the arkworks loop returns. A skip
//// cannot be faked (`g·u` is a non-residue whenever `u` is a non-zero square), the root is
//// pinned by `greatest`, and the doubling denominators `1 ± d·x²·y²` never vanish (`d` is a
//// non-square), so each doubling output is unique. The one arkworks skip a hint cannot express is
//// a small-order candidate with `y² ≠ 1` (3 of the `q` values of `y`, so about 3/q ≈ 2⁻²⁵³ per
//// counter): `verify` then fails, which costs liveness, never soundness.
////
//// The case `u = 0` (`y² = 1`): SPEC v1.1 §2.2 takes `x = 0` whatever `greatest` is, as arkworks
//// does; `[8](0, ±1)` is the identity, so the loop moves on. Here such a counter is always a skip
//// (`skip_ok` accepts any `s` when `y² ≡ 1`) and can never be the chosen one (`root_ok` requires
//// `x > 0`), which matches arkworks.
////
//// Both pins matter for one-person-one-vote: skipping a valid counter would reach an unrelated
//// point (a fresh nullifier), and the other root gives `−H`, for which the circuit's nullifier is
//// `x([K]·(−H)) = q − x([K]·H)`, a second valid nullifier (tests `neg_skip_valid_counter` and
//// `neg_other_root` in h2c.test.ak; `attack_skip_valid_counter_rejected` and
//// `attack_minus_h_rejected` in validators/pop_attest.test.ak, each with a simulated proof that
//// does verify for the attacker's public inputs).

use aiken/builtin
use aiken/collection/list
use aiken/primitive/bytearray
use pop/constants.{
  h2c_max_counter, h2c_prefix_0, h2c_prefix_1, jubjub_d, non_residue, q, q_half,
}
use pop/types.{H2CHint}

/// Checks `hint` for `input` and returns `H = (x8, y8) = hash_to_curve_b256(input)`; fails if
/// any check of SPEC §2.2 does not hold.
pub fn verify(input: ByteArray, hint: H2CHint) -> (Int, Int) {
  expect shape_ok(hint)
  let body = prefix(input)
  expect skips_ok(body, hint.skips, 0)
  let dig = digest(body, hint.counter)
  let y = y_of(dig)
  expect root_ok(y, greatest_of(dig), hint.x)
  expect cleared_ok(hint.x, y, hint)
  (hint.x8, hint.y8)
}

/// `0 ≤ counter ≤ 32` and `len(skips) = counter`.
pub fn shape_ok(hint: H2CHint) -> Bool {
  and {
    hint.counter >= 0,
    hint.counter <= h2c_max_counter,
    list.length(hint.skips) == hint.counter,
  }
}

/// `LE8(len(input)) ‖ input`, the counter-independent part of `pre`.
pub fn prefix(input: ByteArray) -> ByteArray {
  bytearray.concat(
    builtin.integer_to_bytearray(False, 8, bytearray.length(input)),
    input,
  )
}

/// The 64-byte digest of one counter, given `body = prefix(input)`:
/// `pre = body ‖ LE4(counter)`, `dig = B256(T_H2C ‖ 0x00 ‖ pre) ‖ B256(T_H2C ‖ 0x01 ‖ pre)`.
pub fn digest(body: ByteArray, counter: Int) -> ByteArray {
  let pre = bytearray.concat(
    body,
    builtin.integer_to_bytearray(False, 4, counter),
  )
  bytearray.concat(
    builtin.blake2b_256(bytearray.concat(h2c_prefix_0, pre)),
    builtin.blake2b_256(bytearray.concat(h2c_prefix_1, pre)),
  )
}

/// `y = int_le(dig[0..63]) mod q` (504 bits, negligible bias).
pub fn y_of(dig: ByteArray) -> Int {
  builtin.bytearray_to_integer(False, bytearray.take(dig, 63)) % q
}

/// `greatest = dig[63] & 1`.
pub fn greatest_of(dig: ByteArray) -> Bool {
  builtin.index_bytearray(dig, 63) % 2 == 1
}

/// Every counter `0 .. len(skips) − 1` (starting at `c`) is proven to yield no point.
pub fn skips_ok(body: ByteArray, skips: List<Int>, c: Int) -> Bool {
  when skips is {
    [] -> True
    [s, ..rest] -> and {
        skip_ok(y_of(digest(body, c)), s),
        skips_ok(body, rest, c + 1),
      }
  }
}

/// A counter with y-coordinate `y` yields no point, proven by `s`: `y² ≡ 1` (the candidate is
/// `(0, ±1)`, which `[8]` maps to the identity), or `s²·(1 + d·y²) ≡ g·(y² − 1)` (then
/// `g·u = s²`, so `u` is a non-residue since `g` is one).
pub fn skip_ok(y: Int, s: Int) -> Bool {
  let yy = y * y % q
  or {
    yy == 1,
    s * s % q * ( ( 1 + jubjub_d * yy ) % q ) % q == non_residue * ( yy - 1 ) % q,
  }
}

/// `(x, y)` is on Jubjub with `x` the root arkworks picks: `0 < x < q`,
/// `x²·(1 + d·y²) ≡ y² − 1` and `(x > (q−1)/2) == greatest`. `y` must be reduced.
pub fn root_ok(y: Int, greatest: Bool, x: Int) -> Bool {
  let yy = y * y % q
  and {
    0 < x,
    x < q,
    x * x % q * ( ( 1 + jubjub_d * yy ) % q ) % q == ( yy - 1 ) % q,
    x > q_half == greatest,
  }
}

/// `(hint.x8, hint.y8) = [8](x, y)` via the hint's intermediate doublings, and it is not the
/// identity `(0, 1)`. `(x, y)` must be a curve point.
pub fn cleared_ok(x: Int, y: Int, hint: H2CHint) -> Bool {
  and {
    doubled(x, y, hint.x2, hint.y2),
    doubled(hint.x2, hint.y2, hint.x4, hint.y4),
    doubled(hint.x4, hint.y4, hint.x8, hint.y8),
    hint.x8 != 0 || hint.y8 != 1,
  }
}

/// `(x2, y2) = [2](x, y)` for a Jubjub point `(x, y)`, with `0 ≤ x2, y2 < q`:
/// `x2·(a·x² + y²) ≡ 2·x·y` and `y2·(2 − a·x² − y²) ≡ y² − a·x²` with `a = −1`. Both
/// denominators equal `1 ± d·x²·y² ≠ 0` on the curve, so `(x2, y2)` is unique.
pub fn doubled(x: Int, y: Int, x2: Int, y2: Int) -> Bool {
  let xx = x * x % q
  let yy = y * y % q
  and {
    0 <= x2,
    x2 < q,
    0 <= y2,
    y2 < q,
    x2 * ( ( yy - xx ) % q ) % q == 2 * x * y % q,
    y2 * ( ( 2 + xx - yy ) % q ) % q == ( yy + xx ) % q,
  }
}
