//! `hash_to_curve_b256` and its on-chain verification from hints (SPEC §2.2).
//!
//! `hash_to_curve_b256` is zkbk's `ddh::hash_to_curve` (try-and-increment onto Jubjub's
//! prime-order subgroup, `fp-snark/src/prf/ddh/mod.rs`) with the 64-byte BLAKE2b-512 digest
//! replaced by two BLAKE2b-256 calls, because Plutus has `blake2b_256` but no BLAKE2b-512. It
//! gives both PRF bases: `H(ctx)` (SPEC §5.1) and, since SPEC v1.1, `H(ipk)` (SPEC §2.3):
//!
//! ```text
//! for counter = 0, 1, 2, …:
//!     pre = LE8(len(input)) ‖ input ‖ LE4(counter)
//!     dig = B256(T_H2C ‖ 0x00 ‖ pre) ‖ B256(T_H2C ‖ 0x01 ‖ pre)
//!     y = int_le(dig[0..63]) mod q;  greatest = dig[63] & 1
//!     u = (y² − 1)·(1 + d·y²)⁻¹                          -- = x²
//!     if u is a square:
//!         x = the root r of u with (r > (q−1)/2) == greatest   -- arkworks get_point_from_y_unchecked
//!         P = [8]·(x, y)                                       -- clear_cofactor
//!         if P ≠ (0, 1): return P
//! ```
//!
//! Plutus has no Jubjub arithmetic either, so the on-chain verifier ([`verify_hint`], which this
//! module defines as the reference for the Aiken implementation) does not search: the prover
//! supplies an [`H2CHint`] with the chosen counter, a non-residuosity witness for every skipped
//! counter, the root `x` and the three doublings, and the verifier checks them with integer
//! arithmetic modulo `q` only.
//!
//! Soundness of the hint check (why the verified output equals `hash_to_curve_b256(input)`):
//! * a skipped counter `c` is accepted only if `y_c² ≡ 1` (then `u_c = 0`, `x = 0` and
//!   `[8]·(0, ±1) = (0, 1)`, which the honest algorithm also skips), or if
//!   `s² · (1 + d·y_c²) ≡ g · (y_c² − 1)`, i.e. `g·u_c = s²`; with `g = 7` a non-residue this
//!   proves `u_c` is a non-residue, so the honest algorithm finds no point at `c`. Hence the
//!   prover cannot skip a counter the honest algorithm would use;
//! * at the chosen counter, `x² · (1 + d·y²) ≡ y² − 1` puts `(x, y)` on the curve, `0 < x < q`
//!   and the sign condition pin `x` to arkworks' choice, and the doubling equations (whose
//!   denominators `1 + d·X²·Y²` and `1 − d·X²·Y²` never vanish because `d` and `−1/d` are
//!   non-residues) determine `(x2, y2), (x4, y4), (x8, y8)` uniquely in `[0, q)`.
//!
//! Liveness limits (documented, negligible): hints with `counter > 32` are rejected
//! (`Pr ≈ 2⁻³³` per context: for a uniformly random `y` an attempt succeeds with probability
//! exactly `(4ℓ − 4)/q = 1/2 − 2⁻¹³⁰·⁸`, and counters `0..=32` are 33 attempts; this treats the
//! BLAKE2b digests as a random oracle), and a counter whose point is a non-identity torsion point with
//! `y² ≠ 1` (the order-4 points have `y = 0`, the order-8 points `y = ±y₈` for one fixed `y₈`: 3
//! values of `y`, so probability about `3/q` per counter) is skipped by the honest algorithm but cannot
//! be proven skipped; [`hash_to_curve_b256_with_hint`] reports both as errors.

use ark_ec::twisted_edwards::TECurveConfig;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::EdwardsConfig;
use ark_ff::{Field, PrimeField};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use serde::{Deserialize, Serialize};

use crate::consts::{jubjub_d, q, q_half, H2C_NON_RESIDUE, MAX_H2C_COUNTER, T_H2C};
use crate::encoding::{blake2b_256, fq_to_biguint};
use crate::{Fq, JubjubAffine, PopError, Result};

/// Hints for the on-chain verification of `hash_to_curve_b256` (SPEC §2.2 `H2CHint`; Plutus
/// encoding in [`crate::plutus`]). Hints built by [`hash_to_curve_b256_with_hint`] and hints
/// decoded from Plutus Data have every integer in `[0, q)` (the decoder reduces `skips` modulo
/// `q`; the other fields are taken as they are and range-checked by [`verify_hint`]). JSON form:
/// `{"counter": n, "skips": ["<BE32 hex>", …], "x": "<BE32 hex>", "x2", "y2", "x4", "y4", "x8",
/// "y8"}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct H2CHint {
    /// The counter at which the point was found.
    pub counter: u32,
    /// One witness per skipped counter `c < counter`: a square root of `g·u_c` when `u_c` is a
    /// non-residue, `0` when `y_c² ≡ 1`. This implementation outputs the smaller of the two roots
    /// (the verifier accepts either, and any integer with the same square modulo `q`; see
    /// [`skip_ok`]).
    #[serde(with = "crate::encoding::serde_be32_vec")]
    pub skips: Vec<BigUint>,
    /// The root `x` with the sign selected by `greatest`.
    #[serde(with = "crate::encoding::serde_be32")]
    pub x: BigUint,
    /// `[2]·(x, y)`.
    #[serde(with = "crate::encoding::serde_be32")]
    pub x2: BigUint,
    #[serde(with = "crate::encoding::serde_be32")]
    pub y2: BigUint,
    /// `[4]·(x, y)`.
    #[serde(with = "crate::encoding::serde_be32")]
    pub x4: BigUint,
    #[serde(with = "crate::encoding::serde_be32")]
    pub y4: BigUint,
    /// `[8]·(x, y)`: the output point `H`.
    #[serde(with = "crate::encoding::serde_be32")]
    pub x8: BigUint,
    #[serde(with = "crate::encoding::serde_be32")]
    pub y8: BigUint,
}

/// The 64-byte digest of attempt `counter`: `B256(T_H2C ‖ 0x00 ‖ pre) ‖ B256(T_H2C ‖ 0x01 ‖ pre)`
/// with `pre = LE8(len(input)) ‖ input ‖ LE4(counter)`.
pub fn digest64(input: &[u8], counter: u32) -> [u8; 64] {
    let len = (input.len() as u64).to_le_bytes();
    let ctr = counter.to_le_bytes();
    let h0 = blake2b_256(&[T_H2C, &[0x00], &len, input, &ctr]);
    let h1 = blake2b_256(&[T_H2C, &[0x01], &len, input, &ctr]);
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&h0);
    out[32..].copy_from_slice(&h1);
    out
}

/// `(y, greatest)` of attempt `counter` as integers: `y = int_le(dig[0..63]) mod q`,
/// `greatest = dig[63] & 1 == 1`. This is the on-chain computation.
pub fn attempt_y_int(input: &[u8], counter: u32) -> (BigUint, bool) {
    let dig = digest64(input, counter);
    (BigUint::from_bytes_le(&dig[..63]) % q(), dig[63] & 1 == 1)
}

/// `(y, greatest)` of attempt `counter` as a field element (arkworks `from_le_bytes_mod_order`,
/// exactly as zkbk's `hash_to_curve`).
fn attempt_y(input: &[u8], counter: u32) -> (Fq, bool) {
    let dig = digest64(input, counter);
    (Fq::from_le_bytes_mod_order(&dig[..63]), dig[63] & 1 == 1)
}

/// `hash_to_curve_b256(input)` (SPEC §2.2): a point of Jubjub's prime-order subgroup, never the
/// identity. Not constant time: for public inputs only (survey contexts).
pub fn hash_to_curve_b256(input: &[u8]) -> JubjubAffine {
    for counter in 0u32.. {
        let (y, greatest) = attempt_y(input, counter);
        if let Some(point) = JubjubAffine::get_point_from_y_unchecked(y, greatest) {
            let point = point.clear_cofactor();
            if !point.is_zero() {
                return point;
            }
        }
    }
    unreachable!("hash_to_curve_b256: no point found for 2^32 counters")
}

/// Doubling on Jubjub via the group law (used to fill the hint).
fn double(p: &JubjubAffine) -> JubjubAffine {
    (p.into_group() + p.into_group()).into_affine()
}

/// `u = (y² − 1)·(1 + d·y²)⁻¹` (the value of `x²` for this `y`).
fn u_of(y: &Fq) -> Fq {
    let y2 = y.square();
    (y2 - Fq::ONE) * (Fq::ONE + EdwardsConfig::COEFF_D * y2).inverse().expect("1 + d·y² ≠ 0 since -1/d is a non-residue")
}

/// The smaller (as an integer) of the two square roots of `v` (`v` must be a square).
fn smaller_root(v: &Fq) -> Fq {
    let r = v.sqrt().expect("caller checked that v is a square");
    if fq_to_biguint(&r) <= *q_half() {
        r
    } else {
        -r
    }
}

/// `hash_to_curve_b256(input)` together with the hint the on-chain verifier needs.
///
/// Errors if the honest search ends at a counter `> 32` (the on-chain limit) or skips a counter
/// that the hint format cannot prove skipped (a non-identity torsion point with `y² ≠ 1`); both
/// have negligible probability (see the module documentation).
pub fn hash_to_curve_b256_with_hint(input: &[u8]) -> Result<(JubjubAffine, H2CHint)> {
    let g = Fq::from(H2C_NON_RESIDUE);
    let mut skips = Vec::new();
    for counter in 0u32.. {
        if counter > MAX_H2C_COUNTER {
            return Err(PopError::Invalid(format!("hash_to_curve_b256: counter exceeds the on-chain limit {MAX_H2C_COUNTER}")));
        }
        let (y, greatest) = attempt_y(input, counter);
        let u = u_of(&y);
        match JubjubAffine::get_point_from_y_unchecked(y, greatest) {
            Some(p) => {
                // u is a square (possibly 0)
                let p2 = double(&p);
                let p4 = double(&p2);
                let p8 = double(&p4);
                debug_assert_eq!(p8, p.clear_cofactor());
                if !p8.is_zero() {
                    let hint = H2CHint {
                        counter,
                        skips,
                        x: fq_to_biguint(&p.x),
                        x2: fq_to_biguint(&p2.x),
                        y2: fq_to_biguint(&p2.y),
                        x4: fq_to_biguint(&p4.x),
                        y4: fq_to_biguint(&p4.y),
                        x8: fq_to_biguint(&p8.x),
                        y8: fq_to_biguint(&p8.y),
                    };
                    return Ok((p8, hint));
                }
                // [8]·(x, y) is the identity: skipped by the honest algorithm
                if y.square() == Fq::ONE {
                    skips.push(BigUint::zero());
                } else {
                    return Err(PopError::Invalid(format!(
                        "hash_to_curve_b256: counter {counter} hits a small-order point that the hint cannot prove skipped"
                    )));
                }
            }
            None => {
                // u is a non-residue, so g·u is a residue: s² = g·u
                skips.push(fq_to_biguint(&smaller_root(&(g * u))));
            }
        }
    }
    unreachable!()
}

fn modq(v: BigUint) -> BigUint {
    v % q()
}

/// `(a − b) mod q` for `a, b` in `[0, q)`.
fn subq(a: &BigUint, b: &BigUint) -> BigUint {
    modq(a + q() - b)
}

/// The on-chain verification of an [`H2CHint`] (SPEC §2.2), with integer arithmetic only.
/// Returns `H = (x8, y8)` if every check passes, `None` otherwise.
///
/// This is the reference for the Aiken implementation, which `pop_attest` runs for `H(ctx)` and
/// `issuer_registry` for `H(ipk)` at `Register`; it performs exactly:
/// 1. `counter ≤ 32` and `len(skips) = counter`;
/// 2. for every `c < counter`: recompute `y_c` and require [`skip_ok`]`(y_c, skips[c])`;
/// 3. at `counter`: recompute `(y, greatest)`, require `0 < x < q`,
///    `x² · (1 + d·y²) ≡ y² − 1` and `(x > (q−1)/2) == greatest`;
/// 4. three doublings `(X, Y) → (X', Y')`, each with `0 ≤ X', Y' < q`,
///    `X'·(a·X² + Y²) ≡ 2·X·Y` and `Y'·(2 − a·X² − Y²) ≡ Y² − a·X²` (`a = −1`);
/// 5. `(x8, y8) ≠ (0, 1)`.
pub fn verify_hint(input: &[u8], hint: &H2CHint) -> Option<(BigUint, BigUint)> {
    // 1.
    if hint.counter > MAX_H2C_COUNTER || hint.skips.len() != hint.counter as usize {
        return None;
    }
    // 2. skipped counters
    for c in 0..hint.counter {
        let (yc, _) = attempt_y_int(input, c);
        if !skip_ok(&yc, &hint.skips[c as usize]) {
            return None;
        }
    }
    // 3.–5. the chosen counter
    let (y, greatest) = attempt_y_int(input, hint.counter);
    verify_chosen_counter(&y, greatest, hint)
}

/// Step 2 of [`verify_hint`] for one skipped counter, as the on-chain `h2c.skip_ok`: the
/// candidate with y-coordinate `y` yields no point, proven by the witness `s`. Accepts iff
///
/// * `y² ≡ 1` (then `u = 0`, the candidate is `(0, ±1)` and `[8]·(0, ±1) = (0, 1)`, which the
///   honest algorithm skips too; `s` is ignored), or
/// * `s² · (1 + d·y²) ≡ g · (y² − 1)`, i.e. `g·u = s²`: with `g` a non-residue this proves that
///   `u` is a non-residue, so no point has this `y`.
///
/// `s` is not range-checked (SPEC §2.2 sets no range for it): only `s² mod q` matters, so `s`,
/// `q − s` and `s + k·q` are equally accepted, and so is a negative `−s` on-chain (the Plutus
/// decoder in [`crate::plutus`] reduces such witnesses into `[0, q)`).
pub fn skip_ok(y: &BigUint, s: &BigUint) -> bool {
    let one = BigUint::one();
    let yy = modq(y * y);
    if yy == one {
        return true;
    }
    let lhs = modq(modq(s * s) * modq(&one + jubjub_d() * &yy));
    let rhs = modq(BigUint::from(H2C_NON_RESIDUE) * subq(&yy, &one));
    lhs == rhs
}

/// Steps 3–5 of [`verify_hint`] for the recomputed `(y, greatest)` of the chosen counter.
fn verify_chosen_counter(y: &BigUint, greatest: bool, hint: &H2CHint) -> Option<(BigUint, BigUint)> {
    let q = q();
    let d = jubjub_d();
    let one = BigUint::one();
    let two = BigUint::from(2u32);
    let y = y.clone();
    // 3.
    let x = &hint.x;
    if x.is_zero() || x >= q {
        return None;
    }
    let y2 = modq(&y * &y);
    if modq(modq(x * x) * modq(&one + d * &y2)) != subq(&y2, &one) {
        return None;
    }
    if (x > q_half()) != greatest {
        return None;
    }
    // 4. doublings, a = −1: a·X² + Y² = Y² − X²; 2 − a·X² − Y² = 2 + X² − Y²; Y² − a·X² = Y² + X²
    let steps = [(&hint.x2, &hint.y2), (&hint.x4, &hint.y4), (&hint.x8, &hint.y8)];
    let (mut cx, mut cy) = (x.clone(), y);
    for (nx, ny) in steps {
        if nx >= q || ny >= q {
            return None;
        }
        let xx = modq(&cx * &cx);
        let yy = modq(&cy * &cy);
        let den_x = subq(&yy, &xx); // a·X² + Y²
        let num_x = modq(&two * &cx * &cy); // 2·X·Y
        let den_y = subq(&modq(&two + &xx), &yy); // 2 − a·X² − Y²
        let num_y = modq(&yy + &xx); // Y² − a·X²
        if modq(nx * &den_x) != num_x || modq(ny * &den_y) != num_y {
            return None;
        }
        cx = nx.clone();
        cy = ny.clone();
    }
    // 5.
    if cx.is_zero() && cy == one {
        return None;
    }
    Some((cx, cy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::fq_from_biguint;
    use ark_ff::AdditiveGroup;

    fn inputs() -> Vec<Vec<u8>> {
        let mut v = vec![vec![], b"a".to_vec(), vec![0u8; 32], vec![0u8; 33], b"CIP179-POP/ctx/survey/v1".to_vec()];
        v.extend((0u32..300).map(|i| i.to_le_bytes().to_vec()));
        v
    }

    /// The point equals arkworks' `get_point_from_y_unchecked(y, greatest).clear_cofactor()` for
    /// the `y`/`greatest` of the chosen counter, with the same loop structure as zkbk's
    /// `ddh::hash_to_curve` (only the digest differs).
    #[test]
    fn matches_arkworks_decompression_and_cofactor_clearing() {
        for input in inputs() {
            let (p, hint) = hash_to_curve_b256_with_hint(&input).unwrap();
            assert_eq!(p, hash_to_curve_b256(&input));
            // re-derive the zkbk way, attempt by attempt
            let mut expected = None;
            for c in 0..=hint.counter {
                let dig = digest64(&input, c);
                let y = Fq::from_le_bytes_mod_order(&dig[..63]);
                let greatest = dig[63] & 1 == 1;
                let candidate = JubjubAffine::get_point_from_y_unchecked(y, greatest).map(|q| q.clear_cofactor()).filter(|q| !q.is_zero());
                if c < hint.counter {
                    assert!(candidate.is_none(), "counter {c} should have been skipped");
                } else {
                    expected = candidate;
                }
            }
            assert_eq!(Some(p), expected);
            // the hint's x is the pre-cofactor-clearing x-coordinate
            let (y, greatest) = attempt_y(&input, hint.counter);
            let pre = JubjubAffine::get_point_from_y_unchecked(y, greatest).unwrap();
            assert_eq!(fq_to_biguint(&pre.x), hint.x);
            assert_eq!((fq_to_biguint(&p.x), fq_to_biguint(&p.y)), (hint.x8.clone(), hint.y8.clone()));
        }
    }

    #[test]
    fn output_is_in_the_prime_order_subgroup() {
        let mut seen = std::collections::HashSet::new();
        for input in inputs() {
            let p = hash_to_curve_b256(&input);
            assert!(p.is_on_curve());
            assert!(p.is_in_correct_subgroup_assuming_on_curve());
            assert!(!p.is_zero());
            assert!(seen.insert(p), "distinct inputs gave the same point");
        }
    }

    #[test]
    fn honest_hints_verify() {
        for input in inputs() {
            let (p, hint) = hash_to_curve_b256_with_hint(&input).unwrap();
            let (x, y) = verify_hint(&input, &hint).expect("honest hint");
            assert_eq!(fq_from_biguint(&x).unwrap(), p.x);
            assert_eq!(fq_from_biguint(&y).unwrap(), p.y);
            // the hint does not verify for another input
            let mut other = input.clone();
            other.push(0);
            assert!(verify_hint(&other, &hint).is_none() || hash_to_curve_b256(&other) == p);
        }
    }

    /// Finds inputs whose hint has at least `min_counter` skips.
    fn input_with_counter(min_counter: u32) -> (Vec<u8>, H2CHint) {
        (0u32..)
            .map(|i| b"skips".iter().copied().chain(i.to_le_bytes()).collect::<Vec<u8>>())
            .map(|inp| {
                let (_, h) = hash_to_curve_b256_with_hint(&inp).unwrap();
                (inp, h)
            })
            .find(|(_, h)| h.counter >= min_counter)
            .unwrap()
    }

    #[test]
    fn tampered_hints_fail() {
        let (input, hint) = input_with_counter(2);
        assert!(verify_hint(&input, &hint).is_some());

        // skipping a valid counter: claim the point of the next counter that has one
        {
            let (_, h0) = hash_to_curve_b256_with_hint(&input).unwrap();
            // find c > counter with a point and build the would-be hint for it
            let mut c = h0.counter + 1;
            let forged = loop {
                let (y, greatest) = attempt_y(&input, c);
                if let Some(p) = JubjubAffine::get_point_from_y_unchecked(y, greatest) {
                    let (p2, p4) = (double(&p), double(&double(&p)));
                    let p8 = double(&p4);
                    if !p8.is_zero() {
                        // skips: honest ones, plus a fake witness for the valid counter h0.counter
                        let mut skips = h0.skips.clone();
                        for k in h0.counter..c {
                            let (yk, _) = attempt_y(&input, k);
                            let u = u_of(&yk);
                            let s = if (Fq::from(H2C_NON_RESIDUE) * u).legendre().is_qr() {
                                smaller_root(&(Fq::from(H2C_NON_RESIDUE) * u))
                            } else {
                                Fq::ONE
                            };
                            skips.push(fq_to_biguint(&s));
                        }
                        break H2CHint {
                            counter: c,
                            skips,
                            x: fq_to_biguint(&p.x),
                            x2: fq_to_biguint(&p2.x),
                            y2: fq_to_biguint(&p2.y),
                            x4: fq_to_biguint(&p4.x),
                            y4: fq_to_biguint(&p4.y),
                            x8: fq_to_biguint(&p8.x),
                            y8: fq_to_biguint(&p8.y),
                        };
                    }
                }
                c += 1;
            };
            assert!(verify_hint(&input, &forged).is_none(), "skipping a counter with a valid point must fail");
        }

        // wrong skip witness (the root of a different value)
        let mut h = hint.clone();
        h.skips[0] = (&h.skips[0] + 1u32) % q();
        assert!(verify_hint(&input, &h).is_none());
        // a skip witness reduced differently (s + q) still verifies: only s² mod q matters
        let mut h = hint.clone();
        h.skips[0] = &h.skips[0] + q();
        assert!(verify_hint(&input, &h).is_some());
        // the other root also verifies
        let mut h = hint.clone();
        h.skips[1] = (q() - &h.skips[1]) % q();
        assert!(verify_hint(&input, &h).is_some());

        // wrong root sign: x -> q - x
        let mut h = hint.clone();
        h.x = q() - &h.x;
        assert!(verify_hint(&input, &h).is_none());
        // x out of range: x + q
        let mut h = hint.clone();
        h.x = &h.x + q();
        assert!(verify_hint(&input, &h).is_none());
        // x not a root
        let mut h = hint.clone();
        h.x = (&h.x + 1u32) % q();
        assert!(verify_hint(&input, &h).is_none());

        // wrong doublings
        for k in 0..6 {
            let mut h = hint.clone();
            let f = match k {
                0 => &mut h.x2,
                1 => &mut h.y2,
                2 => &mut h.x4,
                3 => &mut h.y4,
                4 => &mut h.x8,
                _ => &mut h.y8,
            };
            *f = (&*f + 1u32) % q();
            assert!(verify_hint(&input, &h).is_none(), "tampered doubling coordinate {k}");
        }
        // a doubling coordinate + q (same residue, out of range)
        let mut h = hint.clone();
        h.y8 = &h.y8 + q();
        assert!(verify_hint(&input, &h).is_none());
        // output the negated point (-x8, y8): fails the last doubling
        let mut h = hint.clone();
        h.x8 = (q() - &h.x8) % q();
        assert!(verify_hint(&input, &h).is_none());

        // len(skips) != counter
        let mut h = hint.clone();
        h.skips.pop();
        assert!(verify_hint(&input, &h).is_none());
        let mut h = hint.clone();
        h.skips.push(BigUint::zero());
        assert!(verify_hint(&input, &h).is_none());
        // counter claimed smaller than the honest one (skips dropped accordingly)
        let mut h = hint.clone();
        h.counter -= 1;
        h.skips.pop();
        assert!(verify_hint(&input, &h).is_none());

        // counter > 32 is rejected outright
        let mut h = hint.clone();
        h.counter = MAX_H2C_COUNTER + 1;
        h.skips = vec![BigUint::zero(); h.counter as usize];
        assert!(verify_hint(&input, &h).is_none());
    }

    /// Both branches of [`skip_ok`], including the `y² ≡ 1` branch, which a hashed `y` reaches
    /// only with probability `2/q` per counter (so no hashed test vector exercises it), and the
    /// order-4 case `y = 0`, which no witness can skip.
    #[test]
    fn skip_ok_branches() {
        let g = Fq::from(H2C_NON_RESIDUE);
        let q1 = q() - 1u32;
        // y² ≡ 1 (y = 1 and y = q − 1): accepted whatever the witness
        for y in [BigUint::one(), q1.clone()] {
            for s in [BigUint::zero(), BigUint::one(), BigUint::from(12_345u32), q1.clone()] {
                assert!(skip_ok(&y, &s), "y² ≡ 1 is always skipped");
            }
        }
        // y = 0: u = −1 is a non-zero square (−1 is a residue mod q), so no witness exists:
        // s² ≡ g·(0 − 1) = −7 has no solution because −7 is a non-residue
        assert!(u_of(&Fq::ZERO).legendre().is_qr());
        assert!((-g).legendre().is_qnr());
        for s in (0u32..64).map(BigUint::from).chain([q1.clone()]) {
            assert!(!skip_ok(&BigUint::zero(), &s));
        }
        // the first y = 2, 3, … whose u is a non-residue (a skippable counter), and the first whose
        // u is a non-zero square (a counter that has a point)
        let y_nr = (2u64..).map(Fq::from).find(|y| u_of(y).legendre().is_qnr()).unwrap();
        let y_sq = (2u64..).map(Fq::from).find(|y| u_of(y).legendre().is_qr()).unwrap();
        // non-residue u: s = √(g·u) is accepted, and so are q − s and s + q; s + 1 is not
        let y = fq_to_biguint(&y_nr);
        let s = fq_to_biguint(&smaller_root(&(g * u_of(&y_nr))));
        assert!(skip_ok(&y, &s));
        assert!(skip_ok(&y, &(q() - &s)));
        assert!(skip_ok(&y, &(&s + q())));
        assert!(!skip_ok(&y, &(&s + 1u32)));
        // non-zero square u: g·u is a non-residue, so no witness exists; a root of u itself, 0
        // and 1 are rejected
        let y = fq_to_biguint(&y_sq);
        assert!((g * u_of(&y_sq)).legendre().is_qnr());
        for s in [BigUint::zero(), BigUint::one(), fq_to_biguint(&smaller_root(&u_of(&y_sq)))] {
            assert!(!skip_ok(&y, &s));
        }
    }

    /// Claiming the identity as output fails. With a hashed `y` the doubling equations already
    /// reject it; the explicit `(x8, y8) ≠ (0, 1)` check (step 5) is exercised directly on the
    /// order-4 point `(√−1, 0)`, whose doublings are `(0, −1)`, `(0, 1)`, `(0, 1)`: a `y` that no
    /// hash output can be expected to hit.
    #[test]
    fn identity_output_is_rejected() {
        let (input, hint) = input_with_counter(0);
        let mut h = hint.clone();
        h.x8 = BigUint::zero();
        h.y8 = BigUint::one();
        assert!(verify_hint(&input, &h).is_none());

        let i = (-Fq::ONE).sqrt().unwrap();
        let p = JubjubAffine::new_unchecked(i, Fq::ZERO);
        assert!(p.is_on_curve());
        let (p2, p4, p8) = (double(&p), double(&double(&p)), double(&double(&double(&p))));
        assert_eq!(p2, JubjubAffine::new_unchecked(Fq::ZERO, -Fq::ONE));
        assert!(p4.is_zero() && p8.is_zero());
        let chain = |x: &Fq| H2CHint {
            counter: 0,
            skips: vec![],
            x: fq_to_biguint(x),
            x2: fq_to_biguint(&p2.x),
            y2: fq_to_biguint(&p2.y),
            x4: fq_to_biguint(&p4.x),
            y4: fq_to_biguint(&p4.y),
            x8: fq_to_biguint(&p8.x),
            y8: fq_to_biguint(&p8.y),
        };
        let greatest = fq_to_biguint(&i) > *q_half();
        // all equations of steps 3 and 4 hold, only step 5 rejects
        assert!(verify_chosen_counter(&BigUint::zero(), greatest, &chain(&i)).is_none());
        // control: the same checks accept a genuine chain (the honest hint of `input`)
        let (y, greatest) = attempt_y_int(&input, hint.counter);
        assert!(verify_chosen_counter(&y, greatest, &hint).is_some());
    }

    /// Statistics of the counter over many inputs (printed; run with `--nocapture`). The expected
    /// distribution is geometric with parameter ≈ 1/2.
    #[test]
    fn counter_statistics() {
        let n = 2000u32;
        let mut hist = [0u32; 40];
        let mut total_skips = 0u64;
        for i in 0..n {
            let input = [b"stats".as_slice(), &i.to_le_bytes()].concat();
            let (_, h) = hash_to_curve_b256_with_hint(&input).unwrap();
            hist[h.counter as usize] += 1;
            total_skips += h.counter as u64;
            assert!(verify_hint(&input, &h).is_some());
        }
        let with_skips = n - hist[0];
        println!(
            "h2c counter histogram over {n} inputs: {:?}; inputs with >= 1 skip: {with_skips} ({:.1}%); mean skips {:.3}",
            &hist[..hist.iter().rposition(|&c| c > 0).unwrap() + 1],
            100.0 * with_skips as f64 / n as f64,
            total_skips as f64 / n as f64
        );
        // loose sanity bounds for a fair coin (n = 2000): between 40% and 60% need a skip
        assert!(with_skips > n * 2 / 5 && with_skips < n * 3 / 5);
    }
}
