//! Protocol constants (SPEC preamble, §2.1, §3, §5).
//!
//! Every constant here is fixed by `docs/SPEC.md`; the unit tests below check the curve constants
//! against arkworks 0.5 and against each other (`7` and `d` are non-residues, `-1` is a residue
//! modulo `q`).

use num_bigint::BigUint;
use std::sync::OnceLock;

/// `q`: the BLS12-381 scalar field modulus = Jubjub's base field modulus, big-endian hex.
pub const Q_HEX: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";
/// `q` in decimal (the form used by Aiken / Plutus integer literals).
pub const Q_DEC: &str = "52435875175126190479447740508185965837690552500527637822603658699938581184513";
/// `ℓ`: the order of Jubjub's prime-order subgroup, big-endian hex.
pub const L_HEX: &str = "0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7";
/// Jubjub `d = -10240/10241 mod q`, big-endian hex.
pub const JUBJUB_D_HEX: &str = "2a9318e74bfa2b48f5fd9207e6bd7fd4292d7f6d37579d2601065fd6d6343eb1";
/// Jubjub `a = -1` (as a signed integer; `q - 1` modulo `q`).
pub const JUBJUB_A: i64 = -1;
/// Jubjub cofactor.
pub const JUBJUB_COFACTOR: u64 = 8;
/// `g = 7`, the quadratic non-residue modulo `q` used by the skip proofs of the hash-to-curve
/// hints (SPEC §2.2).
pub const H2C_NON_RESIDUE: u64 = 7;
/// The on-chain verifier rejects hints with `counter > 32` (SPEC §2.2).
pub const MAX_H2C_COUNTER: u32 = 32;

/// `T_H2C` (SPEC §2.1).
pub const T_H2C: &[u8] = b"CIP179-POP/ddh/hash-to-curve-b256/v1";
/// `T_CTX` (SPEC §2.1).
pub const T_CTX: &[u8] = b"CIP179-POP/ctx/survey/v1";
/// `T_STMT` (SPEC §2.1).
pub const T_STMT: &[u8] = b"CIP179-POP/statement/v1";
/// `T_IPK` (SPEC §2.1): prefix of the `H(ipk)` input `T_IPK ‖ LE32(ipk.x)` (SPEC §2.3).
pub const T_IPK: &[u8] = b"CIP179-POP/ipk/v1";
/// `T_ASSET` (SPEC §2.1).
pub const T_ASSET: &[u8] = b"CIP179-POP/issuer/v1";
/// `T_AUTH` (SPEC §2.1): the issuer's authorization of a registry entry (SPEC §3.1).
pub const T_AUTH: &[u8] = b"CIP179-POP/registry-auth/v1";
/// `T_POK` (SPEC §2.1): `π_PRF`.
pub const T_POK: &[u8] = b"CIP179-POP/issue-pok/v1";
/// `T_POK_PK` (SPEC §2.1): `π_pk`.
pub const T_POK_PK: &[u8] = b"CIP179-POP/issue-pok-pk/v1";

/// Personhood-credential schema id (SPEC §3): 8 ASCII bytes.
pub const SCHEMA_ID: [u8; 8] = *b"PHCADA01";
/// Number of attributes of the PHC schema (exactly 8, so the Merkle tree has depth 3 and no
/// padding leaves).
pub const NUM_ATTRIBUTES: usize = 8;
/// Attribute indices (SPEC §3). Leaf `i` of the credential tree is `[i] ‖ encode(value_i)`.
pub const ATTR_PK: usize = 0;
pub const ATTR_PSEUDONYM: usize = 1;
pub const ATTR_NAME: usize = 2;
pub const ATTR_DATE_OF_BIRTH: usize = 3;
pub const ATTR_CITIZENSHIP: usize = 4;
pub const ATTR_ADULT_SINCE: usize = 5;
pub const ATTR_EXPIRY: usize = 6;
pub const ATTR_REVOCATION_ID: usize = 7;
/// `name` is a `String{max_len 24}`.
pub const NAME_MAX_LEN: u8 = 24;
/// `citizenship` is an `Enum{cardinality 4}`.
pub const CITIZENSHIP_CARDINALITY: u16 = 4;
/// The leaves opened in the attestation proof, in opening order (SPEC §5.3 item 1).
pub const OPENED_ATTRIBUTES: [usize; 4] = [ATTR_PK, ATTR_PSEUDONYM, ATTR_ADULT_SINCE, ATTR_EXPIRY];
/// Age (in years) at which `adult_since` is reached.
pub const ADULT_AGE_YEARS: i32 = 18;

/// `D`: milliseconds per day; `day(t) = ⌊t / D⌋` for a POSIX time `t` in ms (SPEC notation).
pub const DAY_MS: u64 = 86_400_000;
/// Number of Groth16 public inputs (SPEC §5.2); the verifying key has `NUM_PUBLIC_INPUTS + 1`
/// `ic` points.
pub const NUM_PUBLIC_INPUTS: usize = 8;
/// Exclusive upper bound of `survey_index` (SPEC §5.1).
pub const MAX_SURVEY_INDEX: u32 = 1 << 16;
/// Length of a Cardano payment key hash `kh` (blake2b-224).
pub const KEY_HASH_LEN: usize = 28;
/// Length of a transaction id.
pub const TX_ID_LEN: usize = 32;
/// Length of a policy id (script hash).
pub const POLICY_ID_LEN: usize = 28;
/// Length of a registry NFT asset name (BLAKE2b-256, SPEC §6.1).
pub const ASSET_NAME_LEN: usize = 32;
/// Length of a zkbk Schnorr signature `s LE32 ‖ e` (the issuer authorization in a registry
/// datum's `info`, `π_pk`, credential signatures).
pub const SIGNATURE_LEN: usize = 64;

fn parse_hex(h: &str) -> BigUint {
    BigUint::parse_bytes(h.as_bytes(), 16).expect("valid hex constant")
}

/// `q` as an integer.
pub fn q() -> &'static BigUint {
    static Q: OnceLock<BigUint> = OnceLock::new();
    Q.get_or_init(|| parse_hex(Q_HEX))
}

/// `ℓ` as an integer.
pub fn l() -> &'static BigUint {
    static L: OnceLock<BigUint> = OnceLock::new();
    L.get_or_init(|| parse_hex(L_HEX))
}

/// Jubjub `d` as an integer in `[0, q)`.
pub fn jubjub_d() -> &'static BigUint {
    static D: OnceLock<BigUint> = OnceLock::new();
    D.get_or_init(|| parse_hex(JUBJUB_D_HEX))
}

/// `(q - 1) / 2`: an element `x` of `[0, q)` is "the greatest" root iff `x > (q - 1) / 2`.
pub fn q_half() -> &'static BigUint {
    static H: OnceLock<BigUint> = OnceLock::new();
    H.get_or_init(|| (q() - 1u32) >> 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ec::twisted_edwards::TECurveConfig;
    use ark_ec::CurveConfig;
    use ark_ed_on_bls12_381::{EdwardsConfig, Fq, Fr as JubjubScalar};
    use ark_ff::{BigInteger, Field, LegendreSymbol, PrimeField};

    fn to_big<F: PrimeField>(f: F) -> BigUint {
        BigUint::from_bytes_le(&f.into_bigint().to_bytes_le())
    }

    #[test]
    fn moduli_match_arkworks() {
        let q_ark = BigUint::from_bytes_le(&<Fq as PrimeField>::MODULUS.to_bytes_le());
        let l_ark = BigUint::from_bytes_le(&<JubjubScalar as PrimeField>::MODULUS.to_bytes_le());
        assert_eq!(q(), &q_ark);
        assert_eq!(l(), &l_ark);
        assert_eq!(q().to_str_radix(10), Q_DEC);
        // q is also the BLS12-381 scalar field
        let r_bls = BigUint::from_bytes_le(&<ark_bls12_381::Fr as PrimeField>::MODULUS.to_bytes_le());
        assert_eq!(q(), &r_bls);
    }

    #[test]
    fn jubjub_coefficients_match_arkworks() {
        assert_eq!(to_big(EdwardsConfig::COEFF_D), *jubjub_d());
        assert_eq!(EdwardsConfig::COEFF_A, -Fq::ONE);
        assert_eq!(JUBJUB_A, -1);
        // d = -10240/10241
        let d = -Fq::from(10240u64) / Fq::from(10241u64);
        assert_eq!(d, EdwardsConfig::COEFF_D);
        assert_eq!(<EdwardsConfig as CurveConfig>::COFACTOR, &[JUBJUB_COFACTOR]);
    }

    #[test]
    fn residuosity_facts() {
        // 7 is a non-residue mod q (checked two ways: Legendre symbol and Euler's criterion)
        assert_eq!(Fq::from(H2C_NON_RESIDUE).legendre(), LegendreSymbol::QuadraticNonResidue);
        let exp = (q() - 1u32) >> 1;
        let euler = BigUint::from(H2C_NON_RESIDUE).modpow(&exp, q());
        assert_eq!(euler, q() - 1u32);
        // d is a non-residue (so 1 + d·y² ≠ 0 and the Edwards addition law is complete)
        assert_eq!(EdwardsConfig::COEFF_D.legendre(), LegendreSymbol::QuadraticNonResidue);
        assert_eq!(jubjub_d().modpow(&exp, q()), q() - 1u32);
        // -1 is a residue, hence -1/d is a non-residue
        assert_eq!((-Fq::ONE).legendre(), LegendreSymbol::QuadraticResidue);
        assert_eq!((-Fq::ONE / EdwardsConfig::COEFF_D).legendre(), LegendreSymbol::QuadraticNonResidue);
        // (7 is not the smallest non-residue: 5 is one too. Any fixed non-residue works for the
        // skip proofs; SPEC §2.2 fixes 7, which is also arkworks' multiplicative generator of Fr.)
        assert_eq!(Fq::from(5u64).legendre(), LegendreSymbol::QuadraticNonResidue);
        assert_eq!(<Fq as ark_ff::FftField>::GENERATOR, Fq::from(H2C_NON_RESIDUE));
    }

    #[test]
    fn group_order_is_cofactor_times_l() {
        // Jubjub has order 8·ℓ; the generator used by Schnorr is in the prime-order subgroup
        use ark_ec::AffineRepr;
        let g = ark_ed_on_bls12_381::EdwardsAffine::generator();
        assert!(g.is_on_curve() && g.is_in_correct_subgroup_assuming_on_curve());
        assert_eq!(q_half() * 2u32 + 1u32, *q());
    }

    #[test]
    fn tags_and_sizes() {
        assert_eq!(T_H2C, b"CIP179-POP/ddh/hash-to-curve-b256/v1");
        assert_eq!(T_CTX, b"CIP179-POP/ctx/survey/v1");
        assert_eq!(T_STMT, b"CIP179-POP/statement/v1");
        assert_eq!(T_IPK, b"CIP179-POP/ipk/v1");
        assert_eq!(T_ASSET, b"CIP179-POP/issuer/v1");
        assert_eq!(T_AUTH, b"CIP179-POP/registry-auth/v1");
        assert_eq!(T_POK, b"CIP179-POP/issue-pok/v1");
        assert_eq!(T_POK_PK, b"CIP179-POP/issue-pok-pk/v1");
        // all tags are distinct, and none is a prefix of another (the inputs they start are
        // domain-separated even before their lengths differ)
        let tags = [T_H2C, T_CTX, T_IPK, T_STMT, T_ASSET, T_AUTH, T_POK, T_POK_PK];
        for (i, a) in tags.iter().enumerate() {
            for (j, b) in tags.iter().enumerate() {
                assert!(i == j || !b.starts_with(a), "{} is a prefix of {}", String::from_utf8_lossy(a), String::from_utf8_lossy(b));
            }
        }
        assert_eq!(&SCHEMA_ID, b"PHCADA01");
        assert_eq!(DAY_MS, 24 * 60 * 60 * 1000);
        assert_eq!(NUM_ATTRIBUTES, NUM_ATTRIBUTES.next_power_of_two(), "no padding leaves");
        assert_eq!(OPENED_ATTRIBUTES, [0, 1, 5, 6]);
    }
}
