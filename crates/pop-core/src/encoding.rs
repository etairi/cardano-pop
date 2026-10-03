//! Byte and integer encodings (SPEC §2.3, §3, §6.1).
//!
//! * Field elements of `F_q` (BLS12-381 `Fr` = Jubjub's base field, the type [`Fq`]):
//!   canonical integers in `[0, q)` ([`fq_to_biguint`] / [`fq_from_biguint`]), `BE32` bytes for
//!   JSON/CLI output ([`fq_to_be32`] / [`fq_from_be32`]), `LE32` inside Schnorr messages and
//!   credential leaves ([`fq_to_le32`]).
//! * Jubjub scalars ([`JubjubScalar`], secret keys and the PRF key): `BE32` in JSON.
//! * Jubjub points: arkworks compressed form in JSON (32 bytes: `y` little-endian with the top bit
//!   set iff `x > (q-1)/2`), validated on decoding (on the curve and in the prime-order subgroup);
//!   `utils::serialize` (uncompressed `x LE32 ‖ y LE32`) inside hashes, as zkbk does.
//! * BLS12-381 points: ZCash/IETF compressed, 48 bytes (G1) / 96 bytes (G2), i.e. arkworks
//!   `serialize_compressed`, which Plutus `bls12_381_G1_uncompress` / `G2_uncompress` accept.
//! * The issuer NFT asset name `B256(T_ASSET ‖ seed.transaction_id ‖ BE2(seed.output_index))`
//!   ([`issuer_asset_name`]).
//!
//! The `serde_*` submodules are `#[serde(with = ...)]` adapters used by the JSON file formats.

use ark_bls12_381::{G1Affine, G2Affine};
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use blake2::digest::consts::{U28, U32};
use blake2::{Blake2b, Blake2b512, Digest};
use num_bigint::BigUint;

use crate::consts::{q, T_ASSET};
use crate::{Fq, JubjubAffine, JubjubScalar, PopError, Result};

// ---------------------------------------------------------------------------------------------
// Hashes
// ---------------------------------------------------------------------------------------------

/// BLAKE2b with a 32-byte digest (`B256` in the SPEC; Plutus `blake2b_256`) over the
/// concatenation of `chunks`.
pub fn blake2b_256(chunks: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2b::<U32>::new();
    for c in chunks {
        h.update(c);
    }
    h.finalize().into()
}

/// BLAKE2b with a 64-byte digest (`B512` in the SPEC) over the concatenation of `chunks`.
pub fn blake2b_512(chunks: &[&[u8]]) -> [u8; 64] {
    let mut h = Blake2b512::new();
    for c in chunks {
        h.update(c);
    }
    h.finalize().into()
}

/// BLAKE2b with a 28-byte digest (Cardano key and script hashes; Plutus `blake2b_224`).
pub fn blake2b_224(chunks: &[&[u8]]) -> [u8; 28] {
    let mut h = Blake2b::<U28>::new();
    for c in chunks {
        h.update(c);
    }
    h.finalize().into()
}

// ---------------------------------------------------------------------------------------------
// F_q (BLS12-381 Fr = Jubjub base field)
// ---------------------------------------------------------------------------------------------

/// The canonical integer of a field element (in `[0, q)`).
pub fn fq_to_biguint(f: &Fq) -> BigUint {
    BigUint::from_bytes_le(&f.into_bigint().to_bytes_le())
}

/// The field element of a canonical integer; rejects `v >= q` (never reduces: SPEC §2.3
/// requires every on-chain field integer to be range-checked, and off-chain code mirrors that).
pub fn fq_from_biguint(v: &BigUint) -> Result<Fq> {
    if v >= q() {
        return Err(PopError::Encoding(format!("integer {v} is not a canonical field element (>= q)")));
    }
    let mut le = v.to_bytes_le();
    le.resize(32, 0);
    Ok(Fq::from_le_bytes_mod_order(&le))
}

/// `LE32(v)`: the 32-byte little-endian encoding of a field element (zkbk `encode_statement`,
/// the pseudonym leaf, `encode_public_key`).
pub fn fq_to_le32(f: &Fq) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&f.into_bigint().to_bytes_le());
    out
}

/// `BE32(v)`: the 32-byte big-endian encoding of a field element (nullifiers in JSON and CLI
/// output, SPEC §2.3).
pub fn fq_to_be32(f: &Fq) -> [u8; 32] {
    let mut out = fq_to_le32(f);
    out.reverse();
    out
}

/// Inverse of [`fq_to_be32`]; rejects lengths other than 32 and non-canonical values.
pub fn fq_from_be32(bytes: &[u8]) -> Result<Fq> {
    if bytes.len() != 32 {
        return Err(PopError::Encoding(format!("field element must be 32 bytes, got {}", bytes.len())));
    }
    fq_from_biguint(&BigUint::from_bytes_be(bytes))
}

/// Decimal string of a field element.
pub fn fq_to_dec(f: &Fq) -> String {
    fq_to_biguint(f).to_str_radix(10)
}

/// Parses a decimal string into a canonical field element.
pub fn fq_from_dec(s: &str) -> Result<Fq> {
    let v = BigUint::parse_bytes(s.as_bytes(), 10).ok_or_else(|| PopError::Encoding(format!("not a decimal integer: {s:?}")))?;
    fq_from_biguint(&v)
}

// ---------------------------------------------------------------------------------------------
// Jubjub scalars and points
// ---------------------------------------------------------------------------------------------

/// `BE32` of a Jubjub scalar (canonical, `< ℓ`).
pub fn scalar_to_be32(s: &JubjubScalar) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&s.into_bigint().to_bytes_be());
    out
}

/// Inverse of [`scalar_to_be32`]; rejects non-canonical values (`>= ℓ`).
pub fn scalar_from_be32(bytes: &[u8]) -> Result<JubjubScalar> {
    if bytes.len() != 32 {
        return Err(PopError::Encoding(format!("scalar must be 32 bytes, got {}", bytes.len())));
    }
    let v = BigUint::from_bytes_be(bytes);
    if &v >= crate::consts::l() {
        return Err(PopError::Encoding("scalar is not canonical (>= l)".into()));
    }
    Ok(JubjubScalar::from_be_bytes_mod_order(bytes))
}

/// arkworks compressed Jubjub point (32 bytes).
pub fn jubjub_to_compressed(p: &JubjubAffine) -> [u8; 32] {
    let mut v = Vec::with_capacity(32);
    p.serialize_compressed(&mut v).expect("serialize to vec");
    v.try_into().expect("32 bytes")
}

/// Decodes a compressed Jubjub point, checking that it is on the curve and in the prime-order
/// subgroup (arkworks `Validate::Yes`).
pub fn jubjub_from_compressed(bytes: &[u8]) -> Result<JubjubAffine> {
    if bytes.len() != 32 {
        return Err(PopError::Encoding(format!("Jubjub point must be 32 bytes, got {}", bytes.len())));
    }
    let p = JubjubAffine::deserialize_compressed(bytes)?;
    Ok(p)
}

/// zkbk `utils::serialize(p)`: the uncompressed encoding `x LE32 ‖ y LE32` (used in hashes:
/// the Schnorr challenge, the issuer message's root, the π_PRF challenge).
pub fn jubjub_uncompressed(p: &JubjubAffine) -> [u8; 64] {
    let v = fp_snark::utils::serialize(p);
    v.try_into().expect("64 bytes")
}

/// `encode_public_key(pk)` = the first 32 bytes of zkbk `utils::serialize(pk)` = `LE32(pk.x)`
/// (SPEC §2.3; zkbk `show_vrc.rs` `encode_public_key`).
pub fn encode_public_key(pk: &JubjubAffine) -> [u8; 32] {
    let full = jubjub_uncompressed(pk);
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

/// `true` iff `p` is on Jubjub, in the prime-order subgroup and not the identity.
pub fn is_valid_subgroup_point(p: &JubjubAffine) -> bool {
    p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve() && !p.is_zero()
}

// ---------------------------------------------------------------------------------------------
// BLS12-381 points
// ---------------------------------------------------------------------------------------------

/// ZCash-compressed G1 point (48 bytes).
pub fn g1_to_bytes(p: &G1Affine) -> [u8; 48] {
    let mut v = Vec::with_capacity(48);
    p.serialize_compressed(&mut v).expect("serialize to vec");
    v.try_into().expect("48 bytes")
}

/// ZCash-compressed G2 point (96 bytes).
pub fn g2_to_bytes(p: &G2Affine) -> [u8; 96] {
    let mut v = Vec::with_capacity(96);
    p.serialize_compressed(&mut v).expect("serialize to vec");
    v.try_into().expect("96 bytes")
}

/// Decodes a ZCash-compressed G1 point (curve and subgroup checked, like Plutus
/// `bls12_381_G1_uncompress`).
pub fn g1_from_bytes(bytes: &[u8]) -> Result<G1Affine> {
    if bytes.len() != 48 {
        return Err(PopError::Encoding(format!("G1 point must be 48 bytes, got {}", bytes.len())));
    }
    Ok(G1Affine::deserialize_compressed(bytes)?)
}

/// Decodes a ZCash-compressed G2 point (curve and subgroup checked).
pub fn g2_from_bytes(bytes: &[u8]) -> Result<G2Affine> {
    if bytes.len() != 96 {
        return Err(PopError::Encoding(format!("G2 point must be 96 bytes, got {}", bytes.len())));
    }
    Ok(G2Affine::deserialize_compressed(bytes)?)
}

// ---------------------------------------------------------------------------------------------
// Registry NFT
// ---------------------------------------------------------------------------------------------

/// The issuer NFT asset name `B256(T_ASSET ‖ seed.transaction_id ‖ BE2(seed.output_index))`
/// (SPEC §6.1). `seed_index` must be `< 65536`.
pub fn issuer_asset_name(seed_tx_id: &[u8; 32], seed_index: u64) -> Result<[u8; 32]> {
    if seed_index >= 1 << 16 {
        return Err(PopError::Invalid(format!("seed output index {seed_index} does not fit in BE2")));
    }
    let be2 = (seed_index as u16).to_be_bytes();
    Ok(blake2b_256(&[T_ASSET, seed_tx_id, &be2]))
}

/// Parses a hex string into exactly `N` bytes.
pub fn hex_array<const N: usize>(s: &str) -> Result<[u8; N]> {
    let v = hex::decode(s.trim()).map_err(|e| PopError::Encoding(format!("bad hex: {e}")))?;
    v.try_into().map_err(|v: Vec<u8>| PopError::Encoding(format!("expected {N} bytes, got {}", v.len())))
}

// ---------------------------------------------------------------------------------------------
// serde adapters (JSON file formats)
// ---------------------------------------------------------------------------------------------

fn de_err<E: serde::de::Error>(e: impl std::fmt::Display) -> E {
    E::custom(e.to_string())
}

/// `[u8; N]` as lowercase hex.
pub mod serde_hex_array {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
        let s = String::deserialize(d)?;
        super::hex_array::<N>(&s).map_err(super::de_err)
    }
}

/// `Vec<u8>` as lowercase hex.
pub mod serde_hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s.trim()).map_err(super::de_err)
    }
}

/// [`Fq`] as `BE32` hex (canonical; non-canonical values are rejected).
pub mod serde_fq {
    use crate::Fq;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Fq, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(super::fq_to_be32(v)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Fq, D::Error> {
        let s = String::deserialize(d)?;
        let b = hex::decode(s.trim()).map_err(super::de_err)?;
        super::fq_from_be32(&b).map_err(super::de_err)
    }
}

/// [`JubjubScalar`] as `BE32` hex (canonical).
pub mod serde_scalar {
    use crate::JubjubScalar;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &JubjubScalar, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(super::scalar_to_be32(v)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<JubjubScalar, D::Error> {
        let s = String::deserialize(d)?;
        let b = hex::decode(s.trim()).map_err(super::de_err)?;
        super::scalar_from_be32(&b).map_err(super::de_err)
    }
}

/// [`JubjubAffine`] as compressed hex (32 bytes), validated on decoding.
pub mod serde_point {
    use crate::JubjubAffine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &JubjubAffine, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(super::jubjub_to_compressed(v)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<JubjubAffine, D::Error> {
        let s = String::deserialize(d)?;
        let b = hex::decode(s.trim()).map_err(super::de_err)?;
        super::jubjub_from_compressed(&b).map_err(super::de_err)
    }
}

/// [`num_bigint::BigUint`] as a decimal string.
pub mod serde_dec {
    use num_bigint::BigUint;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &BigUint, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_str_radix(10))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BigUint, D::Error> {
        let s = String::deserialize(d)?;
        BigUint::parse_bytes(s.trim().as_bytes(), 10).ok_or_else(|| super::de_err(format!("not a decimal integer: {s:?}")))
    }
}

/// A [`num_bigint::BigUint`] `< 2²⁵⁶` as 32-byte big-endian hex (`BE32`, SPEC §2.3: the JSON form of
/// field elements). Values need not be reduced (e.g. the out-of-range `nullifier + q` of a
/// negative test vector still fits in 32 bytes).
pub mod serde_be32 {
    use num_bigint::BigUint;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn to_hex(v: &BigUint) -> Result<String, String> {
        let b = v.to_bytes_be();
        if b.len() > 32 {
            return Err(format!("integer does not fit in 32 bytes: {v}"));
        }
        let mut out = [0u8; 32];
        out[32 - b.len()..].copy_from_slice(&b);
        Ok(hex::encode(out))
    }

    pub fn from_hex(s: &str) -> Result<BigUint, String> {
        let b = hex::decode(s.trim()).map_err(|e| e.to_string())?;
        if b.len() != 32 {
            return Err(format!("expected 32 bytes of hex, got {}", b.len()));
        }
        Ok(BigUint::from_bytes_be(&b))
    }

    pub fn serialize<S: Serializer>(v: &BigUint, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&to_hex(v).map_err(serde::ser::Error::custom)?)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BigUint, D::Error> {
        let s = String::deserialize(d)?;
        from_hex(&s).map_err(super::de_err)
    }
}

/// `Vec<BigUint>` as a list of `BE32` hex strings (see [`serde_be32`]).
pub mod serde_be32_vec {
    use num_bigint::BigUint;
    use serde::ser::SerializeSeq;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[BigUint], s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(v.len()))?;
        for x in v {
            seq.serialize_element(&super::serde_be32::to_hex(x).map_err(serde::ser::Error::custom)?)?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<BigUint>, D::Error> {
        let v = Vec::<String>::deserialize(d)?;
        v.iter().map(|s| super::serde_be32::from_hex(s).map_err(super::de_err)).collect()
    }
}

/// `Vec<BigUint>` as a list of decimal strings.
pub mod serde_dec_vec {
    use num_bigint::BigUint;
    use serde::ser::SerializeSeq;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[BigUint], s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(v.len()))?;
        for x in v {
            seq.serialize_element(&x.to_str_radix(10))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<BigUint>, D::Error> {
        let v = Vec::<String>::deserialize(d)?;
        v.iter()
            .map(|s| BigUint::parse_bytes(s.trim().as_bytes(), 10).ok_or_else(|| super::de_err(format!("not a decimal integer: {s:?}"))))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::{AdditiveGroup, Field, UniformRand};
    use rand::SeedableRng;

    #[test]
    fn blake2b_known_answers() {
        // RFC 7693 Appendix A: BLAKE2b-512("abc")
        assert_eq!(
            hex::encode(blake2b_512(&[b"abc"])),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        // BLAKE2b-256("abc") (a different parameter block, not a truncation of BLAKE2b-512);
        // value from Python hashlib.blake2b(b"abc", digest_size=32)
        assert_eq!(hex::encode(blake2b_256(&[b"abc"])), "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
        assert_eq!(blake2b_256(&[b"a", b"bc"]), blake2b_256(&[b"abc"]));
        assert_eq!(blake2b_224(&[b""]).len(), 28);
    }

    #[test]
    fn field_roundtrips_and_canonicity() {
        // test-only fixed seed
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([11u8; 32]);
        for _ in 0..50 {
            let f = Fq::rand(&mut rng);
            assert_eq!(fq_from_biguint(&fq_to_biguint(&f)).unwrap(), f);
            assert_eq!(fq_from_be32(&fq_to_be32(&f)).unwrap(), f);
            assert_eq!(fq_from_dec(&fq_to_dec(&f)).unwrap(), f);
            let mut le = fq_to_le32(&f);
            le.reverse();
            assert_eq!(le, fq_to_be32(&f));
            let s = JubjubScalar::rand(&mut rng);
            assert_eq!(scalar_from_be32(&scalar_to_be32(&s)).unwrap(), s);
        }
        // q itself and q + 1 are rejected (no silent reduction)
        assert!(fq_from_biguint(q()).is_err());
        assert!(fq_from_biguint(&(q() + 1u32)).is_err());
        assert_eq!(fq_from_biguint(&(q() - 1u32)).unwrap(), -Fq::ONE);
        assert!(fq_from_be32(&q().to_bytes_be()).is_err());
        assert!(scalar_from_be32(&crate::consts::l().to_bytes_be()).is_err());
    }

    #[test]
    fn jubjub_point_encodings() {
        // test-only fixed seed
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([12u8; 32]);
        let g = JubjubAffine::generator();
        for _ in 0..20 {
            let p = (g * JubjubScalar::rand(&mut rng)).into_affine();
            let c = jubjub_to_compressed(&p);
            assert_eq!(jubjub_from_compressed(&c).unwrap(), p);
            // compressed = y LE32 with the sign of x in the top bit
            let mut y = fq_to_le32(&p.y);
            if fq_to_biguint(&p.x) > *crate::consts::q_half() {
                y[31] |= 0x80;
            }
            assert_eq!(c, y);
            let u = jubjub_uncompressed(&p);
            assert_eq!(&u[..32], &fq_to_le32(&p.x));
            assert_eq!(&u[32..], &fq_to_le32(&p.y));
            assert_eq!(encode_public_key(&p), fq_to_le32(&p.x));
            assert!(is_valid_subgroup_point(&p));
        }
        // a point outside the prime-order subgroup is rejected: (0, -1) has order 2
        let t = JubjubAffine::new_unchecked(Fq::ZERO, -Fq::ONE);
        assert!(jubjub_from_compressed(&jubjub_to_compressed(&t)).is_err());
        assert!(!is_valid_subgroup_point(&JubjubAffine::zero()));
    }

    #[test]
    fn bls_point_encodings() {
        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();
        // ZCash/IETF encodings of the generators (CIP-0381; aiken stdlib g1/g2.generator)
        assert_eq!(
            hex::encode(g1_to_bytes(&g1)),
            "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
        );
        assert_eq!(
            hex::encode(g2_to_bytes(&g2)),
            "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
        );
        assert_eq!(g1_from_bytes(&g1_to_bytes(&g1)).unwrap(), g1);
        assert_eq!(g2_from_bytes(&g2_to_bytes(&g2)).unwrap(), g2);
        assert!(g1_from_bytes(&[0u8; 47]).is_err());
    }

    #[test]
    fn be32_json_integers() {
        #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
        struct T {
            #[serde(with = "serde_be32")]
            v: BigUint,
            #[serde(with = "serde_be32_vec")]
            w: Vec<BigUint>,
        }
        let t = T { v: q() + q(), w: vec![BigUint::from(1u8), q() - 1u32] };
        let j = serde_json::to_string(&t).unwrap();
        assert_eq!(
            j,
            format!("{{\"v\":\"{}\",\"w\":[\"{}01\",\"{}\"]}}", hex::encode((q() + q()).to_bytes_be()), "00".repeat(31), Q_MINUS_1_HEX)
        );
        assert_eq!(serde_json::from_str::<T>(&j).unwrap(), t);
        assert!(serde_be32::to_hex(&(BigUint::from(1u8) << 256u32)).is_err());
        assert!(serde_json::from_str::<T>("{\"v\":\"01\",\"w\":[]}").is_err(), "exactly 32 bytes");
    }

    const Q_MINUS_1_HEX: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000";

    #[test]
    fn asset_name_definition() {
        let txid = [0xabu8; 32];
        let name = issuer_asset_name(&txid, 3).unwrap();
        let mut pre = T_ASSET.to_vec();
        pre.extend_from_slice(&txid);
        pre.extend_from_slice(&[0, 3]);
        assert_eq!(name, blake2b_256(&[&pre]));
        assert_eq!(name, issuer_asset_name(&txid, 3).unwrap(), "deterministic");
        assert_ne!(name, issuer_asset_name(&txid, 4).unwrap());
        assert_ne!(name, issuer_asset_name(&[0xacu8; 32], 3).unwrap());
        assert!(issuer_asset_name(&txid, 65536).is_err());
        assert!(issuer_asset_name(&txid, 65535).is_ok());
    }
}
