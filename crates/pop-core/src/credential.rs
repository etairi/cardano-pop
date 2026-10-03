//! The personhood credential (PHC) of SPEC §3: zkbk's [`CredentialSchema`] `PHCADA01`, the
//! Pedersen-hash Merkle tree over its 8 leaves, and the issuer's Schnorr signature on
//! `schema_id ‖ utils::serialize(root)` (zkbk `issuer_message`).
//!
//! | idx | name | type | in the proof |
//! |---|---|---|---|
//! | 0 | `pk` | `Bytes{32}`: `encode_public_key(holder Schnorr pk)` | opened |
//! | 1 | `pseudonym` | `Bytes{32}`: `LE32(x([K]·H(ipk)))` | opened |
//! | 2 | `name` | `String{max_len 24}` | hidden |
//! | 3 | `date_of_birth` | `Date` | hidden |
//! | 4 | `citizenship` | `Enum{cardinality 4}` | hidden |
//! | 5 | `adult_since` | `UInt{32}` day number | opened, `≤ today` |
//! | 6 | `expiry` | `UInt{32}` last valid day | opened, `≥ today` |
//! | 7 | `revocation_id` | `UInt{64}`, `≥ 1` | reserved (paper §5.4) |
//!
//! Merkle parameters: `JZVectorCommitmentParams::<MT>::trusted_setup(&mut
//! ChaCha8Rng::from_seed([0u8; 32]))` as the first draw, exactly as zkbk's ShowVRC
//! (`setup_witness`); the parameters are random curve points with no known discrete-log
//! relations, i.e. transparent despite the name. Schnorr parameters: `Schnorr::setup` (Jubjub
//! generator, no salt).
//!
//! JSON file format of a [`Credential`] (all hex lowercase):
//! ```json
//! { "version": 1, "schema_id": "PHCADA01",
//!   "attributes": { "pk": "<32 B hex>", "pseudonym": "<32 B hex>", "name": "Alice",
//!                   "date_of_birth": "1990-05-17", "citizenship": 0, "adult_since": 13863,
//!                   "expiry": 21093, "revocation_id": 1 },
//!   "leaves": ["<leaf 0 hex>", …, "<leaf 7 hex>"],
//!   "root": "<compressed Jubjub point, 32 B hex>",
//!   "issuer_pk": "<compressed Jubjub point, 32 B hex>",
//!   "issuer_signature": "<64 B hex: s LE32 ‖ e (zkbk CanonicalSerialize of Signature)>" }
//! ```

use std::sync::OnceLock;

use ark_ec::AffineRepr;
use ark_ed_on_bls12_381::{EdwardsConfig, EdwardsProjective};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use fp_snark::credential::{AttributeSpec, AttributeType, AttributeValue, CredentialSchema, Leaf};
use fp_snark::prf::ddh;
use fp_snark::signature::{schnorr, SignatureScheme};
use fp_snark::vector_commitment::bytes::pedersen::{self, JZVectorCommitmentOpeningProof, JZVectorCommitmentParams, JZVectorDB};
use rand_chacha::rand_core::SeedableRng;
use serde::{Deserialize, Serialize};

use crate::consts::*;
use crate::encoding::{encode_public_key, fq_to_le32, is_valid_subgroup_point, jubjub_uncompressed};
use crate::h2c::{hash_to_curve_b256, hash_to_curve_b256_with_hint, H2CHint};
use crate::statement::Date;
use crate::{JubjubAffine, JubjubScalar, PopError, Result};

/// Merkle tree configuration (Pedersen hash over Jubjub, `Window4x256`).
pub type MT = pedersen::config::ed_on_bls12_381::MerkleTreeParams;
/// Its R1CS counterpart.
pub type MTVar = pedersen::config::ed_on_bls12_381::MerkleTreeParamsVar;
/// zkbk Schnorr signatures over Jubjub.
pub type Schnorr = schnorr::Schnorr<EdwardsProjective>;
/// A zkbk Schnorr signature: `(prover_response s, verifier_challenge e)`.
pub type Signature = schnorr::Signature<EdwardsProjective>;
/// Schnorr parameters.
pub type SchnorrParameters = schnorr::Parameters<EdwardsProjective>;
/// A Merkle opening of one leaf.
pub type Opening = JZVectorCommitmentOpeningProof<MT, Leaf>;
/// The credential's attribute tree.
pub type CredentialDb = JZVectorDB<MT, Leaf>;

/// The PHC schema `PHCADA01` (SPEC §3).
pub fn schema() -> CredentialSchema {
    CredentialSchema::new(
        SCHEMA_ID,
        vec![
            AttributeSpec::new("pk", AttributeType::Bytes { len: 32 }),
            AttributeSpec::new("pseudonym", AttributeType::Bytes { len: 32 }),
            AttributeSpec::new("name", AttributeType::String { max_len: NAME_MAX_LEN }),
            AttributeSpec::new("date_of_birth", AttributeType::Date),
            AttributeSpec::new("citizenship", AttributeType::Enum { cardinality: CITIZENSHIP_CARDINALITY }),
            AttributeSpec::new("adult_since", AttributeType::UInt { bits: 32 }),
            AttributeSpec::new("expiry", AttributeType::UInt { bits: 32 }),
            AttributeSpec::new("revocation_id", AttributeType::UInt { bits: 64 }),
        ],
    )
    .expect("valid schema")
}

fn clone_params(p: &JZVectorCommitmentParams<MT>) -> JZVectorCommitmentParams<MT> {
    JZVectorCommitmentParams { leaf_crh_params: p.leaf_crh_params.clone(), two_to_one_params: p.two_to_one_params.clone() }
}

/// The Merkle (Pedersen CRH) parameters: the first draw of `ChaCha8Rng::from_seed([0u8; 32])`,
/// as in zkbk ShowVRC. They are protocol constants (baked into the circuit and its verifying key).
pub fn merkle_params() -> JZVectorCommitmentParams<MT> {
    static PARAMS: OnceLock<JZVectorCommitmentParams<MT>> = OnceLock::new();
    clone_params(PARAMS.get_or_init(|| {
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([0u8; 32]);
        JZVectorCommitmentParams::<MT>::trusted_setup(&mut rng)
    }))
}

/// Schnorr parameters: `Schnorr::setup` returns the Jubjub generator and no salt (it ignores its
/// RNG).
pub fn schnorr_params() -> SchnorrParameters {
    schnorr::Parameters { generator: JubjubAffine::generator(), salt: None }
}

/// zkbk `issuer_message`: `schema_id ‖ utils::serialize(root)` (8 + 64 = 72 bytes).
pub fn issuer_message(root: &JubjubAffine) -> Vec<u8> {
    let mut msg = SCHEMA_ID.to_vec();
    msg.extend_from_slice(&jubjub_uncompressed(root));
    msg
}

/// The input of `H(ipk)`: `T_IPK ‖ LE32(ipk.x)` (SPEC §2.3; `LE32(ipk.x)` is
/// `encode_public_key(ipk)`), 17 + 32 = 49 bytes. `H(ctx)` hashes `T_CTX ‖ …` (58 bytes), and
/// `hash_to_curve_b256` hashes the length first, so the two inputs can never coincide: a survey
/// context cannot hash to an issuer's base (which would make the nullifier equal the pseudonym
/// that the issuer certified and knows).
pub fn issuer_prf_base_input(ipk: &JubjubAffine) -> Vec<u8> {
    [T_IPK, &encode_public_key(ipk)[..]].concat()
}

/// `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x))` (SPEC §2.3, changed in v1.1 from zkbk's
/// BLAKE2b-512 `ddh::hash_to_curve(encode_public_key(ipk))`, which Plutus cannot evaluate).
/// Stored as `(prf_base_x, prf_base_y)` in the issuer registry datum, where the registry script
/// checks it from the hint of [`issuer_prf_base_with_hint`] when the entry is registered (SPEC
/// §6.1). It depends on `ipk.x` only, like everything the circuit binds about the issuer key.
pub fn issuer_prf_base(ipk: &JubjubAffine) -> JubjubAffine {
    hash_to_curve_b256(&issuer_prf_base_input(ipk))
}

/// `H(ipk)` together with the hint the registry's `Register` redeemer carries (SPEC §6.1). Errors
/// in the negligible cases of [`hash_to_curve_b256_with_hint`] (probability `≈ 2⁻³³` per key):
/// such a key could not be registered.
pub fn issuer_prf_base_with_hint(ipk: &JubjubAffine) -> Result<(JubjubAffine, H2CHint)> {
    hash_to_curve_b256_with_hint(&issuer_prf_base_input(ipk))
}

/// `LE32(x(P))`: the pseudonym leaf value for `P = [K]·H(ipk)`.
pub fn pseudonym_bytes(p_u: &JubjubAffine) -> [u8; 32] {
    fq_to_le32(&p_u.x)
}

/// Serializes a zkbk Schnorr signature: `s LE32 ‖ e` (64 bytes).
pub fn signature_to_bytes(sig: &Signature) -> [u8; 64] {
    let mut v = Vec::with_capacity(64);
    sig.serialize_compressed(&mut v).expect("serialize to vec");
    v.try_into().expect("64 bytes")
}

/// Inverse of [`signature_to_bytes`] (rejects a non-canonical `s`).
pub fn signature_from_bytes(bytes: &[u8]) -> Result<Signature> {
    if bytes.len() != 64 {
        return Err(PopError::Encoding(format!("signature must be 64 bytes, got {}", bytes.len())));
    }
    Ok(Signature::deserialize_compressed(bytes)?)
}

/// The typed attribute values of a PHC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attributes {
    /// `encode_public_key(holder Schnorr pk)` = `LE32(pk.x)`.
    #[serde(with = "crate::encoding::serde_hex_array")]
    pub pk: [u8; 32],
    /// `LE32(x([K]·H(ipk)))`.
    #[serde(with = "crate::encoding::serde_hex_array")]
    pub pseudonym: [u8; 32],
    /// At most 24 bytes of UTF-8.
    pub name: String,
    pub date_of_birth: Date,
    /// `< 4`.
    pub citizenship: u8,
    /// Day number on which the holder turns 18 (issuer-derived from the date of birth).
    pub adult_since: u32,
    /// Last valid day number.
    pub expiry: u32,
    /// Issuer-assigned, `≥ 1`.
    pub revocation_id: u64,
}

impl Attributes {
    /// The attribute vector in schema order.
    pub fn values(&self) -> Vec<AttributeValue> {
        vec![
            AttributeValue::Bytes(self.pk.to_vec()),
            AttributeValue::Bytes(self.pseudonym.to_vec()),
            AttributeValue::String(self.name.clone()),
            AttributeValue::Date { year: self.date_of_birth.year, month: self.date_of_birth.month, day: self.date_of_birth.day },
            AttributeValue::Enum(self.citizenship),
            AttributeValue::UInt(self.adult_since as u64),
            AttributeValue::UInt(self.expiry as u64),
            AttributeValue::UInt(self.revocation_id),
        ]
    }

    /// The canonical self-describing leaves `[i] ‖ encode(value_i)` (8 leaves, no padding).
    pub fn leaves(&self) -> Result<Vec<Leaf>> {
        if self.revocation_id == 0 {
            return Err(PopError::Invalid("revocation_id must be >= 1".into()));
        }
        let leaves = schema().encode_leaves(&self.values()).map_err(|e| PopError::Invalid(format!("attribute encoding: {e:?}")))?;
        debug_assert_eq!(CredentialSchema::pad_leaves_to_pow2(leaves.clone()).len(), NUM_ATTRIBUTES);
        Ok(leaves)
    }
}

/// Builds the Merkle tree over `leaves` with the protocol parameters.
pub fn build_db(leaves: &[Leaf]) -> CredentialDb {
    JZVectorDB::<MT, Leaf>::new(merkle_params(), leaves)
}

/// A signed personhood credential (see the module documentation for the JSON form).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    pub version: u32,
    pub schema_id: String,
    pub attributes: Attributes,
    /// Hex of the 8 leaves (redundant with `attributes`; checked by [`Credential::verify`]).
    pub leaves: Vec<String>,
    /// The Merkle root (a Jubjub point).
    #[serde(with = "crate::encoding::serde_point")]
    pub root: JubjubAffine,
    #[serde(with = "crate::encoding::serde_point")]
    pub issuer_pk: JubjubAffine,
    /// The issuer's Schnorr signature on `issuer_message(root)` (64 bytes: `s LE32 ‖ e`).
    #[serde(with = "crate::encoding::serde_hex_array")]
    pub issuer_signature: [u8; 64],
}

impl Credential {
    /// Assembles and signs a credential (the issuer side of IssuePHC step 3). The caller is the
    /// issuer; see [`crate::issuance::issue`] for the full protocol.
    pub fn sign<R: rand::RngCore + rand::CryptoRng>(
        attributes: Attributes,
        issuer_sk: &JubjubScalar,
        issuer_pk: &JubjubAffine,
        rng: &mut R,
    ) -> Result<Self> {
        let leaves = attributes.leaves()?;
        let db = build_db(&leaves);
        let root = db.commitment();
        let sk = schnorr::SecretKey::<EdwardsProjective> { secret_key: *issuer_sk, public_key: *issuer_pk };
        let sig =
            Schnorr::sign(&schnorr_params(), &sk, &issuer_message(&root), rng).map_err(|e| PopError::Invalid(format!("sign: {e}")))?;
        let cred = Credential {
            version: 1,
            schema_id: String::from_utf8(SCHEMA_ID.to_vec()).expect("ascii"),
            attributes,
            leaves: leaves.iter().map(|l| hex::encode(&l.0)).collect(),
            root,
            issuer_pk: *issuer_pk,
            issuer_signature: signature_to_bytes(&sig),
        };
        cred.verify()?;
        Ok(cred)
    }

    /// The leaves, decoded from hex.
    pub fn leaf_bytes(&self) -> Result<Vec<Leaf>> {
        self.leaves.iter().map(|h| hex::decode(h).map(Leaf).map_err(|e| PopError::Encoding(format!("leaf hex: {e}")))).collect()
    }

    /// The issuer signature.
    pub fn signature(&self) -> Result<Signature> {
        signature_from_bytes(&self.issuer_signature)
    }

    /// Native verification: version and schema id; the leaves are the canonical encoding of the
    /// attributes and decode strictly; the Merkle root of the leaves is `root`; the issuer key is
    /// a valid subgroup point; and the issuer's Schnorr signature on `schema_id ‖ root` verifies.
    pub fn verify(&self) -> Result<()> {
        if self.version != 1 || self.schema_id.as_bytes() != SCHEMA_ID {
            return Err(PopError::Verification(format!("unsupported credential version/schema {} {}", self.version, self.schema_id)));
        }
        let leaves = self.leaf_bytes()?;
        if leaves != self.attributes.leaves()? {
            return Err(PopError::Verification("leaves are not the encoding of the attributes".into()));
        }
        let s = schema();
        for (i, leaf) in leaves.iter().enumerate() {
            let (idx, _) = s.decode_leaf(&leaf.0).map_err(|e| PopError::Verification(format!("leaf {i}: {e:?}")))?;
            if idx != i {
                return Err(PopError::Verification(format!("leaf {i} carries index {idx}")));
            }
        }
        if build_db(&leaves).commitment() != self.root {
            return Err(PopError::Verification("Merkle root mismatch".into()));
        }
        if !is_valid_subgroup_point(&self.issuer_pk) {
            return Err(PopError::Verification("issuer key is not a prime-order subgroup point".into()));
        }
        let ok = Schnorr::verify(&schnorr_params(), &self.issuer_pk, &issuer_message(&self.root), &self.signature()?)
            .map_err(|e| PopError::Verification(format!("signature: {e}")))?;
        if !ok {
            return Err(PopError::Verification("issuer signature does not verify".into()));
        }
        Ok(())
    }

    /// The holder-side check after issuance: the credential verifies, certifies the holder's
    /// Schnorr key (leaf 0) and the pseudonym `x([K]·H(ipk))` of the holder's PRF key (leaf 1).
    pub fn verify_for_holder(&self, holder_pk: &JubjubAffine, prf_key: &JubjubScalar) -> Result<()> {
        self.verify()?;
        if self.attributes.pk != encode_public_key(holder_pk) {
            return Err(PopError::Verification("credential does not certify the holder's key".into()));
        }
        let pseudonym = ddh::evaluate_with_base::<EdwardsConfig>(prf_key, &issuer_prf_base(&self.issuer_pk));
        if self.attributes.pseudonym != fq_to_le32(&pseudonym) {
            return Err(PopError::Verification("credential does not certify the holder's PRF key".into()));
        }
        Ok(())
    }

    /// The Merkle tree of the credential.
    pub fn db(&self) -> Result<CredentialDb> {
        Ok(build_db(&self.leaf_bytes()?))
    }

    /// The opening of leaf `index`.
    pub fn opening(&self, db: &CredentialDb, index: usize) -> Opening {
        Opening { root: db.commitment(), record: db.get_record(index).clone(), path: db.proof(index) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::fq_to_biguint;
    use ark_ff::UniformRand;
    use fp_snark::vector_commitment::bytes::pedersen::verify_proof;

    pub(crate) fn sample_attributes() -> Attributes {
        Attributes {
            pk: [3u8; 32],
            pseudonym: [4u8; 32],
            name: "Alice".into(),
            date_of_birth: Date::parse("1991-03-14").unwrap(),
            citizenship: 2,
            adult_since: 15_048,
            expiry: 21_093,
            revocation_id: 7,
        }
    }

    #[test]
    fn schema_layout() {
        let s = schema();
        assert_eq!(s.id, *b"PHCADA01");
        assert_eq!(s.num_attributes(), NUM_ATTRIBUTES);
        for (name, idx) in [
            ("pk", ATTR_PK),
            ("pseudonym", ATTR_PSEUDONYM),
            ("name", ATTR_NAME),
            ("date_of_birth", ATTR_DATE_OF_BIRTH),
            ("citizenship", ATTR_CITIZENSHIP),
            ("adult_since", ATTR_ADULT_SINCE),
            ("expiry", ATTR_EXPIRY),
            ("revocation_id", ATTR_REVOCATION_ID),
        ] {
            assert_eq!(s.index_of(name), Some(idx));
        }
        let lens: Vec<usize> = (0..8).map(|i| s.leaf_len(i).unwrap()).collect();
        assert_eq!(lens, vec![33, 33, 26, 5, 2, 5, 5, 9]);
        let leaves = sample_attributes().leaves().unwrap();
        assert_eq!(leaves.len(), 8);
        assert_eq!(leaves[ATTR_ADULT_SINCE].0, [&[5u8][..], &15_048u32.to_le_bytes()].concat());
        assert_eq!(leaves[ATTR_EXPIRY].0, [&[6u8][..], &21_093u32.to_le_bytes()].concat());
        assert_eq!(leaves[ATTR_REVOCATION_ID].0, [&[7u8][..], &7u64.to_le_bytes()].concat());
        assert_eq!(CredentialSchema::pad_leaves_to_pow2(leaves.clone()), leaves, "8 leaves need no padding");
        let mut bad = sample_attributes();
        bad.revocation_id = 0;
        assert!(bad.leaves().is_err());
        bad.revocation_id = 1;
        bad.citizenship = 4;
        assert!(bad.leaves().is_err());
        bad.citizenship = 3;
        bad.name = "x".repeat(25);
        assert!(bad.leaves().is_err());
    }

    /// The Merkle parameters are ShowVRC's: (a) the same derivation as zkbk
    /// `tests/common/show_vrc.rs::setup_witness` (first draw of `ChaCha8Rng::from_seed([0; 32])`),
    /// and (b) a known answer produced by running zkbk's ShowVRC code: the root of ShowVRC's honest
    /// credential (leaves and root dumped by the zkbk probe, `out/encodings.json`).
    #[test]
    fn merkle_params_equal_show_vrc_derivation() {
        // (a) the ShowVRC code path, verbatim: rng from seed [0; 32], first call is trusted_setup
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([0u8; 32]);
        let show_vrc = JZVectorCommitmentParams::<MT>::trusted_setup(&mut rng);
        let ours = merkle_params();
        assert_eq!(ours.leaf_crh_params.generators, show_vrc.leaf_crh_params.generators);
        assert_eq!(ours.two_to_one_params.generators, show_vrc.two_to_one_params.generators);
        assert_ne!(ours.leaf_crh_params.generators, ours.two_to_one_params.generators);
        // another seed gives other parameters
        let other = JZVectorCommitmentParams::<MT>::trusted_setup(&mut rand_chacha::ChaCha8Rng::from_seed([1u8; 32]));
        assert_ne!(ours.leaf_crh_params.generators, other.leaf_crh_params.generators);

        // (b) known answer from zkbk ShowVRC (schema PHC/v1, 7 attributes + 1 padding leaf)
        let leaves: Vec<Leaf> = [
            "00a46cf507a152df390f0411dada097258146a8764de8ae07fbd14dce71cbbd645",
            "01c56444281258d179227f88388ad7abeed63e2b7cdac3d0c3c97b8e95a75a2643",
            "0205416c696365000000000000000000000000000000",
            "0300",
            "04aace2f01",
            "0500",
            "06f5bb540000",
            "ff07",
        ]
        .iter()
        .map(|h| Leaf(hex::decode(h).unwrap()))
        .collect();
        let root = build_db(&leaves).commitment();
        assert_eq!(
            fq_to_biguint(&root.x).to_str_radix(10),
            "50226745932968325005435703587640773561302101330470268292379515223773692449458"
        );
        assert_eq!(fq_to_biguint(&root.y).to_str_radix(10), "5570059194524563063303767822178535621296324993749013154283114669726859929036");
    }

    #[test]
    fn sign_verify_and_json_roundtrip() {
        // test-only fixed seed
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([21u8; 32]);
        let (ipk, isk) = Schnorr::keygen(&schnorr_params(), &mut rng).unwrap();
        let attrs = sample_attributes();
        let cred = Credential::sign(attrs.clone(), &isk.secret_key, &ipk, &mut rng).unwrap();
        cred.verify().unwrap();
        // issuer message layout
        let msg = issuer_message(&cred.root);
        assert_eq!(msg.len(), 72);
        assert_eq!(&msg[..8], b"PHCADA01");

        let json = serde_json::to_string_pretty(&cred).unwrap();
        let back: Credential = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cred);
        back.verify().unwrap();

        // openings verify natively against the root, at their positions
        let db = cred.db().unwrap();
        for i in 0..8 {
            let o = cred.opening(&db, i);
            assert!(verify_proof(&merkle_params(), &cred.root, &o.record, &o.path));
            assert_eq!(o.path.leaf_index, i);
        }

        // tampering is detected
        let mut t = cred.clone();
        t.attributes.expiry += 1;
        assert!(t.verify().is_err(), "attributes no longer match the leaves");
        let mut t = cred.clone();
        t.attributes.expiry += 1;
        t.leaves = t.attributes.leaves().unwrap().iter().map(|l| hex::encode(&l.0)).collect();
        assert!(t.verify().is_err(), "root no longer matches");
        let mut t = cred.clone();
        t.issuer_signature[40] ^= 1;
        assert!(t.verify().is_err(), "bad signature");
        let mut t = cred.clone();
        t.issuer_pk = (ipk + ipk).into();
        assert!(t.verify().is_err(), "other issuer");
        let mut t = cred.clone();
        t.schema_id = "PHC/v1\0\0".into();
        assert!(t.verify().is_err());
    }

    #[test]
    fn holder_checks() {
        // test-only fixed seed
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([22u8; 32]);
        let (ipk, isk) = Schnorr::keygen(&schnorr_params(), &mut rng).unwrap();
        let (hpk, _hsk) = Schnorr::keygen(&schnorr_params(), &mut rng).unwrap();
        let k = JubjubScalar::rand(&mut rng);
        let p_u = (issuer_prf_base(&ipk) * k).into();
        let mut attrs = sample_attributes();
        attrs.pk = encode_public_key(&hpk);
        attrs.pseudonym = pseudonym_bytes(&p_u);
        let cred = Credential::sign(attrs, &isk.secret_key, &ipk, &mut rng).unwrap();
        cred.verify_for_holder(&hpk, &k).unwrap();
        assert!(cred.verify_for_holder(&hpk, &(k + JubjubScalar::from(1u64))).is_err());
        assert!(cred.verify_for_holder(&ipk, &k).is_err());
    }

    /// `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x))` (SPEC §2.3, v1.1): the definition byte for
    /// byte, a prime-order point, a function of `ipk.x` only, not the v1 base (zkbk's BLAKE2b-512
    /// `ddh::hash_to_curve(encode_public_key(ipk))`), and the hint the registry checks verifies to
    /// it.
    #[test]
    fn issuer_prf_base_is_the_b256_hash_of_the_tagged_key() {
        use crate::encoding::fq_to_biguint;
        use crate::h2c::verify_hint;
        // test-only fixed seed
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([23u8; 32]);
        for _ in 0..20 {
            let (ipk, _) = Schnorr::keygen(&schnorr_params(), &mut rng).unwrap();
            let input = issuer_prf_base_input(&ipk);
            assert_eq!(input.len(), 49);
            assert_eq!(&input[..17], b"CIP179-POP/ipk/v1");
            assert_eq!(&input[17..], &fq_to_le32(&ipk.x));
            let h = issuer_prf_base(&ipk);
            assert_eq!(h, hash_to_curve_b256(&[T_IPK, &fq_to_le32(&ipk.x)].concat()));
            assert!(is_valid_subgroup_point(&h));
            assert_ne!(h, ddh::hash_to_curve::<EdwardsConfig>(&encode_public_key(&ipk)), "not the SPEC v1 base");
            // the twin (x, −y) has the same base: only ipk.x enters H(ipk), as only ipk.x enters
            // the circuit (public input 0)
            assert_eq!(issuer_prf_base(&JubjubAffine::new_unchecked(ipk.x, -ipk.y)), h);
            // the registry's hint
            let (h2, hint) = issuer_prf_base_with_hint(&ipk).unwrap();
            assert_eq!(h2, h);
            assert_eq!(verify_hint(&input, &hint), Some((fq_to_biguint(&h.x), fq_to_biguint(&h.y))));
            // the hint is bound to the key: it does not verify for another issuer's input
            let (other, _) = Schnorr::keygen(&schnorr_params(), &mut rng).unwrap();
            assert!(verify_hint(&issuer_prf_base_input(&other), &hint).is_none());
        }
    }

    #[test]
    fn schnorr_params_are_zkbk_setup() {
        let p = Schnorr::setup(&mut rand::thread_rng()).unwrap();
        assert_eq!(p.generator, schnorr_params().generator);
        assert!(p.salt.is_none());
    }
}
