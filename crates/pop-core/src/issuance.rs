//! PHC issuance (SPEC §3.1; [CGLMPS26] Fig. 3 `IssuePHC`, §9.1 Schnorr instantiation of
//! `π_NIZK,PRF`).
//!
//! 1. Holder: `K ←$ Z_ℓ` (`ddh::keygen`), a holder Schnorr key pair, `P_U = [K]·H(ipk)` with
//!    `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x))`, `k_U = x(P_U)` ([`HolderSecrets`],
//!    [`IssueRequest::new`]).
//! 2. Holder → issuer: `P_U`, `pk_U`, requested attributes, real-world identifier, and two proofs
//!    (`enc` = zkbk `utils::serialize`, uncompressed `x ‖ y`):
//!    * `π_PRF = (R, s)` with `R = [ρ]·H(ipk)`,
//!      `c = int_le(B512(T_POK ‖ enc(ipk) ‖ enc(H(ipk)) ‖ enc(P_U) ‖ enc(pk_U) ‖ enc(R))) mod ℓ`,
//!      `s = ρ + c·K mod ℓ` ([`PokPrf`]);
//!    * `π_pk`: a zkbk Schnorr signature under `sk_U` on `T_POK_PK ‖ enc(ipk) ‖ enc(P_U) ‖
//!      enc(pk_U)` ([`PokPk`]; the paper's `NIZK_pk`).
//! 3. Issuer ([`issue`]): `P_U` and `pk_U` are non-identity points of the prime-order subgroup;
//!    verify `π_PRF` (`[s]·H(ipk) = R + [c]·P_U`) and `π_pk`; the PAV oracle ([`MockPav`]: one
//!    `P_U` per real-world identifier, a known identifier only renews); assign `revocation_id`,
//!    `adult_since`, `expiry`; sign; **persist the PAV state, then deliver**: [`issue`] saves the
//!    state before it returns the credential.
//!
//! JSON file formats (scalars `BE32` hex, Jubjub points compressed 32-byte hex, signatures 64-byte
//! hex `s LE32 ‖ e`, see [`crate::encoding`]; load and save with [`crate::files::JsonFile`]):
//! * issuer secret ([`IssuerSecret`]): `{"version":1,"sk":"<scalar>","pk":"<point>"}`;
//! * issuer public ([`IssuerPublic`]): `{"version":1,"pk":"<point>","prf_base":"<point>"}`
//!   (`prf_base = H(ipk)`);
//! * holder secrets ([`HolderSecrets`]):
//!   `{"version":1,"prf_key":"<scalar>","sk":"<scalar>","pk":"<point>"}`;
//! * issuance request ([`IssueRequest`], version 2 since SPEC v1.1 added `π_pk`):
//!   `{"version":2,"issuer_pk","prf_point","holder_pk","attributes":{"name","date_of_birth":
//!   "YYYY-MM-DD","citizenship"},"identifier","pok_prf":{"r":"<point>","s":"<scalar>"},
//!   "pok_pk":"<signature>"}`;
//! * PAV state ([`MockPav`], version 2 since SPEC v1.1 records `P_U`):
//!   `{"version":2,"next_revocation_id":n,"records":{"<identifier>":{"prf_point":"<point>",
//!   "revocation_id":id},…}}`.
//!
//! [CGLMPS26]: https://eprint.iacr.org/2026/333

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::{EdwardsConfig, EdwardsProjective};
use ark_ff::{PrimeField, UniformRand, Zero};
use fp_snark::prf::ddh;
use fp_snark::signature::{schnorr, SignatureScheme};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::consts::{CITIZENSHIP_CARDINALITY, NAME_MAX_LEN, SIGNATURE_LEN, T_POK, T_POK_PK};
use crate::credential::{
    issuer_prf_base, issuer_prf_base_with_hint, pseudonym_bytes, schnorr_params, signature_from_bytes, signature_to_bytes, Attributes,
    Credential, Schnorr,
};
use crate::encoding::{blake2b_512, encode_public_key, is_valid_subgroup_point, jubjub_uncompressed};
use crate::h2c::H2CHint;
use crate::statement::{adult_since, Date};
use crate::{JubjubAffine, JubjubScalar, PopError, Result};

/// Version of the [`IssueRequest`] file format (2: SPEC v1.1 added `π_pk`).
pub const ISSUE_REQUEST_VERSION: u32 = 2;
/// Version of the [`MockPav`] state file format (2: SPEC v1.1 records `identifier → (P_U,
/// revocation_id)`).
pub const PAV_VERSION: u32 = 2;

/// An issuer's Schnorr key pair (secret file).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerSecret {
    pub version: u32,
    #[serde(with = "crate::encoding::serde_scalar")]
    pub sk: JubjubScalar,
    #[serde(with = "crate::encoding::serde_point")]
    pub pk: JubjubAffine,
}

impl IssuerSecret {
    /// A fresh issuer key (zkbk `Schnorr::keygen`). Production callers pass `OsRng`.
    ///
    /// A key whose `H(ipk)` has no on-chain hint (the search passes counter 32 or meets a
    /// small-order point it cannot prove skipped: probability `≈ 2⁻³³`, see [`crate::h2c`]) could
    /// never be registered (SPEC §6.1), and `sk = 0` gives the identity; such keys are discarded
    /// and another one is drawn.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        loop {
            let (pk, sk) = Schnorr::keygen(&schnorr_params(), rng).expect("keygen is infallible");
            if !sk.secret_key.is_zero() && issuer_prf_base_with_hint(&pk).is_ok() {
                return IssuerSecret { version: 1, sk: sk.secret_key, pk };
            }
        }
    }

    /// The public part.
    pub fn public(&self) -> IssuerPublic {
        IssuerPublic::new(self.pk)
    }

    /// Checks `sk ≠ 0` and `pk = [sk]·G` (so `pk` is a non-identity point of the prime-order
    /// subgroup).
    pub fn check(&self) -> Result<()> {
        if self.sk.is_zero() || (JubjubAffine::generator() * self.sk).into_affine() != self.pk {
            return Err(PopError::Invalid("issuer secret key does not match its public key".into()));
        }
        Ok(())
    }

    /// The zkbk secret-key struct for signing.
    pub fn schnorr_secret_key(&self) -> schnorr::SecretKey<EdwardsProjective> {
        schnorr::SecretKey { secret_key: self.sk, public_key: self.pk }
    }
}

/// An issuer's public identity: `ipk` and `H(ipk)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerPublic {
    pub version: u32,
    #[serde(with = "crate::encoding::serde_point")]
    pub pk: JubjubAffine,
    /// `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x))` ([`crate::credential::issuer_prf_base`]).
    #[serde(with = "crate::encoding::serde_point")]
    pub prf_base: JubjubAffine,
}

impl IssuerPublic {
    pub fn new(pk: JubjubAffine) -> Self {
        IssuerPublic { version: 1, pk, prf_base: issuer_prf_base(&pk) }
    }

    /// Checks that `pk` is a non-identity point of the prime-order subgroup and that
    /// `prf_base = H(ipk)` exactly. Any other base, including public ones inside the prime-order
    /// subgroup such as `−H(ipk)`, would give every holder of the issuer extra nullifiers (see
    /// [`crate::circuit`]). Since SPEC v1.1 the registry script enforces `prf_base = H(ipk)` for
    /// every entry at registration, from the hint of [`IssuerPublic::prf_hint`] (SPEC §6.1), so for
    /// registry data this check is defence in depth; it also covers what the chain does not check
    /// (subgroup membership of `ipk`).
    pub fn check(&self) -> Result<()> {
        if !is_valid_subgroup_point(&self.pk) {
            return Err(PopError::Invalid("issuer key is not a non-identity point of the prime-order subgroup".into()));
        }
        if self.prf_base != issuer_prf_base(&self.pk) {
            return Err(PopError::Invalid("prf_base != H(ipk)".into()));
        }
        Ok(())
    }

    /// The hint of `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x))` that the registry's
    /// `Register { seed, prf_hint }` redeemer carries (SPEC §6.1): the script recomputes the
    /// digests from the datum's `ipk_x` and accepts the entry only if the hint yields exactly
    /// `(prf_base_x, prf_base_y)`. Errors if `prf_base` is not `H(ipk)` (the registry would refuse
    /// the entry) or in the negligible no-hint cases ([`IssuerSecret::generate`] avoids them).
    pub fn prf_hint(&self) -> Result<H2CHint> {
        let (base, hint) = issuer_prf_base_with_hint(&self.pk)?;
        if base != self.prf_base {
            return Err(PopError::Invalid("prf_base != H(ipk): the registry would refuse this entry".into()));
        }
        Ok(hint)
    }
}

/// The holder's secrets: the PRF key `K` and the holder Schnorr key pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderSecrets {
    pub version: u32,
    /// `K` (`ddh::keygen`).
    #[serde(with = "crate::encoding::serde_scalar")]
    pub prf_key: JubjubScalar,
    #[serde(with = "crate::encoding::serde_scalar")]
    pub sk: JubjubScalar,
    #[serde(with = "crate::encoding::serde_point")]
    pub pk: JubjubAffine,
}

impl HolderSecrets {
    /// Fresh holder secrets. Production callers pass `OsRng`.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let prf_key = ddh::keygen::<EdwardsConfig, _>(rng);
        let (pk, sk) = Schnorr::keygen(&schnorr_params(), rng).expect("keygen is infallible");
        HolderSecrets { version: 1, prf_key, sk: sk.secret_key, pk }
    }

    /// The zkbk secret-key struct for signing.
    pub fn schnorr_secret_key(&self) -> schnorr::SecretKey<EdwardsProjective> {
        schnorr::SecretKey { secret_key: self.sk, public_key: self.pk }
    }

    /// `P_U = [K]·H(ipk)`. It depends only on `K` and the issuer, so a renewal request built from
    /// the same secrets carries the same `P_U` (SPEC §3.1).
    pub fn prf_point(&self, issuer_pk: &JubjubAffine) -> JubjubAffine {
        (issuer_prf_base(issuer_pk) * self.prf_key).into_affine()
    }

    /// Checks `pk = [sk]·G`.
    pub fn check(&self) -> Result<()> {
        if (JubjubAffine::generator() * self.sk).into_affine() != self.pk {
            return Err(PopError::Invalid("holder secret key does not match its public key".into()));
        }
        Ok(())
    }
}

/// `π_PRF = (R, s)`: a Schnorr proof of knowledge of `K` with `P_U = [K]·H(ipk)` (SPEC §3.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PokPrf {
    #[serde(with = "crate::encoding::serde_point")]
    pub r: JubjubAffine,
    #[serde(with = "crate::encoding::serde_scalar")]
    pub s: JubjubScalar,
}

/// The Fiat–Shamir challenge
/// `c = int_le(B512(T_POK ‖ enc(ipk) ‖ enc(H(ipk)) ‖ enc(P_U) ‖ enc(pk_U) ‖ enc(R))) mod ℓ`.
pub fn pok_challenge(ipk: &JubjubAffine, h_ipk: &JubjubAffine, p_u: &JubjubAffine, pk_u: &JubjubAffine, r: &JubjubAffine) -> JubjubScalar {
    let digest = blake2b_512(&[
        T_POK,
        &jubjub_uncompressed(ipk),
        &jubjub_uncompressed(h_ipk),
        &jubjub_uncompressed(p_u),
        &jubjub_uncompressed(pk_u),
        &jubjub_uncompressed(r),
    ]);
    JubjubScalar::from_le_bytes_mod_order(&digest)
}

impl PokPrf {
    /// Proves knowledge of `K` for `P_U = [K]·H(ipk)`, bound to `ipk` and `pk_U`.
    pub fn prove<R: RngCore + CryptoRng>(ipk: &JubjubAffine, prf_key: &JubjubScalar, pk_u: &JubjubAffine, rng: &mut R) -> Self {
        let h = issuer_prf_base(ipk);
        let p_u = (h * prf_key).into_affine();
        let rho = JubjubScalar::rand(rng);
        let r = (h * rho).into_affine();
        let c = pok_challenge(ipk, &h, &p_u, pk_u, &r);
        PokPrf { r, s: rho + c * prf_key }
    }

    /// Verifies `[s]·H(ipk) = R + [c]·P_U`, after checking that `P_U` is in the prime-order
    /// subgroup and not the identity.
    pub fn verify(&self, ipk: &JubjubAffine, p_u: &JubjubAffine, pk_u: &JubjubAffine) -> Result<()> {
        if !is_valid_subgroup_point(p_u) {
            return Err(PopError::Verification("P_U is not a non-identity point of the prime-order subgroup".into()));
        }
        if !self.r.is_on_curve() {
            return Err(PopError::Verification("R is not on the curve".into()));
        }
        let h = issuer_prf_base(ipk);
        let c = pok_challenge(ipk, &h, p_u, pk_u, &self.r);
        if (h * self.s).into_affine() != (self.r.into_group() + *p_u * c).into_affine() {
            return Err(PopError::Verification("π_PRF does not verify".into()));
        }
        Ok(())
    }
}

/// The message of `π_pk`: `T_POK_PK ‖ enc(ipk) ‖ enc(P_U) ‖ enc(pk_U)` (SPEC §3.1; `enc` = zkbk
/// `utils::serialize`, uncompressed `x ‖ y`), 26 + 3·64 = 218 bytes. Holder keys also sign
/// `LE32(statement)` (32 bytes, inside the circuit); the lengths differ, so neither signature can
/// stand in for the other.
pub fn pok_pk_message(ipk: &JubjubAffine, p_u: &JubjubAffine, pk_u: &JubjubAffine) -> Vec<u8> {
    [T_POK_PK, &jubjub_uncompressed(ipk), &jubjub_uncompressed(p_u), &jubjub_uncompressed(pk_u)].concat()
}

/// `π_pk` (SPEC §3.1; the paper's `NIZK_pk`): the holder's zkbk Schnorr signature under `sk_U` on
/// [`pok_pk_message`], 64 bytes `s LE32 ‖ e`. A Schnorr signature is a proof of knowledge of
/// `sk_U` in the random-oracle model; the message binds it to the issuer, `P_U` and `pk_U`, so it
/// cannot be moved to a request with another `P_U` or for another issuer. Without it, an issuer
/// could be asked to certify a key `pk_U` whose secret the applicant does not hold. JSON: hex.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PokPk(#[serde(with = "crate::encoding::serde_hex_array")] pub [u8; SIGNATURE_LEN]);

impl PokPk {
    /// Signs [`pok_pk_message`]`(ipk, P_U, pk_U)` with the holder's Schnorr key (`P_U` and `pk_U`
    /// from `holder`).
    pub fn prove<R: RngCore + CryptoRng>(holder: &HolderSecrets, ipk: &JubjubAffine, rng: &mut R) -> Self {
        let msg = pok_pk_message(ipk, &holder.prf_point(ipk), &holder.pk);
        let sig = Schnorr::sign(&schnorr_params(), &holder.schnorr_secret_key(), &msg, rng).expect("zkbk Schnorr::sign never fails");
        PokPk(signature_to_bytes(&sig))
    }

    /// Verifies the signature under `pk_U`, after checking that `pk_U` is a non-identity point of
    /// the prime-order subgroup: zkbk's `Schnorr::verify` does not check the key, and under the
    /// identity anyone can sign anything (test `pok_pk_accepts_honest_and_rejects_forgeries`).
    /// The 64 bytes must decode canonically (`s < ℓ`).
    pub fn verify(&self, ipk: &JubjubAffine, p_u: &JubjubAffine, pk_u: &JubjubAffine) -> Result<()> {
        if !is_valid_subgroup_point(pk_u) {
            return Err(PopError::Verification("pk_U is not a non-identity point of the prime-order subgroup".into()));
        }
        let sig = signature_from_bytes(&self.0)?;
        let ok = Schnorr::verify(&schnorr_params(), pk_u, &pok_pk_message(ipk, p_u, pk_u), &sig)
            .map_err(|e| PopError::Verification(format!("π_pk: {e}")))?;
        if !ok {
            return Err(PopError::Verification("π_pk does not verify".into()));
        }
        Ok(())
    }
}

/// The attributes the holder asks to be certified (the issuer checks them through the PAV
/// oracle).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedAttributes {
    pub name: String,
    pub date_of_birth: Date,
    pub citizenship: u8,
}

/// The holder → issuer message of IssuePHC (SPEC §3.1 step 2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueRequest {
    /// [`ISSUE_REQUEST_VERSION`].
    pub version: u32,
    /// The issuer this request is for (`ipk`; bound into both proofs).
    #[serde(with = "crate::encoding::serde_point")]
    pub issuer_pk: JubjubAffine,
    /// `P_U = [K]·H(ipk)`.
    #[serde(with = "crate::encoding::serde_point")]
    pub prf_point: JubjubAffine,
    /// `pk_U`, the holder's Schnorr key.
    #[serde(with = "crate::encoding::serde_point")]
    pub holder_pk: JubjubAffine,
    pub attributes: RequestedAttributes,
    /// Real-world identifier evidence (mock: any string unique per person).
    pub identifier: String,
    /// `π_PRF`: knowledge of `K`.
    pub pok_prf: PokPrf,
    /// `π_pk`: knowledge of `sk_U`.
    pub pok_pk: PokPk,
}

impl IssueRequest {
    /// Builds the request (holder side). A renewal request is built the same way from the same
    /// holder secrets: `P_U` depends only on `K` and the issuer.
    pub fn new<R: RngCore + CryptoRng>(
        holder: &HolderSecrets,
        issuer_pk: &JubjubAffine,
        attributes: RequestedAttributes,
        identifier: &str,
        rng: &mut R,
    ) -> Self {
        IssueRequest {
            version: ISSUE_REQUEST_VERSION,
            issuer_pk: *issuer_pk,
            prf_point: holder.prf_point(issuer_pk),
            holder_pk: holder.pk,
            attributes,
            identifier: identifier.to_string(),
            pok_prf: PokPrf::prove(issuer_pk, &holder.prf_key, &holder.pk, rng),
            pok_pk: PokPk::prove(holder, issuer_pk, rng),
        }
    }

    /// The issuer's cryptographic checks of SPEC §3.1 step 3: `P_U` and `pk_U` are non-identity
    /// points of the prime-order subgroup, `π_PRF` and `π_pk` verify.
    pub fn verify_proofs(&self) -> Result<()> {
        if !is_valid_subgroup_point(&self.prf_point) {
            return Err(PopError::Verification("P_U is not a non-identity point of the prime-order subgroup".into()));
        }
        // pk_U must be a usable signature key: the circuit binds leaf 0 to a subgroup point
        if !is_valid_subgroup_point(&self.holder_pk) {
            return Err(PopError::Verification("pk_U is not a non-identity point of the prime-order subgroup".into()));
        }
        self.pok_prf.verify(&self.issuer_pk, &self.prf_point, &self.holder_pk)?;
        self.pok_pk.verify(&self.issuer_pk, &self.prf_point, &self.holder_pk)
    }
}

/// What the mock PAV oracle records for an identifier (SPEC §3.1): the certified `P_U` and the
/// credential's `revocation_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PavRecord {
    /// `P_U = [K]·H(ipk)` (compressed point hex).
    #[serde(with = "crate::encoding::serde_point")]
    pub prf_point: JubjubAffine,
    pub revocation_id: u64,
}

/// The PAV oracle's verdict on a request ([`MockPav::admission`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// An identifier never seen before: a fresh `revocation_id`.
    New { revocation_id: u64 },
    /// A known identifier with the same `P_U`: a renewal (the same `K`, hence the same
    /// nullifiers) keeping the identifier's `revocation_id`.
    Renewal { revocation_id: u64 },
}

impl Admission {
    pub fn revocation_id(&self) -> u64 {
        match self {
            Admission::New { revocation_id } | Admission::Renewal { revocation_id } => *revocation_id,
        }
    }
}

/// Mock personhood-attribute-validation (PAV) oracle, a stand-in for the paper's `O_I` (§4) that
/// validates nothing but uniqueness: **one PRF key per real-world identifier** (SPEC §3.1,
/// Sybil model 0). It records `identifier → (P_U, revocation_id)` in a JSON file.
///
/// The nullifier `x([K]·H(ctx))` depends only on the holder's PRF key `K`, so each credential
/// with a different `K` would be a further vote in every survey. Hence:
/// * a new identifier is admitted with a fresh `revocation_id`;
/// * a known identifier is admitted only as a **renewal**: the same `P_U` (for this issuer, the
///   same `K` and the same nullifiers), keeping its `revocation_id`; the new credential has a new
///   `expiry` and may certify a new holder Schnorr key `pk_U` (key rotation is harmless: the
///   votes are bound to `K`);
/// * a known identifier with another `P_U` is refused.
///
/// A `P_U` that is already recorded for another identifier is admitted (one person presenting
/// two identifiers, e.g. after a passport change): it certifies the same `K` again, which adds no
/// nullifier. Revocation by `revocation_id` (SPEC §4, phase 2) would then have to revoke both
/// ids.
///
/// One issuer process at a time: the file is not locked, and two processes issuing concurrently
/// from the same state file could each save a state without the other's new record, which would
/// let a forgotten identifier be admitted again with another `P_U`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockPav {
    /// [`PAV_VERSION`].
    pub version: u32,
    /// The `revocation_id` of the next new identifier (ids start at 1).
    pub next_revocation_id: u64,
    /// `identifier → (P_U, revocation_id)`.
    pub records: BTreeMap<String, PavRecord>,
    #[serde(skip)]
    path: Option<PathBuf>,
}

impl MockPav {
    /// An in-memory oracle (nothing persisted; [`MockPav::save`] is a no-op).
    pub fn in_memory() -> Self {
        MockPav { version: PAV_VERSION, next_revocation_id: 1, records: BTreeMap::new(), path: None }
    }

    /// Loads the oracle state from `path` (checked: version, revocation ids distinct and below
    /// `next_revocation_id`, valid `P_U`s), or, if the file does not exist, starts an empty state
    /// that [`MockPav::save`] will write there.
    pub fn open(path: &Path) -> Result<Self> {
        let mut pav = if path.exists() {
            let pav: MockPav = crate::files::read_json(path)?;
            pav.check().map_err(|e| PopError::in_file(path, e))?;
            pav
        } else {
            MockPav::in_memory()
        };
        pav.path = Some(path.to_path_buf());
        Ok(pav)
    }

    /// The file this state is persisted to (`None` in memory).
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn check(&self) -> Result<()> {
        if self.version != PAV_VERSION {
            return Err(PopError::Pav(format!("unsupported PAV state version {} (expected {PAV_VERSION})", self.version)));
        }
        if self.next_revocation_id == 0 {
            return Err(PopError::Pav("next_revocation_id must be >= 1".into()));
        }
        let mut ids = BTreeSet::new();
        for (identifier, r) in &self.records {
            if identifier.is_empty() || r.revocation_id == 0 || r.revocation_id >= self.next_revocation_id || !ids.insert(r.revocation_id) {
                return Err(PopError::Pav(format!("inconsistent record for identifier {identifier:?}")));
            }
            if !is_valid_subgroup_point(&r.prf_point) {
                return Err(PopError::Pav(format!("record for identifier {identifier:?} has an invalid P_U")));
            }
        }
        Ok(())
    }

    /// Writes the state back to the file it was opened from, atomically and synced to disk
    /// ([`crate::files::write_atomic`]); a no-op in memory.
    pub fn save(&self) -> Result<()> {
        match &self.path {
            Some(p) => crate::files::write_json(p, self, false),
            None => Ok(()),
        }
    }

    /// The record of `identifier`, if any.
    pub fn record(&self, identifier: &str) -> Option<&PavRecord> {
        self.records.get(identifier)
    }

    /// Whether `identifier` already holds a credential.
    pub fn is_used(&self, identifier: &str) -> bool {
        self.records.contains_key(identifier)
    }

    /// The verdict for a request by `identifier` with `P_U = prf_point`, without recording
    /// anything: [`Admission::New`], [`Admission::Renewal`], or an error if the identifier is
    /// empty or already holds a credential for another `P_U`.
    pub fn admission(&self, identifier: &str, prf_point: &JubjubAffine) -> Result<Admission> {
        if identifier.is_empty() {
            return Err(PopError::Pav("empty identifier".into()));
        }
        match self.records.get(identifier) {
            None => Ok(Admission::New { revocation_id: self.next_revocation_id }),
            Some(r) if r.prf_point == *prf_point => Ok(Admission::Renewal { revocation_id: r.revocation_id }),
            Some(r) => Err(PopError::Pav(format!(
                "identifier already holds a credential for another PRF key (revocation_id {}); only a renewal with the same P_U is accepted",
                r.revocation_id
            ))),
        }
    }

    /// Records the verdict of [`MockPav::admission`] (in memory; call [`MockPav::save`] to
    /// persist).
    pub fn admit(&mut self, identifier: &str, prf_point: &JubjubAffine) -> Result<Admission> {
        let admission = self.admission(identifier, prf_point)?;
        if let Admission::New { revocation_id } = admission {
            self.records.insert(identifier.to_string(), PavRecord { prf_point: *prf_point, revocation_id });
            self.next_revocation_id += 1;
        }
        Ok(admission)
    }
}

/// Issuance policy parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuePolicy {
    /// Day number of issuance.
    pub today: u32,
    /// The credential is valid for days `today ..= today + validity_days` (`expiry` = last valid
    /// day).
    pub validity_days: u32,
}

/// The issuer side of IssuePHC (SPEC §3.1 step 3): checks the request (version, issuer,
/// [`IssueRequest::verify_proofs`], attributes), consults the PAV oracle
/// ([`MockPav::admission`]: new identifier, renewal with the same `P_U`, or refusal), derives
/// `adult_since` from the date of birth ([`crate::statement::adult_since`]) and `expiry` from the
/// policy, signs, and **persists the PAV state before returning the credential** (persist, then
/// deliver).
///
/// The new PAV state replaces `*pav` only after [`MockPav::save`] succeeded; if the save fails
/// the credential is dropped, an error is returned and `*pav` is unchanged. In the opposite order
/// a crash or a failed save after delivery would forget the identifier, and the same person could
/// obtain a second credential with a fresh `K`, i.e. a second nullifier in every survey. (A crash
/// after the save but before delivery costs nothing: the holder asks again with the same `P_U`,
/// which is a renewal.) A renewal leaves the state as it was, but is saved all the same.
pub fn issue<R: RngCore + CryptoRng>(
    issuer: &IssuerSecret,
    request: &IssueRequest,
    pav: &mut MockPav,
    policy: IssuePolicy,
    rng: &mut R,
) -> Result<Credential> {
    issuer.check()?;
    if request.version != ISSUE_REQUEST_VERSION {
        return Err(PopError::Invalid(format!("unsupported request version {} (expected {ISSUE_REQUEST_VERSION})", request.version)));
    }
    if request.issuer_pk != issuer.pk {
        return Err(PopError::Invalid("request is for another issuer".into()));
    }
    request.verify_proofs()?;
    let a = &request.attributes;
    if a.name.len() > NAME_MAX_LEN as usize {
        return Err(PopError::Invalid(format!("name longer than {NAME_MAX_LEN} bytes")));
    }
    if a.citizenship as u16 >= CITIZENSHIP_CARDINALITY {
        return Err(PopError::Invalid(format!("citizenship must be < {CITIZENSHIP_CARDINALITY}")));
    }
    let adult_since = adult_since(&a.date_of_birth)?;
    let expiry = policy.today.checked_add(policy.validity_days).ok_or_else(|| PopError::Invalid("expiry overflows 32 bits".into()))?;
    // the PAV oracle (read-only here: nothing is recorded if a later step fails)
    let admission = pav.admission(&request.identifier, &request.prf_point)?;
    let attributes = Attributes {
        pk: encode_public_key(&request.holder_pk),
        pseudonym: pseudonym_bytes(&request.prf_point),
        name: a.name.clone(),
        date_of_birth: a.date_of_birth,
        citizenship: a.citizenship,
        adult_since,
        expiry,
        revocation_id: admission.revocation_id(),
    };
    let credential = Credential::sign(attributes, &issuer.sk, &issuer.pk, rng)?;
    // persist, then deliver
    let mut next = pav.clone();
    let recorded = next.admit(&request.identifier, &request.prf_point)?;
    debug_assert_eq!(recorded, admission);
    next.save()?;
    *pav = next;
    Ok(credential)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statement::days_from_civil;
    use rand::SeedableRng;

    fn setup() -> (rand_chacha::ChaCha8Rng, IssuerSecret, HolderSecrets) {
        // test-only fixed seed
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([31u8; 32]);
        let issuer = IssuerSecret::generate(&mut rng);
        let holder = HolderSecrets::generate(&mut rng);
        (rng, issuer, holder)
    }

    fn attrs() -> RequestedAttributes {
        RequestedAttributes { name: "Alice".into(), date_of_birth: Date::parse("2000-02-29").unwrap(), citizenship: 1 }
    }

    fn policy(y: i64, m: u32, d: u32) -> IssuePolicy {
        IssuePolicy { today: days_from_civil(y, m, d) as u32, validity_days: 365 }
    }

    /// `(0, −1)`, the point of order 2.
    fn t2() -> JubjubAffine {
        JubjubAffine::new_unchecked(crate::Fq::from(0u64), -crate::Fq::from(1u64))
    }

    #[test]
    fn pok_prf_accepts_honest_and_rejects_forgeries() {
        let (mut rng, issuer, holder) = setup();
        let p_u = holder.prf_point(&issuer.pk);
        let pok = PokPrf::prove(&issuer.pk, &holder.prf_key, &holder.pk, &mut rng);
        pok.verify(&issuer.pk, &p_u, &holder.pk).unwrap();
        // the challenge is the BLAKE2b-512 transcript of SPEC §3.1, with H(ipk) of SPEC v1.1
        let h = issuer_prf_base(&issuer.pk);
        assert_eq!(h, crate::h2c::hash_to_curve_b256(&[crate::consts::T_IPK, &encode_public_key(&issuer.pk)[..]].concat()));
        let c = pok_challenge(&issuer.pk, &h, &p_u, &holder.pk, &pok.r);
        let mut t = T_POK.to_vec();
        for p in [&issuer.pk, &h, &p_u, &holder.pk, &pok.r] {
            t.extend_from_slice(&fp_snark::utils::serialize(p));
        }
        assert_eq!(t.len(), T_POK.len() + 5 * 64);
        assert_eq!(c, JubjubScalar::from_le_bytes_mod_order(&blake2b_512(&[&t])));
        // tampering
        let mut bad = pok.clone();
        bad.s += JubjubScalar::from(1u64);
        assert!(bad.verify(&issuer.pk, &p_u, &holder.pk).is_err());
        assert!(pok.verify(&issuer.pk, &p_u, &issuer.pk).is_err(), "bound to pk_U");
        let other = IssuerSecret::generate(&mut rng);
        assert!(pok.verify(&other.pk, &p_u, &holder.pk).is_err(), "bound to ipk");
        let p_other = (h * (holder.prf_key + JubjubScalar::from(1u64))).into_affine();
        assert!(pok.verify(&issuer.pk, &p_other, &holder.pk).is_err(), "bound to P_U");
        // P_U = identity, or outside the subgroup, is rejected before the equation
        assert!(pok.verify(&issuer.pk, &JubjubAffine::zero(), &holder.pk).is_err());
        let p_torsion = (p_u.into_group() + t2().into_group()).into_affine();
        assert!(p_torsion.is_on_curve() && !p_torsion.is_in_correct_subgroup_assuming_on_curve());
        assert!(pok.verify(&issuer.pk, &p_torsion, &holder.pk).is_err());
    }

    /// `π_pk` (SPEC §3.1): the message layout, the binding to `ipk`, `P_U` and `pk_U`, and why the
    /// key check matters: under the identity key a "signature" is computable without any secret
    /// and zkbk's `Schnorr::verify` accepts it.
    #[test]
    fn pok_pk_accepts_honest_and_rejects_forgeries() {
        let (mut rng, issuer, holder) = setup();
        let p_u = holder.prf_point(&issuer.pk);
        let pok = PokPk::prove(&holder, &issuer.pk, &mut rng);
        pok.verify(&issuer.pk, &p_u, &holder.pk).unwrap();
        // the definition: a zkbk Schnorr signature on T_POK_PK ‖ enc(ipk) ‖ enc(P_U) ‖ enc(pk_U)
        let msg = pok_pk_message(&issuer.pk, &p_u, &holder.pk);
        let mut expected = T_POK_PK.to_vec();
        for p in [&issuer.pk, &p_u, &holder.pk] {
            expected.extend_from_slice(&fp_snark::utils::serialize(p));
        }
        assert_eq!(msg, expected);
        assert_eq!(msg.len(), 218);
        assert!(Schnorr::verify(&schnorr_params(), &holder.pk, &msg, &signature_from_bytes(&pok.0).unwrap()).unwrap());

        // bound to every part of the message and to the key
        let other_issuer = IssuerSecret::generate(&mut rng);
        assert!(pok.verify(&other_issuer.pk, &p_u, &holder.pk).is_err(), "bound to ipk");
        let other = HolderSecrets::generate(&mut rng);
        assert!(pok.verify(&issuer.pk, &other.prf_point(&issuer.pk), &holder.pk).is_err(), "bound to P_U");
        assert!(pok.verify(&issuer.pk, &p_u, &other.pk).is_err(), "bound to pk_U");
        // a signature by another key on the honest message
        let sig = Schnorr::sign(&schnorr_params(), &other.schnorr_secret_key(), &msg, &mut rng).unwrap();
        assert!(PokPk(signature_to_bytes(&sig)).verify(&issuer.pk, &p_u, &holder.pk).is_err());
        // corrupted bytes, and the non-canonical s = ℓ (≡ 0), which decoding rejects
        let mut bad = pok;
        bad.0[40] ^= 1;
        assert!(bad.verify(&issuer.pk, &p_u, &holder.pk).is_err());
        let mut bad = pok;
        let mut l_le = crate::consts::l().to_bytes_le();
        l_le.resize(32, 0);
        bad.0[..32].copy_from_slice(&l_le);
        assert!(bad.verify(&issuer.pk, &p_u, &holder.pk).is_err());

        // pk_U = identity: a forgery that needs no secret at all ...
        use blake2::Digest;
        let id = JubjubAffine::zero();
        let s = JubjubScalar::from(12345u64);
        let r = (JubjubAffine::generator() * s).into_affine(); // = [s]·G + [e]·identity for any e
        let msg_id = pok_pk_message(&issuer.pk, &p_u, &id);
        let e: [u8; 32] =
            blake2::Blake2s256::digest([&fp_snark::utils::serialize(&id)[..], &fp_snark::utils::serialize(&r), &msg_id].concat()).into();
        let forged = schnorr::Signature::<EdwardsProjective> { prover_response: s, verifier_challenge: e };
        assert!(Schnorr::verify(&schnorr_params(), &id, &msg_id, &forged).unwrap(), "zkbk's verify alone accepts it");
        // ... which the key check rejects; so is a key with a torsion component
        assert!(PokPk(signature_to_bytes(&forged)).verify(&issuer.pk, &p_u, &id).is_err());
        let torsion = (holder.pk.into_group() + t2().into_group()).into_affine();
        assert!(torsion.is_on_curve() && !torsion.is_in_correct_subgroup_assuming_on_curve());
        assert!(pok.verify(&issuer.pk, &p_u, &torsion).is_err());
    }

    #[test]
    fn issue_end_to_end_with_mock_pav() {
        let (mut rng, issuer, holder) = setup();
        issuer.public().check().unwrap();
        let req = IssueRequest::new(&holder, &issuer.pk, attrs(), "passport:X123", &mut rng);
        req.verify_proofs().unwrap();
        // JSON round trip of the request
        let req: IssueRequest = serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        let mut pav = MockPav::in_memory();
        let p1 = policy(2026, 10, 2);
        let cred = issue(&issuer, &req, &mut pav, p1, &mut rng).unwrap();
        cred.verify_for_holder(&holder.pk, &holder.prf_key).unwrap();
        assert_eq!(cred.attributes.revocation_id, 1);
        assert_eq!(cred.attributes.expiry, p1.today + 365);
        // born 2000-02-29 -> adult on 2018-03-01
        assert_eq!(cred.attributes.adult_since as i64, days_from_civil(2018, 3, 1));
        assert_eq!(pav.record("passport:X123"), Some(&PavRecord { prf_point: holder.prf_point(&issuer.pk), revocation_id: 1 }));

        let holder2 = HolderSecrets::generate(&mut rng);
        let req2 = IssueRequest::new(&holder2, &issuer.pk, attrs(), "passport:Y456", &mut rng);
        assert_eq!(issue(&issuer, &req2, &mut pav, p1, &mut rng).unwrap().attributes.revocation_id, 2);

        // requests that fail a check are refused and leave the oracle untouched
        let before = pav.clone();
        let other = IssuerSecret::generate(&mut rng);
        let refused = [
            ("another issuer", IssueRequest::new(&holder2, &other.pk, attrs(), "passport:Z789", &mut rng)),
            ("bad π_PRF", {
                let mut r = IssueRequest::new(&holder2, &issuer.pk, attrs(), "passport:Z789", &mut rng);
                r.pok_prf.s += JubjubScalar::from(1u64);
                r
            }),
            ("bad π_pk", {
                let mut r = IssueRequest::new(&holder2, &issuer.pk, attrs(), "passport:Z789", &mut rng);
                r.pok_pk.0[40] ^= 1;
                r
            }),
            ("π_pk copied from another request", {
                let mut r = IssueRequest::new(&holder2, &issuer.pk, attrs(), "passport:Z789", &mut rng);
                r.pok_pk = req.pok_pk;
                r
            }),
            ("a pk_U whose secret key the applicant lacks", {
                // holder2 proves its own K for the key pk_U = holder.pk (π_PRF binds pk_U but needs
                // no sk_U, so it verifies), but can only sign with its own key
                let mut r = IssueRequest::new(&holder2, &issuer.pk, attrs(), "passport:Z789", &mut rng);
                r.holder_pk = holder.pk;
                r.pok_prf = PokPrf::prove(&issuer.pk, &holder2.prf_key, &holder.pk, &mut rng);
                r.pok_prf.verify(&issuer.pk, &r.prf_point, &holder.pk).unwrap();
                let msg = pok_pk_message(&issuer.pk, &r.prf_point, &holder.pk);
                let sig = Schnorr::sign(&schnorr_params(), &holder2.schnorr_secret_key(), &msg, &mut rng).unwrap();
                r.pok_pk = PokPk(signature_to_bytes(&sig));
                r
            }),
            ("invalid attributes", {
                let mut r = IssueRequest::new(&holder2, &issuer.pk, attrs(), "passport:Z789", &mut rng);
                r.attributes.citizenship = 4;
                r
            }),
            ("version 1", {
                let mut r = IssueRequest::new(&holder2, &issuer.pk, attrs(), "passport:Z789", &mut rng);
                r.version = 1;
                r
            }),
            ("empty identifier", IssueRequest::new(&holder2, &issuer.pk, attrs(), "", &mut rng)),
        ];
        for (what, r) in refused {
            assert!(issue(&issuer, &r, &mut pav, p1, &mut rng).is_err(), "{what}");
            assert_eq!(pav, before, "{what}: nothing recorded");
        }
        // a SPEC v1 request (no π_pk) does not even parse
        let mut v1 = serde_json::to_value(&req).unwrap();
        v1.as_object_mut().unwrap().remove("pok_pk");
        assert!(serde_json::from_value::<IssueRequest>(v1).is_err());
    }

    /// SPEC §3.1 Sybil model 0: a known identifier is accepted only as a renewal with the same
    /// `P_U` (new expiry, same `revocation_id`); another `P_U` is refused.
    #[test]
    fn renewal_keeps_the_prf_key_and_revocation_id() {
        let (mut rng, issuer, holder) = setup();
        let mut pav = MockPav::in_memory();
        let first =
            issue(&issuer, &IssueRequest::new(&holder, &issuer.pk, attrs(), "id:A", &mut rng), &mut pav, policy(2026, 1, 1), &mut rng)
                .unwrap();
        let after_first = pav.clone();
        let p_u = holder.prf_point(&issuer.pk);
        assert_eq!(pav.admission("id:A", &p_u).unwrap(), Admission::Renewal { revocation_id: 1 });

        // renewal a year later: same K (same pseudonym, same nullifiers), new expiry, same id
        let p2 = policy(2027, 1, 1);
        let renewed = issue(&issuer, &IssueRequest::new(&holder, &issuer.pk, attrs(), "id:A", &mut rng), &mut pav, p2, &mut rng).unwrap();
        renewed.verify_for_holder(&holder.pk, &holder.prf_key).unwrap();
        assert_eq!(renewed.attributes.revocation_id, first.attributes.revocation_id);
        assert_eq!(renewed.attributes.pseudonym, first.attributes.pseudonym);
        assert_eq!(renewed.attributes.expiry, p2.today + 365);
        assert!(renewed.attributes.expiry > first.attributes.expiry);
        assert_eq!(pav, after_first, "a renewal records nothing new");

        // a renewal may rotate the holder's signing key, as long as K stays
        let mut rotated = HolderSecrets::generate(&mut rng);
        rotated.prf_key = holder.prf_key;
        let cred = issue(&issuer, &IssueRequest::new(&rotated, &issuer.pk, attrs(), "id:A", &mut rng), &mut pav, p2, &mut rng).unwrap();
        cred.verify_for_holder(&rotated.pk, &holder.prf_key).unwrap();
        assert_eq!(cred.attributes.revocation_id, 1);

        // another K for the known identifier: refused, nothing recorded
        let fresh = HolderSecrets::generate(&mut rng);
        let err = issue(&issuer, &IssueRequest::new(&fresh, &issuer.pk, attrs(), "id:A", &mut rng), &mut pav, p2, &mut rng).unwrap_err();
        assert!(matches!(err, PopError::Pav(_)), "{err}");
        assert_eq!(pav, after_first);

        // the same K under a second identifier (one person, two documents) is a new admission: it
        // certifies the same K, so it adds no nullifier
        let second = issue(&issuer, &IssueRequest::new(&holder, &issuer.pk, attrs(), "id:B", &mut rng), &mut pav, p2, &mut rng).unwrap();
        assert_eq!(second.attributes.revocation_id, 2);
        assert_eq!(second.attributes.pseudonym, first.attributes.pseudonym);
    }

    #[test]
    fn pav_file_persistence_and_validation() {
        let dir = std::env::temp_dir().join(format!("pop-core-pav-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pav.json");
        let (mut rng, issuer, _) = setup();
        let points: Vec<JubjubAffine> = (0..3).map(|_| HolderSecrets::generate(&mut rng).prf_point(&issuer.pk)).collect();
        let mut pav = MockPav::open(&path).unwrap();
        assert_eq!(pav.path(), Some(path.as_path()));
        assert_eq!(pav.admit("a", &points[0]).unwrap(), Admission::New { revocation_id: 1 });
        assert_eq!(pav.admit("b", &points[1]).unwrap(), Admission::New { revocation_id: 2 });
        pav.save().unwrap();
        let mut pav2 = MockPav::open(&path).unwrap();
        assert_eq!(pav2.records, pav.records);
        assert_eq!(pav2.admit("a", &points[0]).unwrap(), Admission::Renewal { revocation_id: 1 });
        assert!(pav2.admit("a", &points[2]).is_err());
        assert_eq!(pav2.admit("c", &points[2]).unwrap(), Admission::New { revocation_id: 3 });
        // the JSON layout
        let json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(json["version"], 2);
        assert_eq!(json["next_revocation_id"], 3);
        assert_eq!(json["records"]["a"]["revocation_id"], 1);
        assert_eq!(json["records"]["a"]["prf_point"], hex::encode(crate::encoding::jubjub_to_compressed(&points[0])));

        // a SPEC v1 state file (identifier -> revocation_id, no P_U) and inconsistent files are refused
        let bad_files = [
            r#"{"version":1,"next_revocation_id":2,"used":{"a":1}}"#.to_string(),
            json.to_string().replace("\"next_revocation_id\":3", "\"next_revocation_id\":2"),
            json.to_string().replace("\"revocation_id\":2", "\"revocation_id\":1"),
        ];
        for (k, text) in bad_files.iter().enumerate() {
            let p = dir.join(format!("bad{k}.json"));
            std::fs::write(&p, text).unwrap();
            let err = MockPav::open(&p).unwrap_err();
            assert!(err.to_string().contains(&format!("bad{k}.json")), "{err}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Persist, then deliver (SPEC §3.1): `issue` returns the credential only after the PAV state
    /// is on disk, and if the save fails it returns an error and leaves the state unchanged.
    #[test]
    fn issue_persists_before_delivery() {
        let dir = std::env::temp_dir().join(format!("pop-core-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pav.json");
        let (mut rng, issuer, holder) = setup();
        let req = IssueRequest::new(&holder, &issuer.pk, attrs(), "id:persist", &mut rng);

        // the save fails (the directory is gone): no credential, no recorded state
        let mut pav = MockPav::open(&path).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let before = pav.clone();
        let err = issue(&issuer, &req, &mut pav, policy(2026, 10, 2), &mut rng).unwrap_err();
        assert!(err.to_string().contains("pav.json"), "{err}");
        assert_eq!(pav, before);

        // once the state can be written, the credential comes back and the file already has it
        std::fs::create_dir_all(&dir).unwrap();
        let cred = issue(&issuer, &req, &mut pav, policy(2026, 10, 2), &mut rng).unwrap();
        assert_eq!(cred.attributes.revocation_id, 1, "the failed attempt consumed nothing");
        let on_disk = MockPav::open(&path).unwrap();
        assert_eq!(on_disk.record("id:persist"), Some(&PavRecord { prf_point: req.prf_point, revocation_id: 1 }));
        assert_eq!(on_disk.next_revocation_id, 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn secret_files_roundtrip() {
        let (_, issuer, holder) = setup();
        let i2: IssuerSecret = serde_json::from_str(&serde_json::to_string(&issuer).unwrap()).unwrap();
        assert_eq!(i2, issuer);
        i2.check().unwrap();
        let h2: HolderSecrets = serde_json::from_str(&serde_json::to_string(&holder).unwrap()).unwrap();
        assert_eq!(h2, holder);
        h2.check().unwrap();
        let p: IssuerPublic = serde_json::from_str(&serde_json::to_string(&issuer.public()).unwrap()).unwrap();
        p.check().unwrap();
        let mut bad = p.clone();
        bad.prf_base = holder.pk;
        assert!(bad.check().is_err());
        assert!(bad.prf_hint().is_err(), "no Register hint for a wrong base");
        let mut zero = issuer.clone();
        zero.sk = JubjubScalar::zero();
        zero.pk = JubjubAffine::zero();
        assert!(zero.check().is_err(), "sk = 0 is not a key");
    }
}
