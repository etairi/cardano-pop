//! Issuer registry entries, off-chain (SPEC §3.1 "Registry authorization", §6.1, §8 rule 5).
//!
//! * [`Registration`]: everything the `Register` transaction of an entry needs: the seed, the NFT
//!   asset name `B256(T_ASSET ‖ seed.transaction_id ‖ BE2(seed.output_index))`, the inline
//!   [`IssuerDatum`] (with the issuer's authorization as `info`) and the mint redeemer
//!   [`RegistryMint::Register`]`{ seed, prf_hint }`.
//! * [`check_register_datum`]: a native mirror of the datum checks the `issuer_registry` script
//!   makes at `Register` (the transaction-level checks are the ledger's); [`is_small_order`]: the
//!   small-order test of SPEC v1.2 §6.1; [`register_datum_violation`]: the same rules checked
//!   without a hint, as a tally's data source reports them for a listed entry (SPEC §8 rule 5).
//! * [`issuer_authorization`] / [`verify_issuer_authorization`]: the issuer's zkbk Schnorr
//!   signature on `T_AUTH ‖ asset_name ‖ admin`, published as the datum's `info`.
//!
//! What each part protects:
//! * Since SPEC v1.1 the registry checks at `Register` that `(prf_base_x, prf_base_y)` is
//!   `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk_x))`, from the redeemer's hint, and that `ipk` is
//!   on the curve. `Update` keeps both fixed, so every entry under the registry policy has the
//!   right base: a "copycat" entry carrying an honest issuer's `ipk` yields the same public
//!   inputs, hence the same nullifiers, as the honest entry. Before v1.1 the chain could not check
//!   the base, and a copycat entry with, e.g., `prf_base = −H(ipk)` gave every holder of that
//!   issuer a second nullifier per survey (`tests/groth16.rs`,
//!   `slow_copycat_registry_entry_is_refused_at_registration`).
//! * Since SPEC v1.2 the registry also refuses an `ipk` of small order ([`is_small_order`]). The
//!   circuit binds the issuer key only through `ipk_x` and takes the key itself as a witness in
//!   the prime-order subgroup, where `x = 0` is the identity, under which anyone can make zkbk
//!   Schnorr signatures: an entry with `ipk_x = 0` let anyone forge credentials for any number of
//!   PRF keys. Keys outside the prime-order subgroup that are not of small order (the twin
//!   `(x, −y)` of an honest key, or an honest key plus a point of order 4 or 8) still pass, and
//!   are harmless (SPEC §6.1): the twin behaves exactly like the honest key, and no subgroup point
//!   has the `x` of the others, so no attestation can name them.
//! * Registration is still permissionless and does not bind `admin` to `ipk`: whoever registers
//!   an entry controls its `Close` (and, in phase 2, its revocation root). The authorization in
//!   `info` lets survey creators and the tally tell the issuer's own entries from squatted ones
//!   ([`IssuerDatum::authorization_ok`]); the chain does not check it (Plutus has no Jubjub
//!   arithmetic).

use fp_snark::signature::SignatureScheme;
use rand::{CryptoRng, RngCore};

use ark_ff::{Field, Zero};

use crate::consts::{ASSET_NAME_LEN, KEY_HASH_LEN, SIGNATURE_LEN, T_AUTH, T_IPK};
use crate::credential::{issuer_prf_base, schnorr_params, signature_from_bytes, signature_to_bytes, Schnorr};
use crate::encoding::{fq_from_biguint, fq_to_biguint, fq_to_le32, is_valid_subgroup_point};
use crate::h2c::{verify_hint, H2CHint};
use crate::issuance::IssuerSecret;
use crate::plutus::{IssuerDatum, OutputReference, RegistryMint};
use crate::{Fq, JubjubAffine, PopError, Result};

/// The message of the issuer's registry authorization: `T_AUTH ‖ asset_name ‖ admin` (SPEC
/// §3.1), 27 + 32 + 28 = 87 bytes. The issuer key also signs credentials, whose message
/// `schema_id ‖ root` has 72 bytes and starts with `PHCADA01`, so neither signature can stand in
/// for the other (and the circuit fixes the credential message length to 72).
pub fn authorization_message(asset_name: &[u8; ASSET_NAME_LEN], admin: &[u8; KEY_HASH_LEN]) -> Vec<u8> {
    [T_AUTH, &asset_name[..], &admin[..]].concat()
}

/// The issuer's authorization of the registry entry `asset_name` administered by `admin`: its
/// zkbk Schnorr signature on [`authorization_message`], 64 bytes `s LE32 ‖ e`, to be published as
/// the entry's datum `info` (SPEC §3.1). `rng` provides the signature nonce (use `OsRng`).
pub fn issuer_authorization<R: RngCore + CryptoRng>(
    issuer: &IssuerSecret,
    asset_name: &[u8; ASSET_NAME_LEN],
    admin: &[u8; KEY_HASH_LEN],
    rng: &mut R,
) -> Result<[u8; SIGNATURE_LEN]> {
    issuer.check()?;
    let sig = Schnorr::sign(&schnorr_params(), &issuer.schnorr_secret_key(), &authorization_message(asset_name, admin), rng)
        .map_err(|e| PopError::Invalid(format!("authorization signature: {e}")))?;
    Ok(signature_to_bytes(&sig))
}

/// Whether `info` is `ipk`'s authorization of the entry `(asset_name, admin)`: `info` is 64 bytes
/// that decode as a zkbk Schnorr signature (canonical `s`), `ipk` is a non-identity point of the
/// prime-order subgroup (zkbk's verification does not check the key, and under the identity
/// anyone can sign), and the signature on [`authorization_message`] verifies.
pub fn verify_issuer_authorization(ipk: &JubjubAffine, asset_name: &[u8; ASSET_NAME_LEN], admin: &[u8; KEY_HASH_LEN], info: &[u8]) -> bool {
    if info.len() != SIGNATURE_LEN || !is_valid_subgroup_point(ipk) {
        return false;
    }
    let Ok(sig) = signature_from_bytes(info) else {
        return false;
    };
    Schnorr::verify(&schnorr_params(), ipk, &authorization_message(asset_name, admin), &sig).unwrap_or(false)
}

/// Whether `(x, y)` is of small order (SPEC v1.2 §6.1): `x = 0`, `y = 0` or `x² + y² = 0`. For a
/// point of Jubjub (`a = −1`) this holds exactly when `[8]·(x, y) = O`, i.e. on the 8 points of the
/// 8-torsion: `x = 0` gives the identity and `(0, −1)` (order 2), `y = 0` the two points of order
/// 4, `x² + y² = 0` the four of order 8 (their doubles have `y = 0`). The registry refuses such an
/// `ipk` at `Register` (`registry.not_small_order` is the negation). It is not a subgroup test:
/// the twin `(x, −y)` of a subgroup point and the mixed-order points `P + T` (`P` of order `ℓ`,
/// `T ≠ O` in the 8-torsion) are not of small order.
pub fn is_small_order(x: &Fq, y: &Fq) -> bool {
    x.is_zero() || y.is_zero() || (x.square() + y.square()).is_zero()
}

/// The 8 points of small order of Jubjub (its 8-torsion, `[8]·P = O`), as `[k]·T₈` at index `k`
/// for the order-8 point `T₈ = (x₈, √−1·x₈)`: an order-8 point doubles to `y = 0`, i.e.
/// `y² = −x²`, which with the curve equation gives `d·x⁴ − 2·x² − 1 = 0`, so `x₈²` is the root
/// of `(1 ± √(1 + d))/d` that is a square. Index 0 is the identity, 4 is `(0, −1)` (order 2), 2
/// and 6 are `(±√−1, 0)` (order 4), the odd indices the four points of order 8. The registry
/// refuses each of them as `ipk` (SPEC v1.2 §6.1); for tests and tooling.
pub fn small_order_points() -> Vec<JubjubAffine> {
    use ark_ec::twisted_edwards::TECurveConfig;
    use ark_ec::{AffineRepr, CurveGroup};
    let d = ark_ed_on_bls12_381::EdwardsConfig::COEFF_D;
    let i = (-Fq::ONE).sqrt().expect("−1 is a square mod q");
    let s = (Fq::ONE + d).sqrt().expect("1 + d is a square mod q");
    let x8 = [(Fq::ONE + s) / d, (Fq::ONE - s) / d].into_iter().find_map(|t| t.sqrt()).expect("one root x² is a square");
    let t8 = JubjubAffine::new_unchecked(x8, i * x8);
    let mut acc = JubjubAffine::zero().into_group();
    (0..8)
        .map(|_| {
            let p = acc.into_affine();
            acc += t8;
            p
        })
        .collect()
}

/// The datum checks of `issuer_registry` at `Register` (SPEC v1.2 §6.1), natively: every integer
/// in `[0, q)` and `len(admin) = 28` ([`IssuerDatum::validate`]); `(ipk_x, ipk_y)` on the Jubjub
/// curve and not of small order ([`is_small_order`]); and `(prf_base_x, prf_base_y) =
/// verify_hint(T_IPK ‖ LE32(ipk_x), prf_hint)` ([`crate::h2c::verify_hint`]). The checks run in the
/// script's order. The rest of `Register` (seed spent, one NFT minted with the right name, sitting
/// alone at the script without a reference script, `admin` signing) concerns the transaction.
///
/// This deliberately does *not* require `ipk` to be in the prime-order subgroup, because the
/// chain does not: the twin `(ipk_x, −ipk_y)` of an honest key and keys with a torsion part of
/// order 4 or 8 pass, and they are harmless (the circuit binds `ipk_x` only: the twin's
/// attestations are exactly the honest entry's, and no subgroup point has the `x` of the others).
/// [`IssuerDatum::issuer_public`] is the stricter off-chain check.
pub fn check_register_datum(datum: &IssuerDatum, prf_hint: &H2CHint) -> Result<()> {
    datum.validate()?;
    let x = fq_from_biguint(&datum.ipk_x)?;
    let y = fq_from_biguint(&datum.ipk_y)?;
    if !JubjubAffine::new_unchecked(x, y).is_on_curve() {
        return Err(PopError::Verification("(ipk_x, ipk_y) is not on Jubjub".into()));
    }
    if is_small_order(&x, &y) {
        return Err(PopError::Verification(
            "ipk is of small order ([8]·ipk = O; ipk_x = 0, ipk_y = 0 or ipk_x² + ipk_y² = 0): Register refuses it (SPEC v1.2 §6.1)".into(),
        ));
    }
    let input = [T_IPK, &fq_to_le32(&x)[..]].concat();
    let (hx, hy) = verify_hint(&input, prf_hint).ok_or_else(|| PopError::Verification("the H(ipk) hint does not verify".into()))?;
    if hx != datum.prf_base_x || hy != datum.prf_base_y {
        return Err(PopError::Verification("prf_base is not H(ipk) (the hint yields another point)".into()));
    }
    Ok(())
}

/// The first `Register` datum rule of SPEC v1.2 §6.1 that a registry datum violates, in the
/// script's order ([`register_datum_violation`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterDatumViolation {
    /// An integer outside `[0, q)`, or `admin` not 28 bytes ([`IssuerDatum::validate`]).
    OutOfRange,
    /// `(ipk_x, ipk_y)` is not a point of Jubjub.
    IpkOffCurve,
    /// `ipk` is of small order ([`is_small_order`]).
    IpkSmallOrder,
    /// `(prf_base_x, prf_base_y) ≠ H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk_x))`.
    PrfBaseNotHIpk,
}

impl std::fmt::Display for RegisterDatumViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            RegisterDatumViolation::OutOfRange => "a datum integer is outside [0, q) or admin is not 28 bytes",
            RegisterDatumViolation::IpkOffCurve => "ipk is not a point of Jubjub",
            RegisterDatumViolation::IpkSmallOrder => "ipk is of small order",
            RegisterDatumViolation::PrfBaseNotHIpk => "prf_base is not H(ipk)",
        })
    }
}

/// Which `Register` datum rule of SPEC v1.2 §6.1 `datum` violates, if any (the first, in the
/// script's order: range, curve, small order, `prf_base`). Unlike [`check_register_datum`] it
/// needs no hint: `H(ipk)` is recomputed ([`crate::credential::issuer_prf_base`], which depends on
/// `ipk_x` only). Every datum of the reference registry passes (`Update` keeps the checked
/// fields), so for an entry under the accepted registry policy a violation means that registry is
/// not the reference one; a tally's data source reports this per listed entry (SPEC §8 rule 5).
/// Keys outside the prime-order subgroup that are not of small order (the twin `(x, −y)`, mixed
/// order) pass, as on chain.
pub fn register_datum_violation(datum: &IssuerDatum) -> Option<RegisterDatumViolation> {
    if datum.validate().is_err() {
        return Some(RegisterDatumViolation::OutOfRange);
    }
    let (Ok(x), Ok(y)) = (fq_from_biguint(&datum.ipk_x), fq_from_biguint(&datum.ipk_y)) else {
        return Some(RegisterDatumViolation::OutOfRange);
    };
    let ipk = JubjubAffine::new_unchecked(x, y);
    if !ipk.is_on_curve() {
        return Some(RegisterDatumViolation::IpkOffCurve);
    }
    if is_small_order(&x, &y) {
        return Some(RegisterDatumViolation::IpkSmallOrder);
    }
    let h = issuer_prf_base(&ipk);
    if fq_to_biguint(&h.x) != datum.prf_base_x || fq_to_biguint(&h.y) != datum.prf_base_y {
        return Some(RegisterDatumViolation::PrfBaseNotHIpk);
    }
    None
}

/// Everything the `Register` transaction of an issuer registry entry needs (SPEC §6.1):
/// spend `seed`, mint one token `(registry policy, asset_name)` with the mint redeemer
/// `redeemer`, and lock it alone at the registry script with the inline datum `datum`, signed by
/// `admin` (= `datum.admin`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    /// The UTxO the transaction spends (makes the NFT one-shot).
    pub seed: OutputReference,
    /// `B256(T_ASSET ‖ seed.transaction_id ‖ BE2(seed.output_index))`.
    pub asset_name: [u8; ASSET_NAME_LEN],
    /// `ipk`, `H(ipk)`, `revocation_root = 0`, `admin`, and `info` = the issuer's authorization
    /// of `(asset_name, admin)`.
    pub datum: IssuerDatum,
    /// `Register { seed, prf_hint }`, `prf_hint` the hint of `H(ipk)`.
    pub redeemer: RegistryMint,
}

impl Registration {
    /// Builds and checks ([`Registration::check`]) the registration of `issuer`'s entry with
    /// `seed` and `admin`. `rng` provides the authorization's signature nonce (use `OsRng`).
    /// Errors if the seed's `output_index ≥ 65536` (the asset name's `BE2` would fail on-chain),
    /// and refuses an issuer key of small order, which the registry refuses since SPEC v1.2
    /// (§6.1): first through [`IssuerSecret::check`] (`pk = [sk]·G` with `sk ≠ 0` is a
    /// non-identity point of the prime-order subgroup), then through the `Register` mirror
    /// [`check_register_datum`] of [`Registration::check`]. [`IssuerSecret::generate`] only
    /// yields keys of prime order.
    pub fn new<R: RngCore + CryptoRng>(
        issuer: &IssuerSecret,
        seed: OutputReference,
        admin: &[u8; KEY_HASH_LEN],
        rng: &mut R,
    ) -> Result<Self> {
        issuer.check()?;
        let asset_name = seed.issuer_asset_name()?;
        let public = issuer.public();
        let redeemer = RegistryMint::register(seed, &public)?;
        let info = issuer_authorization(issuer, &asset_name, admin, rng)?;
        let registration = Registration { seed, asset_name, datum: IssuerDatum::new(&public, admin, &info), redeemer };
        registration.check()?;
        Ok(registration)
    }

    /// The `prf_hint` of the redeemer (`None` if the redeemer is not `Register`).
    pub fn prf_hint(&self) -> Option<&H2CHint> {
        match &self.redeemer {
            RegistryMint::Register { prf_hint, .. } => Some(prf_hint),
            RegistryMint::Retire => None,
        }
    }

    /// Off-chain checks of a registration: the redeemer is `Register` for `seed`, `asset_name`
    /// is derived from `seed`, the datum passes the script's checks ([`check_register_datum`])
    /// and the stricter off-chain trust check ([`IssuerDatum::issuer_public`]), and `info` is the
    /// issuer's authorization ([`IssuerDatum::authorization_ok`]).
    pub fn check(&self) -> Result<()> {
        let RegistryMint::Register { seed, prf_hint } = &self.redeemer else {
            return Err(PopError::Invalid("the mint redeemer of a registration is Register".into()));
        };
        if *seed != self.seed || self.asset_name != self.seed.issuer_asset_name()? {
            return Err(PopError::Invalid("seed, redeemer and asset name do not belong together".into()));
        }
        check_register_datum(&self.datum, prf_hint)?;
        self.datum.issuer_public()?;
        if !self.datum.authorization_ok(&self.asset_name) {
            return Err(PopError::Verification("info is not the issuer's authorization of this entry".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::q;
    use crate::credential::issuer_prf_base_with_hint;
    use crate::encoding::blake2b_224;
    use crate::plutus::{FromPlutusData, PlutusData, ToPlutusData};
    use crate::JubjubScalar;
    use ark_ec::{AffineRepr, CurveGroup};
    use num_bigint::BigUint;
    use rand::SeedableRng;

    fn setup() -> (rand_chacha::ChaCha8Rng, IssuerSecret, OutputReference, [u8; 28]) {
        // test-only fixed seed
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([81u8; 32]);
        let issuer = IssuerSecret::generate(&mut rng);
        let seed = OutputReference { transaction_id: [0x5e; 32], output_index: 1 };
        (rng, issuer, seed, blake2b_224(&[b"admin"]))
    }

    #[test]
    fn authorization_signs_the_entry_and_nothing_else() {
        let (mut rng, issuer, seed, admin) = setup();
        let name = seed.issuer_asset_name().unwrap();
        let info = issuer_authorization(&issuer, &name, &admin, &mut rng).unwrap();
        assert!(verify_issuer_authorization(&issuer.pk, &name, &admin, &info));
        // the definition: a zkbk Schnorr signature on T_AUTH ‖ asset_name ‖ admin
        let msg = authorization_message(&name, &admin);
        assert_eq!(msg, [b"CIP179-POP/registry-auth/v1".as_slice(), &name, &admin].concat());
        assert_eq!(msg.len(), 87);
        assert!(Schnorr::verify(&schnorr_params(), &issuer.pk, &msg, &signature_from_bytes(&info).unwrap()).unwrap());

        // bound to the entry, the admin and the key
        let other_name = OutputReference { output_index: 2, ..seed }.issuer_asset_name().unwrap();
        assert!(!verify_issuer_authorization(&issuer.pk, &other_name, &admin, &info), "another entry");
        assert!(!verify_issuer_authorization(&issuer.pk, &name, &blake2b_224(&[b"squatter"]), &info), "another admin");
        let other = IssuerSecret::generate(&mut rng);
        assert!(!verify_issuer_authorization(&other.pk, &name, &admin, &info), "another issuer");
        // the twin (x, −y) of ipk is not the issuer's key (and not in the subgroup)
        assert!(!verify_issuer_authorization(&JubjubAffine::new_unchecked(issuer.pk.x, -issuer.pk.y), &name, &admin, &info));
        // malformed info: wrong length, corrupted, non-canonical s = ℓ, empty
        assert!(!verify_issuer_authorization(&issuer.pk, &name, &admin, &info[..63]));
        assert!(!verify_issuer_authorization(&issuer.pk, &name, &admin, &[info.as_slice(), &[0]].concat()));
        let mut bad = info;
        bad[3] ^= 1;
        assert!(!verify_issuer_authorization(&issuer.pk, &name, &admin, &bad));
        let mut bad = info;
        let mut l_le = crate::consts::l().to_bytes_le();
        l_le.resize(32, 0);
        bad[..32].copy_from_slice(&l_le);
        assert!(!verify_issuer_authorization(&issuer.pk, &name, &admin, &bad));
        assert!(!verify_issuer_authorization(&issuer.pk, &name, &admin, b""));
        // a squatter can sign its own entry, but only under its own key
        let squatter = IssuerSecret::generate(&mut rng);
        let forged = issuer_authorization(&squatter, &name, &admin, &mut rng).unwrap();
        assert!(!verify_issuer_authorization(&issuer.pk, &name, &admin, &forged));
        // the identity key is refused: under it a signature is computable without any secret
        assert!(!verify_issuer_authorization(&JubjubAffine::zero(), &name, &admin, &info));
    }

    #[test]
    fn registration_is_consistent_and_passes_the_register_checks() {
        let (mut rng, issuer, seed, admin) = setup();
        let reg = Registration::new(&issuer, seed, &admin, &mut rng).unwrap();
        reg.check().unwrap();
        assert_eq!(reg.asset_name, crate::encoding::issuer_asset_name(&seed.transaction_id, seed.output_index).unwrap());
        assert_eq!(reg.datum.admin, admin.to_vec());
        assert_eq!(reg.datum.info.len(), 64);
        assert_eq!(reg.datum.revocation_root, BigUint::from(0u8));
        assert_eq!(reg.datum.issuer_public().unwrap(), issuer.public());
        assert!(reg.datum.authorization_ok(&reg.asset_name));
        let hint = reg.prf_hint().unwrap().clone();
        assert_eq!(hint, issuer.public().prf_hint().unwrap());
        check_register_datum(&reg.datum, &hint).unwrap();
        // the redeemer round-trips through Plutus Data
        assert_eq!(RegistryMint::from_plutus_data(&PlutusData::from_cbor(&reg.redeemer.to_cbor()).unwrap()).unwrap(), reg.redeemer);
        // seed output indices that BE2 cannot encode are refused, as on-chain
        assert!(Registration::new(&issuer, OutputReference { output_index: 65536, ..seed }, &admin, &mut rng).is_err());
        // inconsistent registrations are caught by check()
        let mut bad = reg.clone();
        bad.asset_name[0] ^= 1;
        assert!(bad.check().is_err());
        let mut bad = reg.clone();
        bad.redeemer = RegistryMint::Retire;
        assert!(bad.check().is_err() && bad.prf_hint().is_none());
        let mut bad = reg.clone();
        bad.datum.admin = blake2b_224(&[b"squatter"]).to_vec();
        assert!(bad.check().is_err(), "the authorization names the admin");
    }

    /// The `Register` datum checks refuse every base other than `H(ipk)`, in particular the
    /// copycat bases that broke one-nullifier-per-credential before SPEC v1.1 (`−H(ipk)`,
    /// `[2]·H(ipk)`, `H(ipk) + T₂`), whatever hint comes with them; they accept the twin
    /// `(x, −y)` of `ipk`, which the chain cannot tell apart and which is harmless.
    #[test]
    fn register_checks_refuse_every_other_base() {
        let (mut rng, issuer, seed, admin) = setup();
        let reg = Registration::new(&issuer, seed, &admin, &mut rng).unwrap();
        let hint = reg.prf_hint().unwrap().clone();
        let h = issuer_prf_base(&issuer.pk);
        let with_base =
            |b: &JubjubAffine| IssuerDatum { prf_base_x: fq_to_biguint(&b.x), prf_base_y: fq_to_biguint(&b.y), ..reg.datum.clone() };
        let pt = |x: Fq, y: Fq| JubjubAffine::new_unchecked(x, y);
        let other = IssuerSecret::generate(&mut rng).public();
        for (name, base) in [
            ("−H(ipk)", -h),
            ("[2]·H(ipk)", (h * JubjubScalar::from(2u64)).into_affine()),
            ("H(ipk) + T₂", pt(-h.x, -h.y)),
            ("(x, −y) of H(ipk)", pt(h.x, -h.y)),
            ("another issuer's H", other.prf_base),
            ("the identity", JubjubAffine::zero()),
        ] {
            let d = with_base(&base);
            d.validate().expect("in range");
            assert!(check_register_datum(&d, &hint).is_err(), "{name} with the honest hint");
        }
        // −H(ipk) even comes with a fully consistent hint: the other square root at the chosen
        // counter and the negated doublings ([2]·(−P) = −[2]·P = (−x₂, y₂), …) satisfy every
        // curve and doubling equation. It is refused because that root has the wrong sign for the
        // digest's `greatest` bit: the root-sign check is what pins H (SPEC §2.2).
        let q = q();
        let neg = |v: &BigUint| (q - v) % q;
        let other_root = H2CHint { x: neg(&hint.x), x2: neg(&hint.x2), x4: neg(&hint.x4), x8: neg(&hint.x8), ..hint.clone() };
        assert_eq!((other_root.x8.clone(), other_root.y8.clone()), (fq_to_biguint(&(-h).x), fq_to_biguint(&(-h).y)));
        let (_, greatest) = crate::h2c::attempt_y_int(&crate::credential::issuer_prf_base_input(&issuer.pk), hint.counter);
        assert_eq!(hint.x > *crate::consts::q_half(), greatest);
        assert_ne!(other_root.x > *crate::consts::q_half(), greatest);
        assert!(check_register_datum(&with_base(&-h), &other_root).is_err());

        // the twin (x, −y) of ipk: on the curve, the same H(ipk), accepted by the chain; the
        // off-chain trust check and the authorization both refuse it
        let twin = IssuerDatum { ipk_y: fq_to_biguint(&-issuer.pk.y), ..reg.datum.clone() };
        check_register_datum(&twin, &hint).unwrap();
        assert!(twin.issuer_public().is_err());
        assert!(!twin.authorization_ok(&reg.asset_name));
        // ipk off the curve, values ≥ q, a short admin, a hint for another key
        let off = IssuerDatum { ipk_y: fq_to_biguint(&(issuer.pk.y + Fq::ONE)), ..reg.datum.clone() };
        assert!(check_register_datum(&off, &hint).is_err());
        let mut big = reg.datum.clone();
        big.prf_base_x += q;
        assert!(check_register_datum(&big, &hint).is_err());
        let mut short = reg.datum.clone();
        short.admin.pop();
        assert!(check_register_datum(&short, &hint).is_err());
        assert!(check_register_datum(&reg.datum, &other.prf_hint().unwrap()).is_err());
    }

    /// [`small_order_points`] is the 8-torsion: on the curve, 8 distinct points with `[8]·P = O`, of
    /// orders 1, 8, 4, 8, 2, 8, 4, 8 by index (`(0, −1)` at 4, `(±√−1, 0)` at 2 and 6), exactly one
    /// root `x₈²` a square; and [`is_small_order`] holds on each.
    #[test]
    fn small_order_points_are_the_8_small_order_points() {
        use ark_ec::twisted_edwards::TECurveConfig;
        let points = small_order_points();
        assert_eq!(points.len(), 8);
        let order = |p: &JubjubAffine| [1u64, 2, 4, 8].into_iter().find(|k| (*p * JubjubScalar::from(*k)).is_zero()).expect("[8]·P = O");
        assert_eq!(points.iter().map(order).collect::<Vec<_>>(), [1, 8, 4, 8, 2, 8, 4, 8]);
        for (a, p) in points.iter().enumerate() {
            assert!(p.is_on_curve() && p.mul_by_cofactor().is_zero() && is_small_order(&p.x, &p.y));
            assert!(points[..a].iter().all(|o| o != p), "distinct");
        }
        let i = (-Fq::ONE).sqrt().unwrap();
        assert_eq!(points[0], JubjubAffine::zero());
        assert_eq!(points[4], JubjubAffine::new_unchecked(Fq::zero(), -Fq::ONE));
        assert!([points[2], points[6]].contains(&JubjubAffine::new_unchecked(i, Fq::zero())));
        let d = ark_ed_on_bls12_381::EdwardsConfig::COEFF_D;
        let s = (Fq::ONE + d).sqrt().unwrap();
        assert_eq!([(Fq::ONE + s) / d, (Fq::ONE - s) / d].iter().filter(|t| t.sqrt().is_some()).count(), 1);
    }

    /// A datum carrying `ipk` with its true `H(ipk)` (and the hint the `Register` redeemer would
    /// carry), `revocation_root = 0`, admin and info as given.
    fn datum_for(ipk: &JubjubAffine, admin: &[u8; 28], info: &[u8]) -> (IssuerDatum, H2CHint) {
        let (h, hint) = issuer_prf_base_with_hint(ipk).expect("an H(ipk) hint exists");
        let public = crate::issuance::IssuerPublic { version: 1, pk: *ipk, prf_base: h };
        (IssuerDatum::new(&public, admin, info), hint)
    }

    /// SPEC v1.2 §6.1: the `Register` mirror refuses each of the 8 points of small order as `ipk`,
    /// with its true `H(ipk)` and hint (the hint verifies, so the small-order check alone refuses
    /// it), and [`is_small_order`] holds exactly there among these points and a sample of others.
    /// Under the identity a zkbk Schnorr signature is computable without any secret (`s`
    /// arbitrary, `R = [s]·G`, `e = H(enc(0, 1) ‖ enc(R) ‖ msg)`), and the circuit takes the issuer
    /// key as the subgroup point with `x = ipk_x = 0`, which is the identity: before v1.2 anyone
    /// could issue credentials for such an entry, and "authorize" it for zkbk's `Schnorr::verify`.
    #[test]
    fn register_checks_refuse_every_key_of_small_order() {
        use blake2::Digest;
        let (mut rng, issuer, seed, admin) = setup();
        let name = seed.issuer_asset_name().unwrap();
        let torsion = small_order_points();
        for t in &torsion {
            assert!(is_small_order(&t.x, &t.y), "{t}");
            let (datum, hint) = datum_for(t, &admin, b"small order");
            datum.validate().expect("in range");
            let input = [T_IPK, &fq_to_le32(&t.x)[..]].concat();
            let base = verify_hint(&input, &hint).expect("the hint verifies");
            assert_eq!(base, (datum.prf_base_x.clone(), datum.prf_base_y.clone()), "to the datum's prf_base");
            let err = check_register_datum(&datum, &hint).unwrap_err().to_string();
            assert!(err.contains("small order"), "{t}: {err}");
            assert_eq!(register_datum_violation(&datum), Some(RegisterDatumViolation::IpkSmallOrder));
            assert!(datum.issuer_public().is_err());
            assert!(!datum.authorization_ok(&name));
        }
        // the points that are not of small order: the subgroup, the twin, mixed orders
        let p = issuer.pk;
        let others = [
            p,
            JubjubAffine::new_unchecked(p.x, -p.y),
            (p.into_group() + torsion[1]).into_affine(),
            (p.into_group() + torsion[2]).into_affine(),
        ];
        for o in others.iter().chain(&[IssuerSecret::generate(&mut rng).pk, issuer_prf_base(&p)]) {
            assert!(o.is_on_curve() && !is_small_order(&o.x, &o.y));
        }
        // the identity: zkbk's verify accepts a forgery that needs no secret
        let id = JubjubAffine::zero();
        assert_eq!(id, JubjubAffine::new_unchecked(Fq::from(0u64), Fq::ONE));
        let msg = authorization_message(&name, &admin);
        let s = JubjubScalar::from(7u64);
        let r = (JubjubAffine::generator() * s).into_affine();
        let e: [u8; 32] =
            blake2::Blake2s256::digest([&fp_snark::utils::serialize(&id)[..], &fp_snark::utils::serialize(&r), &msg].concat()).into();
        let forged =
            fp_snark::signature::schnorr::Signature::<ark_ed_on_bls12_381::EdwardsProjective> { prover_response: s, verifier_challenge: e };
        assert!(Schnorr::verify(&schnorr_params(), &id, &msg, &forged).unwrap(), "zkbk's verify accepts the forgery");
        let (mut datum, hint) = datum_for(&id, &admin, &[]);
        datum.info = signature_to_bytes(&forged).to_vec();
        assert!(check_register_datum(&datum, &hint).is_err(), "Register refuses it since v1.2");
        assert!(!datum.authorization_ok(&name), "and the off-chain checks refuse the forgery");
    }

    /// SPEC v1.2 §6.1: keys outside the prime-order subgroup that are not of small order pass the
    /// `Register` mirror (and the hint-free verdict), as on chain: the twin `(x, −y) = −P + (0, −1)`
    /// of an honest key `P` (order `2ℓ`, `P`'s `x`, hence `P`'s `H(ipk)` and hint) and `P + T₄`,
    /// `P + T₈` with a torsion part of order 4 or 8 (orders `4ℓ`, `8ℓ`; no subgroup point has their
    /// `x`, so no attestation can name them). The off-chain trust check refuses all three.
    #[test]
    fn register_checks_accept_the_twin_and_mixed_order_keys() {
        let (mut rng, issuer, seed, admin) = setup();
        let reg = Registration::new(&issuer, seed, &admin, &mut rng).unwrap();
        let hint = reg.prf_hint().unwrap().clone();
        let p = issuer.pk;
        let torsion = small_order_points();
        let (t2, t4, t8) = (torsion[4], torsion[2], torsion[1]);
        let l = |q: &JubjubAffine| q.mul_bigint(crate::consts::l().to_u64_digits());
        let order_is = |q: &JubjubAffine, cofactor: u64| {
            let lq = l(q);
            !lq.is_zero() && (lq * JubjubScalar::from(cofactor)).is_zero() && !(lq * JubjubScalar::from(cofactor / 2)).is_zero()
        };
        assert!(t2 == JubjubAffine::new_unchecked(Fq::zero(), -Fq::ONE) && l(&p).is_zero());
        // the twin: P's own hint and base
        let twin = JubjubAffine::new_unchecked(p.x, -p.y);
        assert_eq!(twin, ((-p).into_group() + t2).into_affine());
        assert!(order_is(&twin, 2));
        let twin_datum = IssuerDatum { ipk_y: fq_to_biguint(&twin.y), ..reg.datum.clone() };
        check_register_datum(&twin_datum, &hint).expect("the chain accepts the twin");
        assert_eq!(register_datum_violation(&twin_datum), None);
        assert!(twin_datum.issuer_public().is_err() && !twin_datum.authorization_ok(&reg.asset_name));
        // mixed order: their own H(ipk) and hints
        for (m, cofactor) in [((p.into_group() + t4).into_affine(), 4), ((p.into_group() + t8).into_affine(), 8)] {
            assert!(order_is(&m, cofactor) && !is_small_order(&m.x, &m.y));
            let (datum, m_hint) = datum_for(&m, &admin, b"mixed order");
            check_register_datum(&datum, &m_hint).expect("the chain accepts a mixed-order key");
            assert_eq!(register_datum_violation(&datum), None);
            assert!(datum.issuer_public().is_err());
        }
    }

    /// [`Registration::new`] refuses every issuer key of small order (SPEC v1.2 §6.1): through
    /// [`IssuerSecret::check`], whatever `sk` claims to belong to it, and a registration built
    /// around such a key without `new` fails [`Registration::check`] at the `Register` mirror.
    #[test]
    fn registration_refuses_keys_of_small_order() {
        let (mut rng, issuer, seed, admin) = setup();
        let honest = Registration::new(&issuer, seed, &admin, &mut rng).unwrap();
        for t in small_order_points() {
            for sk in [JubjubScalar::from(0u64), JubjubScalar::from(1u64), issuer.sk] {
                let bad = IssuerSecret { version: 1, sk, pk: t };
                assert!(Registration::new(&bad, seed, &admin, &mut rng).is_err(), "{t}");
            }
            let (datum, hint) = datum_for(&t, &admin, &honest.datum.info);
            let forged = Registration { datum, redeemer: RegistryMint::Register { seed, prf_hint: hint }, ..honest.clone() };
            let err = forged.check().unwrap_err().to_string();
            assert!(err.contains("small order"), "{t}: {err}");
        }
    }

    /// The hint-free verdict reports the first violated `Register` rule in the script's order and
    /// agrees with [`check_register_datum`] (given the true hint) on every case.
    #[test]
    fn register_datum_violation_reports_the_first_failing_rule() {
        let (mut rng, issuer, seed, admin) = setup();
        let reg = Registration::new(&issuer, seed, &admin, &mut rng).unwrap();
        let d = reg.datum.clone();
        let h = issuer_prf_base(&issuer.pk);
        let other = IssuerSecret::generate(&mut rng).public();
        use RegisterDatumViolation::*;
        let mut cases: Vec<(&str, IssuerDatum, Option<RegisterDatumViolation>)> = vec![
            ("honest", d.clone(), None),
            ("prf_base_x + q", IssuerDatum { prf_base_x: &d.prf_base_x + q(), ..d.clone() }, Some(OutOfRange)),
            ("ipk_x = q", IssuerDatum { ipk_x: q().clone(), ..d.clone() }, Some(OutOfRange)),
            ("revocation_root = q", IssuerDatum { revocation_root: q().clone(), ..d.clone() }, Some(OutOfRange)),
            ("27-byte admin", IssuerDatum { admin: d.admin[..27].to_vec(), ..d.clone() }, Some(OutOfRange)),
            ("ipk off the curve", IssuerDatum { ipk_y: fq_to_biguint(&(issuer.pk.y + Fq::ONE)), ..d.clone() }, Some(IpkOffCurve)),
            ("prf_base = −H(ipk)", IssuerDatum { prf_base_x: fq_to_biguint(&(-h).x), ..d.clone() }, Some(PrfBaseNotHIpk)),
            (
                "another issuer's H",
                IssuerDatum { prf_base_x: fq_to_biguint(&other.prf_base.x), prf_base_y: fq_to_biguint(&other.prf_base.y), ..d.clone() },
                Some(PrfBaseNotHIpk),
            ),
            ("the twin", IssuerDatum { ipk_y: fq_to_biguint(&-issuer.pk.y), ..d.clone() }, None),
        ];
        for t in small_order_points() {
            cases.push(("small order", datum_for(&t, &admin, b"").0, Some(IpkSmallOrder)));
        }
        for (name, datum, expected) in &cases {
            assert_eq!(register_datum_violation(datum), *expected, "{name}");
            // with the hint of the datum's own ipk_x where one exists, the Register mirror agrees
            if let (Ok(x), Ok(y)) = (fq_from_biguint(&datum.ipk_x), fq_from_biguint(&datum.ipk_y)) {
                let (_, own_hint) = issuer_prf_base_with_hint(&JubjubAffine::new_unchecked(x, y)).unwrap();
                assert_eq!(check_register_datum(datum, &own_hint).is_ok(), expected.is_none(), "{name}");
            }
        }
        assert_eq!(IpkSmallOrder.to_string(), "ipk is of small order");
    }
}
