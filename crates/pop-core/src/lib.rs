//! # pop-core
//!
//! The cryptographic core of the personhood-gated CIP-179 survey prototype specified in
//! `docs/SPEC.md` (v1.2): the proof-of-personhood construction of [CGLMPS26] (ePrint 2026/333,
//! Construction II, Fig. 3) as instantiated by the zkbk fork (`fp-snark`: Groth16 over
//! BLS12-381, Schnorr signatures over Jubjub, a Pedersen-hash Merkle tree, the DDH PRF), with the
//! changes of SPEC §1.2 that Plutus verification and per-survey voting require.
//!
//! A holder of a personhood credential (PHC) from a registered issuer proves, for a CIP-179
//! survey and a fresh per-survey payment key `kh`, that the credential is valid and unexpired,
//! that the holder is an adult on day `today`, that `kh` is bound to the survey, and reveals the
//! per-survey nullifier `x([K]·H(ctx))`; the `pop_attest` Plutus script checks the proof.
//!
//! ## Modules
//!
//! | module | SPEC | contents |
//! |---|---|---|
//! | [`consts`] | preamble, §2.1, §3, §5 | `q`, `ℓ`, Jubjub `d`, `g = 7`, domain tags, schema id, attribute indices, `DAY_MS` |
//! | [`encoding`] | §2.3, §6.1 | BLAKE2b, field/point byte and integer encodings, issuer NFT asset name, serde adapters |
//! | [`h2c`] | §2.2 | `hash_to_curve_b256`, hints, the on-chain hint verification [`h2c::verify_hint`] |
//! | [`credential`] | §2.3, §3 | schema `PHCADA01`, Merkle parameters, `issuer_message`, `H(ipk)`, the [`credential::Credential`] file |
//! | [`issuance`] | §3.1 | issuer/holder keys, `π_PRF` and `π_pk`, the mock PAV oracle with renewals, [`issuance::issue`] |
//! | [`registry`] | §3.1, §6.1, §8 | registry entries: [`registry::Registration`], the issuer authorization in `info`, the `Register` datum checks (with the small-order test of v1.2) and their hint-free verdict for a tally |
//! | [`statement`] | §5.1 | `ctx_bytes`, `H(ctx)`, the statement digest, the nullifier, day numbers and dates |
//! | [`circuit`] | §5.2–5.3 | [`circuit::AttestCircuit`] (adapted from zkbk ShowVRC) and its witness builder |
//! | [`groth16`] | §2.3 | setup / prove / verify, key files, [`groth16::circuit_id`] |
//! | [`plutus`] | §6 | [`plutus::PlutusData`] (CBOR, cardano-cli JSON, files) and the typed on-chain records |
//! | [`attestation`] | §6.2 | create and natively verify an attestation |
//! | [`files`] | | load / save of the JSON files ([`files::JsonFile`]), atomic writes |
//!
//! ## API for `pop` (pop-cli)
//!
//! Every function that needs randomness takes an `RngCore + CryptoRng`: pass `rand::rngs::OsRng`.
//!
//! * **Files.** `T::load(path)` / `t.save(path)` / `t.save_new(path)` ([`files::JsonFile`]) for
//!   [`IssuerSecret`], [`IssuerPublic`], [`HolderSecrets`], [`IssueRequest`], [`Credential`] and
//!   [`Attestation`]; secret files are written with mode `0600` and `save_new` never replaces a
//!   file. PAV state: [`MockPav::open`] / [`MockPav::save`]. Groth16 keys:
//!   [`groth16::read_proving_key`], [`groth16::read_verifying_key`] (and the `write_*`
//!   counterparts). Datums and redeemers for cardano-cli: [`PlutusData::write_json_file`],
//!   [`PlutusData::write_cbor_file`], [`PlutusData::read_file`].
//! * **Issuer.** [`IssuerSecret::generate`], [`IssuerSecret::public`]; issuance with
//!   [`issue`]`(&issuer, &request, &mut pav, IssuePolicy { today, validity_days }, rng)`, which
//!   verifies `π_PRF` and `π_pk`, applies the one-`P_U`-per-identifier rule (renewals keep the
//!   `revocation_id`) and saves the PAV state before it returns the credential.
//! * **Registry entry.** [`registry::Registration::new`]`(&issuer, seed, &admin, rng)` gives the
//!   NFT asset name, the [`IssuerDatum`] (with the authorization as `info`) and the mint redeemer
//!   [`RegistryMint::Register`]`{ seed, prf_hint }`; lower level: [`IssuerDatum::new`],
//!   [`RegistryMint::register`], [`IssuerPublic::prf_hint`]. Authorization:
//!   [`registry::issuer_authorization`], [`registry::verify_issuer_authorization`],
//!   [`IssuerDatum::authorization_ok`]. Trust check of a datum: [`IssuerDatum::issuer_public`];
//!   which `Register` rule of SPEC §6.1 a datum violates, without a hint (for the tally's
//!   per-entry verdict, SPEC §8 rule 5): [`registry::register_datum_violation`], with the
//!   small-order test [`registry::is_small_order`].
//! * **Holder.** [`HolderSecrets::generate`], [`IssueRequest::new`] (also for renewals: same
//!   secrets, same `P_U`), [`Credential::verify_for_holder`].
//! * **Vote.** [`create_attestation`]`(&proving_key, &credential, &holder, &AttestationRequest {
//!   survey, voter, today, issuer_asset_name }, rng)` → `(Attestation, AttestPublic)`; the
//!   withdraw redeemer is [`plutus::redeemer_to_plutus`]`(&[att])?`, then `.to_cbor()` /
//!   `.to_cbor_hex()` / `.to_json_detailed()` or the file writers.
//! * **Verify / tally.** [`verify_attestation`]`(&groth16::prepare(&vk), &att, &datum)` (the
//!   native mirror of `pop_attest`'s per-entry checks); [`plutus::redeemer_from_plutus`] decodes a
//!   withdraw redeemer exactly as the ledger accepts it.
//! * **Deployment.** [`plutus::pop_attest_params_cbor_hex`]`(&registry_policy, &vk)` gives the
//!   two `aiken blueprint apply` arguments (the second is
//!   `PlutusVerifyingKey::from_vk(&vk).to_cbor_hex()`); [`groth16::circuit_id`]`(&vk)` gives the
//!   32 bytes of CIP-179 key 9.
//!
//! ## Conventions
//!
//! * `Fq` is the BLS12-381 scalar field = Jubjub's base field = the constraint field;
//!   `JubjubScalar` is Jubjub's scalar field (`ℓ`).
//! * Randomness: every function that needs randomness takes an `RngCore + CryptoRng`; production
//!   callers pass `rand::rngs::OsRng`. Only tests use seeded generators, and say so.
//!
//! [CGLMPS26]: https://eprint.iacr.org/2026/333

pub mod attestation;
pub mod circuit;
pub mod consts;
pub mod credential;
pub mod encoding;
pub mod files;
pub mod groth16;
pub mod h2c;
pub mod issuance;
pub mod plutus;
pub mod registry;
pub mod statement;

/// BLS12-381 `Fr` = Jubjub's base field `F_q`, the constraint field of the circuit.
pub type Fq = ark_ed_on_bls12_381::Fq;
/// Jubjub's scalar field `Z_ℓ`.
pub type JubjubScalar = ark_ed_on_bls12_381::Fr;
/// A Jubjub point (affine, twisted Edwards).
pub type JubjubAffine = ark_ed_on_bls12_381::EdwardsAffine;

/// Errors of this crate.
#[derive(Debug, thiserror::Error)]
pub enum PopError {
    #[error("encoding error: {0}")]
    Encoding(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("verification failed: {0}")]
    Verification(String),
    #[error("not eligible: {0}")]
    NotEligible(String),
    #[error("PAV oracle: {0}")]
    Pav(String),
    #[error("Plutus data: {0}")]
    Plutus(String),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("serialization: {0}")]
    Serialization(#[from] ark_serialize::SerializationError),
    #[error("constraint synthesis: {0}")]
    Synthesis(#[from] ark_relations::r1cs::SynthesisError),
    /// An error while reading, checking or writing the file `path`.
    #[error("{}: {source}", .path.display())]
    File {
        path: std::path::PathBuf,
        #[source]
        source: Box<PopError>,
    },
}

impl PopError {
    /// `err`, annotated with the file it concerns.
    pub fn in_file(path: &std::path::Path, err: PopError) -> PopError {
        PopError::File { path: path.to_path_buf(), source: Box::new(err) }
    }
}

/// `Result` with [`PopError`].
pub type Result<T> = std::result::Result<T, PopError>;

pub use attestation::{create_attestation, verify_attestation, AttestationRequest};
pub use circuit::{build_witness, AttestCircuit, AttestPublic};
pub use credential::Credential;
pub use files::JsonFile;
pub use h2c::{hash_to_curve_b256, hash_to_curve_b256_with_hint, verify_hint, H2CHint};
pub use issuance::{issue, Admission, HolderSecrets, IssuePolicy, IssueRequest, IssuerPublic, IssuerSecret, MockPav, RequestedAttributes};
pub use plutus::{
    Attestation, FromPlutusData, IssuerDatum, OutputReference, PlutusData, PlutusVerifyingKey, RegistryMint, RegistrySpend, ToPlutusData,
};
pub use registry::Registration;
pub use statement::SurveyRef;
