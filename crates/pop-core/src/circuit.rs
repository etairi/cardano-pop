//! The attestation circuit (SPEC §5.2–5.3): zkbk's ShowVRC `ShowCircuit` with the changes of
//! SPEC §1.2.
//!
//! The constraint system is adapted from `fp-snark/tests/common/show_vrc.rs` of the zkbk fork
//! (branch `bls12-381-credentials` @ 6b52cb5): `ShowCircuit::generate_constraints`,
//! `generate_schnorr_verification_constraints`, `enforce_bytes_eq`, `encode_statement`. That file
//! is test code and cannot be imported, so the needed parts are copied here (zkbk, like this
//! repository, is licensed under Apache-2.0), changed only where SPEC §1.2 says:
//!
//! * `H(ctx)` is a **public input** (inputs 5, 6), evaluated with
//!   `ddh::constraints::evaluate_input_base` exactly like `H(ipk)`, instead of a circuit
//!   constant with `evaluate_constant_base`: one verifying key serves every survey;
//! * the predicate is `adult_since ≤ today ≤ expiry` on `UInt{32}` day-number leaves against the
//!   public input `today` (input 7), instead of constant `Date` comparisons;
//! * four openings (leaves 0, 1, 5, 6) instead of five;
//! * the statement is the on-chain-computable digest of `(survey_ref, kh)` (SPEC §5.1).
//!
//! Public inputs, in allocation (= Groth16) order: `ipk.x`, `statement`, `nullifier`,
//! `H(ipk).x`, `H(ipk).y`, `H(ctx).x`, `H(ctx).y`, `today`.
//!
//! Constraints (SPEC §5.3):
//! 1. openings of leaves 0, 1, 5, 6, each pinned with `generate_constraints_at_position`, one
//!    common root, each parsed with `parse_leaf`;
//! 2. issuer Schnorr verification (zkbk gadget) of `schema_id ‖ root` under a key whose
//!    x-coordinate equals input 0; the schema-id bytes are constants;
//! 3. holder Schnorr verification of `LE32(statement)` under a key whose x-coordinate equals
//!    leaf 0;
//! 4. `KeyVar` K; `x([K]·(input 3, input 4))` equals leaf 1 (bytes);
//! 5. `x([K]·(input 5, input 6))` equals input 2;
//! 6. `today < 2³²`; `today − adult_since` and `expiry − today` each decompose into 32 bits.
//!
//! **Both bases must be exactly the specified hashes, and the circuit cannot check that.**
//! `evaluate_input_base` proves "`y` is the x-coordinate of `[K]·base`" for whatever on-curve
//! `base` is in the instance (`new_input` checks the curve equation only, not subgroup
//! membership). The verifier supplies both, and both are pinned on-chain:
//!
//! * `H(ctx)` is derived by `pop_attest` from `survey_ref` with the hint verification of
//!   `hash_to_curve_b256(ctx_bytes)`. The circuit alone does not tie `H(ctx)` to the statement
//!   (test `ctx_binding_is_the_verifiers_job`); the verifier derives both from the same
//!   `survey_ref`.
//! * `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x))` is read from the issuer registry datum.
//!   **Any base other than exactly `H(ipk)` would give every holder of the issuer extra valid
//!   nullifiers in every survey.** With the base `[r]·H(ipk)` (`r ≢ 0 mod ℓ`) a holder uses the
//!   key `K·r⁻¹`, reproduces the certified pseudonym `x([K]·H(ipk))` and obtains the nullifier
//!   `x([K·r⁻¹]·H(ctx))`; `r = −1` gives `q − N`. These bases are computable from the public
//!   `ipk` alone and lie in the prime-order subgroup, so a subgroup check of the base would not
//!   help; torsion bases such as `H(ipk) + (0, −1)` work as well (for holders whose `K` is even).
//!   Registration is permissionless, so under SPEC v1 (base = zkbk's BLAKE2b-512
//!   `ddh::hash_to_curve`, which Plutus cannot evaluate) anyone could register a "copycat" entry
//!   with an honest issuer's `ipk` and such a base, and `pop_attest` accepted proofs against it.
//!   Since SPEC v1.1 the registry script checks `prf_base = H(ipk)` at `Register` from a hint and
//!   `Update` keeps it fixed (SPEC §6.1; native mirror [`crate::registry::check_register_datum`]),
//!   so every entry of the registry has the right base; the off-chain trust check
//!   [`crate::plutus::IssuerDatum::issuer_public`] is defence in depth. Tests:
//!   `copycat_prf_base_gives_every_holder_extra_nullifiers`,
//!   `torsion_prf_base_gives_holders_with_even_keys_a_second_nullifier` and
//!   `prover_chosen_h_ipk_would_give_a_second_nullifier` in `tests/circuit.rs`;
//!   `slow_copycat_registry_entry_is_refused_at_registration` in `tests/groth16.rs` (real proofs);
//!   `register_checks_refuse_every_other_base` in [`crate::registry`];
//!   `issuer_trust_check_rejects_every_bad_entry` in [`crate::plutus`].

use ark_ed_on_bls12_381::constraints::{EdwardsVar as JubjubVar, FqVar};
use ark_ed_on_bls12_381::{EdwardsConfig, EdwardsProjective};
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use fp_snark::credential::constraints::{parse_leaf, AttributeVar};
use fp_snark::prf::ddh::{self, constraints::KeyVar};
use fp_snark::signature::schnorr::constraints::{PublicKeyVar, SchnorrSignatureVerifyGadget};
use fp_snark::signature::{SigVerifyGadget, SignatureScheme};
use fp_snark::vector_commitment::bytes::pedersen::constraints::{
    generate_constraints_at_position, JZVectorCommitmentOpeningProofVar, JZVectorCommitmentParamsVar,
};
use rand::{CryptoRng, RngCore};

use crate::consts::{
    ATTR_ADULT_SINCE, ATTR_EXPIRY, ATTR_PK, ATTR_PSEUDONYM, KEY_HASH_LEN, NUM_PUBLIC_INPUTS, OPENED_ATTRIBUTES, SCHEMA_ID,
};
use crate::credential::{
    issuer_message, issuer_prf_base, merkle_params, schema, schnorr_params, Credential, MTVar, Opening, Schnorr, SchnorrParameters,
    Signature, MT,
};
use crate::encoding::{encode_public_key, fq_to_le32};
use crate::issuance::HolderSecrets;
use crate::statement::{h_ctx, nullifier, statement, SurveyRef};
use crate::{Fq, JubjubAffine, JubjubScalar, PopError, Result};

type SG = SchnorrSignatureVerifyGadget<EdwardsProjective, JubjubVar>;
type SVar = PublicKeyVar<EdwardsProjective, JubjubVar>;
type OpeningVar = JZVectorCommitmentOpeningProofVar<Fq, MT, MTVar>;

/// zkbk `encode_statement`: `LE32(statement)`, the message the holder signs.
pub fn encode_statement(statement: &Fq) -> [u8; 32] {
    fq_to_le32(statement)
}

/// The attestation circuit: witness and public inputs (see the module documentation).
///
/// All fields are public so that tests can build tampered instances; [`build_witness`] builds
/// the honest one.
#[derive(Clone)]
pub struct AttestCircuit {
    /// Openings of leaves 0, 1, 5, 6 ([`OPENED_ATTRIBUTES`] order), all against one root.
    pub openings: Vec<Opening>,
    /// The message the issuer signed: `schema_id ‖ utils::serialize(root)` (72 bytes).
    pub issuer_message: Vec<u8>,
    pub issuer_public_key: JubjubAffine,
    pub issuer_signature: Signature,
    /// The message the holder signed: `LE32(statement)` (32 bytes).
    pub holder_message: Vec<u8>,
    pub holder_public_key: JubjubAffine,
    pub holder_signature: Signature,
    /// The holder's PRF key `K`.
    pub prf_key: JubjubScalar,
    // ---------------- public inputs (SPEC §5.2) ----------------
    /// Input 0: `ipk.x`.
    pub issuer_pk_x: Fq,
    /// Input 1: `statement`.
    pub statement: Fq,
    /// Input 2: `nullifier`.
    pub nullifier: Fq,
    /// Inputs 3, 4: `H(ipk)`.
    pub issuer_prf_base: JubjubAffine,
    /// Inputs 5, 6: `H(ctx)`.
    pub ctx_base: JubjubAffine,
    /// Input 7: `today` (a field element so that out-of-range values can be tested).
    pub today: Fq,
}

impl AttestCircuit {
    /// The public inputs in Groth16 order (SPEC §5.2).
    pub fn public_inputs(&self) -> Vec<Fq> {
        let v = vec![
            self.issuer_pk_x,
            self.statement,
            self.nullifier,
            self.issuer_prf_base.x,
            self.issuer_prf_base.y,
            self.ctx_base.x,
            self.ctx_base.y,
            self.today,
        ];
        debug_assert_eq!(v.len(), NUM_PUBLIC_INPUTS);
        v
    }

    /// An honest instance with fresh random keys and credential. Used by Groth16 setup to fix the
    /// circuit's shape (the witness values themselves are ignored in setup mode) and by tests.
    pub fn sample<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        use crate::issuance::{issue, IssuePolicy, IssueRequest, IssuerSecret, MockPav, RequestedAttributes};
        use crate::statement::Date;
        let issuer = IssuerSecret::generate(rng);
        let holder = HolderSecrets::generate(rng);
        let attrs = RequestedAttributes { name: "Sample".into(), date_of_birth: Date::new(1990, 1, 1).expect("date"), citizenship: 0 };
        let req = IssueRequest::new(&holder, &issuer.pk, attrs, "sample", rng);
        let today = 20_000;
        let cred =
            issue(&issuer, &req, &mut MockPav::in_memory(), IssuePolicy { today, validity_days: 365 }, rng).expect("sample issuance");
        let mut tx_id = [0u8; 32];
        rng.fill_bytes(&mut tx_id);
        let survey = SurveyRef { tx_id, index: 0 };
        build_witness(&cred, &holder, &survey, &[0x5a; KEY_HASH_LEN], today, rng).expect("sample witness").0
    }
}

/// The verifier-side view of an attestation: everything needed to compute the public inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestPublic {
    pub issuer_pk: JubjubAffine,
    pub issuer_prf_base: JubjubAffine,
    pub survey: SurveyRef,
    pub voter: [u8; KEY_HASH_LEN],
    pub today: u32,
    pub nullifier: Fq,
}

impl AttestPublic {
    /// The public inputs (SPEC §5.2), computed as the verifier does: `statement` from
    /// `(survey, voter)`, `H(ctx)` from `survey`.
    pub fn public_inputs(&self) -> Vec<Fq> {
        crate::groth16::public_inputs(
            self.issuer_pk.x,
            statement(&self.survey, &self.voter),
            self.nullifier,
            &self.issuer_prf_base,
            &h_ctx(&self.survey),
            self.today as u64,
        )
    }
}

/// zkbk ShowVRC `generate_schnorr_verification_constraints`, specialised to Jubjub: allocates the
/// public key and the message as witnesses and enforces that the signature verifies.
fn schnorr_verification_constraints(
    cs: ConstraintSystemRef<Fq>,
    parameters: &SchnorrParameters,
    signature: &Signature,
    public_key: &JubjubAffine,
    message: &[u8],
) -> std::result::Result<(SVar, Vec<UInt8<Fq>>), SynthesisError> {
    let parameters_var = <SG as SigVerifyGadget<Schnorr, Fq>>::ParametersVar::new_constant(cs.clone(), parameters)?;
    let signature_var = <SG as SigVerifyGadget<Schnorr, Fq>>::SignatureVar::new_witness(cs.clone(), || Ok(signature))?;
    let pk_var = SVar::new_witness(cs.clone(), || Ok(public_key))?;
    let msg_var = message.iter().map(|b| UInt8::new_witness(cs.clone(), || Ok(b))).collect::<std::result::Result<Vec<_>, _>>()?;
    SG::verify(&parameters_var, &pk_var, &msg_var, &signature_var)?.enforce_equal(&Boolean::TRUE)?;
    Ok((pk_var, msg_var))
}

/// zkbk ShowVRC `enforce_bytes_eq`.
fn enforce_bytes_eq(a: &[UInt8<Fq>], b: &[UInt8<Fq>]) -> std::result::Result<(), SynthesisError> {
    assert_eq!(a.len(), b.len());
    for (x, y) in a.iter().zip(b) {
        x.enforce_equal(y)?;
    }
    Ok(())
}

fn uint_value(attr: &AttributeVar<Fq>) -> FqVar {
    match attr {
        AttributeVar::UInt(v) => v.clone(),
        _ => unreachable!("adult_since and expiry are UInt attributes"),
    }
}

impl ConstraintSynthesizer<Fq> for AttestCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fq>) -> std::result::Result<(), SynthesisError> {
        self.synthesize(cs, &mut |_, _| {})
    }
}

impl AttestCircuit {
    /// The number of constraints added by each part of the circuit (SPEC §5.3 items), in order.
    pub fn constraint_breakdown(self) -> Result<Vec<(&'static str, usize)>> {
        let cs = ark_relations::r1cs::ConstraintSystem::<Fq>::new_ref();
        cs.set_optimization_goal(ark_relations::r1cs::OptimizationGoal::Constraints);
        let mut marks: Vec<(&'static str, usize)> = Vec::new();
        self.synthesize(cs.clone(), &mut |label, cs| marks.push((label, cs.num_constraints())))?;
        let mut prev = 0;
        Ok(marks
            .into_iter()
            .map(|(label, total)| {
                let d = total - prev;
                prev = total;
                (label, d)
            })
            .collect())
    }

    /// The constraint system of the module documentation; `mark` is called after each part.
    fn synthesize(
        self,
        cs: ConstraintSystemRef<Fq>,
        mark: &mut dyn FnMut(&'static str, &ConstraintSystemRef<Fq>),
    ) -> std::result::Result<(), SynthesisError> {
        // The shape (and hence the verifying key) depends on these lengths: fixed by the protocol.
        assert_eq!(self.openings.len(), OPENED_ATTRIBUTES.len(), "four openings");
        assert_eq!(self.issuer_message.len(), 72, "issuer message = schema id (8) ‖ root (64)");
        assert_eq!(self.holder_message.len(), 32, "holder message = LE32(statement)");

        // ---------------- Public inputs (allocation order = verifier's input order) ----------
        let ipk_x_input = FqVar::new_input(ark_relations::ns!(cs, "ipk_x"), || Ok(self.issuer_pk_x))?;
        let statement_var = FqVar::new_input(ark_relations::ns!(cs, "statement"), || Ok(self.statement))?;
        let nullifier_var = FqVar::new_input(ark_relations::ns!(cs, "nullifier"), || Ok(self.nullifier))?;
        // H(ipk), allocated as x, then y (Input mode: on-curve check only)
        let issuer_prf_base_var = JubjubVar::new_input(ark_relations::ns!(cs, "h_ipk"), || Ok(self.issuer_prf_base))?;
        // H(ctx), allocated as x, then y
        let ctx_base_var = JubjubVar::new_input(ark_relations::ns!(cs, "h_ctx"), || Ok(self.ctx_base))?;
        let today_var = FqVar::new_input(ark_relations::ns!(cs, "today"), || Ok(self.today))?;
        mark("public inputs (8; on-curve checks of H(ipk), H(ctx))", &cs);

        // ---------------- 1. Merkle openings, pinned to their schema position ----------------
        let schema = schema();
        let params_var = JZVectorCommitmentParamsVar::<Fq, MT, MTVar>::new_constant(cs.clone(), merkle_params())?;
        let mut root_var = None;
        let mut parsed: Vec<AttributeVar<Fq>> = Vec::new();
        for (k, &index) in OPENED_ATTRIBUTES.iter().enumerate() {
            let mut opening_var = OpeningVar::new_witness(cs.clone(), || Ok(&self.openings[k]))?;
            generate_constraints_at_position(cs.clone(), &params_var, &mut opening_var, index);
            // all openings are against one root
            match &root_var {
                None => root_var = Some(opening_var.root_var.clone()),
                Some(root) => opening_var.root_var.enforce_equal(root)?,
            }
            // parse and range-check the leaf according to the schema
            parsed.push(parse_leaf(&schema, index, &opening_var.leaf_var)?);
        }
        let root_var = root_var.expect("four openings");
        debug_assert_eq!(OPENED_ATTRIBUTES, [ATTR_PK, ATTR_PSEUDONYM, ATTR_ADULT_SINCE, ATTR_EXPIRY]);
        mark("1. four Merkle openings + parse_leaf", &cs);

        // ---------------- 2. Issuer signature on (schema id ‖ root) ----------------
        let schnorr_parameters = schnorr_params();
        let (issuer_pk_var, issuer_msg_var) = schnorr_verification_constraints(
            cs.clone(),
            &schnorr_parameters,
            &self.issuer_signature,
            &self.issuer_public_key,
            &self.issuer_message,
        )?;
        issuer_pk_var.pub_key.x.enforce_equal(&ipk_x_input)?;
        let schema_id_var: Vec<UInt8<Fq>> = SCHEMA_ID.iter().map(|b| UInt8::constant(*b)).collect();
        enforce_bytes_eq(&issuer_msg_var[..8], &schema_id_var)?;
        enforce_bytes_eq(&issuer_msg_var[8..], &root_var.to_bytes_le()?)?;
        mark("2. issuer Schnorr verify + key/schema/root bindings", &cs);

        // ---------------- 3. Holder signature on LE32(statement) ----------------
        let (holder_pk_var, holder_msg_var) = schnorr_verification_constraints(
            cs.clone(),
            &schnorr_parameters,
            &self.holder_signature,
            &self.holder_public_key,
            &self.holder_message,
        )?;
        enforce_bytes_eq(&holder_msg_var, &statement_var.to_bytes_le()?)?;
        // the signing key is the one certified in the credential (leaf 0)
        parsed[0].enforce_bytes_equal(&holder_pk_var.pub_key.x.to_bytes_le()?)?;
        mark("3. holder Schnorr verify + statement/leaf-0 bindings", &cs);

        // ---------------- 4./5. DDH PRF: PRF_K(ipk) is certified, PRF_K(ctx) is the nullifier --
        // KeyVar allocates the 252 little-endian bits of K without a range check (K < 2^252, not
        // K < ℓ). None is needed here: both outputs are x([K]·B) for bases B in the prime-order
        // subgroup of order ℓ (the verifier supplies H(ctx), a cofactor-cleared hash output
        // derived on-chain, and H(ipk), the cofactor-cleared hash of ipk that the registry
        // checked at registration, SPEC §6.1), so they depend only on K mod ℓ. A prover using
        // K' = K + ℓ < 2^252 gets exactly the same certified pseudonym and the same nullifier;
        // there is no second nullifier per credential and survey (unlike a nullifier hashed from
        // the key bits). With other bases K would not be unique (module documentation).
        let key_var = KeyVar::<JubjubScalar, Fq>::new_witness(ark_relations::ns!(cs, "prf_key"), || Ok(self.prf_key))?;
        mark("4a. KeyVar (252 bits)", &cs);
        // 4. x([K]·H(ipk)) is the certified pseudonym (leaf 1)
        let pseudonym_var = ddh::constraints::evaluate_input_base::<EdwardsConfig>(&key_var, &issuer_prf_base_var)?;
        parsed[1].enforce_bytes_equal(&pseudonym_var.to_bytes_le()?)?;
        mark("4b. x([K]·H(ipk)) = leaf 1", &cs);
        // 5. x([K]·H(ctx)) is the public nullifier
        ddh::constraints::evaluate_input_base::<EdwardsConfig>(&key_var, &ctx_base_var)?.enforce_equal(&nullifier_var)?;
        mark("5. x([K]·H(ctx)) = nullifier", &cs);

        // ---------------- 6. adult_since ≤ today ≤ expiry ----------------
        // adult_since and expiry are parsed UInt{32} leaves, hence < 2^32. With today < 2^32 too,
        // a negative difference wraps to ≥ q − 2^32 > 2^32 and has no 32-bit decomposition, so the
        // two decompositions are exactly the integer comparisons. (The two differences alone
        // already imply adult_since ≤ today ≤ expiry < 2^32; the explicit range check of today is
        // kept as SPEC §5.3 item 6 prescribes.)
        let adult_since_var = uint_value(&parsed[2]);
        let expiry_var = uint_value(&parsed[3]);
        let _ = today_var.to_bits_le_with_top_bits_zero(32)?;
        let _ = (&today_var - &adult_since_var).to_bits_le_with_top_bits_zero(32)?;
        let _ = (&expiry_var - &today_var).to_bits_le_with_top_bits_zero(32)?;
        mark("6. today < 2^32, adult_since <= today <= expiry", &cs);

        Ok(())
    }
}

/// Builds the honest attestation witness: `(credential, holder secrets, survey_ref, kh, today)`
/// → circuit (the issuer key is the credential's `issuer_pk`, which the verifier takes from the
/// registry). Checks natively first that the credential verifies, belongs to the holder, and
/// that the holder is eligible on `today` (`adult_since ≤ today ≤ expiry`).
pub fn build_witness<R: RngCore + CryptoRng>(
    credential: &Credential,
    holder: &HolderSecrets,
    survey: &SurveyRef,
    kh: &[u8; KEY_HASH_LEN],
    today: u32,
    rng: &mut R,
) -> Result<(AttestCircuit, AttestPublic)> {
    credential.verify_for_holder(&holder.pk, &holder.prf_key)?;
    let a = &credential.attributes;
    if today < a.adult_since {
        return Err(PopError::NotEligible(format!("not adult on day {today} (adult since day {})", a.adult_since)));
    }
    if today > a.expiry {
        return Err(PopError::NotEligible(format!("credential expired on day {} (today {today})", a.expiry)));
    }
    let db = credential.db()?;
    debug_assert_eq!(db.commitment(), credential.root);
    let openings: Vec<Opening> = OPENED_ATTRIBUTES.iter().map(|&i| credential.opening(&db, i)).collect();
    let st = statement(survey, kh);
    let holder_message = encode_statement(&st).to_vec();
    let holder_signature = Schnorr::sign(&schnorr_params(), &holder.schnorr_secret_key(), &holder_message, rng)
        .map_err(|e| PopError::Invalid(format!("holder signature: {e}")))?;
    let issuer_prf_base = issuer_prf_base(&credential.issuer_pk);
    let nullifier = nullifier(&holder.prf_key, survey);
    debug_assert_eq!(credential.attributes.pk, encode_public_key(&holder.pk));
    let circuit = AttestCircuit {
        openings,
        issuer_message: issuer_message(&credential.root),
        issuer_public_key: credential.issuer_pk,
        issuer_signature: credential.signature()?,
        holder_message,
        holder_public_key: holder.pk,
        holder_signature,
        prf_key: holder.prf_key,
        issuer_pk_x: credential.issuer_pk.x,
        statement: st,
        nullifier,
        issuer_prf_base,
        ctx_base: h_ctx(survey),
        today: Fq::from(today as u64),
    };
    let public = AttestPublic { issuer_pk: credential.issuer_pk, issuer_prf_base, survey: *survey, voter: *kh, today, nullifier };
    debug_assert_eq!(circuit.public_inputs(), public.public_inputs());
    Ok((circuit, public))
}
