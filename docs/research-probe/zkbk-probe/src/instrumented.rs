//! `ShowCircuit::generate_constraints` from `show_vrc.rs`, statement for statement, with a
//! constraint meter. Only change: compound statements such as
//! `enforce_bytes_eq(&a, &x.to_bytes_le()?)` are split into `let b = x.to_bytes_le()?;` followed by
//! `enforce_bytes_eq(&a, &b)`, which generates the same constraints in the same order.

use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::*;

use ark_ed_on_bls12_381::constraints::{EdwardsVar as JubJubVar, FqVar};
use ark_ed_on_bls12_381::{EdwardsConfig, Fr as JubjubScalar};

use fp_snark::credential::constraints::{parse_leaf, AttributeVar};
use fp_snark::prf::ddh::{self, constraints::KeyVar};
use fp_snark::signature::{SigVerifyGadget, SignatureScheme};
use fp_snark::vector_commitment::bytes::pedersen::constraints::*;

use crate::show_vrc::*;

/// Records the number of constraints added since the previous mark.
pub struct Meter {
    cs: ConstraintSystemRef<ConstraintF>,
    last_constraints: usize,
    last_witness: usize,
    /// (label, constraints added, witness variables added)
    pub rows: Vec<(String, usize, usize)>,
}

impl Meter {
    pub fn new(cs: ConstraintSystemRef<ConstraintF>) -> Self {
        let last_constraints = cs.num_constraints();
        let last_witness = cs.num_witness_variables();
        Meter { cs, last_constraints, last_witness, rows: Vec::new() }
    }

    pub fn mark(&mut self, label: impl Into<String>) {
        let c = self.cs.num_constraints();
        let w = self.cs.num_witness_variables();
        self.rows.push((label.into(), c - self.last_constraints, w - self.last_witness));
        self.last_constraints = c;
        self.last_witness = w;
    }

    pub fn total(&self) -> usize {
        self.rows.iter().map(|r| r.1).sum()
    }
}

fn enforce_bytes_eq(a: &[UInt8<ConstraintF>], b: &[UInt8<ConstraintF>]) -> Result<()> {
    assert_eq!(a.len(), b.len());
    for (x, y) in a.iter().zip(b) {
        x.enforce_equal(y)?;
    }
    Ok(())
}

/// Mirrors `generate_schnorr_verification_constraints` of show_vrc.rs, with marks.
fn schnorr_section(
    m: &mut Meter,
    who: &str,
    cs: ConstraintSystemRef<ConstraintF>,
    schnorr_parameters: &<S as SignatureScheme>::Parameters,
    signature: &<S as SignatureScheme>::Signature,
    public_key: &<S as SignatureScheme>::PublicKey,
    message: &[u8],
) -> Result<(SVar, Vec<UInt8<ConstraintF>>)> {
    let parameters_var = <SG as SigVerifyGadget<S, ConstraintF>>::ParametersVar::new_constant(cs.clone(), schnorr_parameters)?;
    m.mark(format!("{who} Schnorr: ParametersVar (constant generator)"));
    let signature_var = <SG as SigVerifyGadget<S, ConstraintF>>::SignatureVar::new_witness(cs.clone(), || Ok(signature))?;
    m.mark(format!("{who} Schnorr: SignatureVar alloc (s, e: 2x32 UInt8 witnesses)"));
    let pk_var = <SG as SigVerifyGadget<S, ConstraintF>>::PublicKeyVar::new_witness(cs.clone(), || Ok(public_key))?;
    m.mark(format!("{who} Schnorr: PublicKeyVar alloc (witness point: on-curve + cofactor clearing)"));
    let msg_var = message
        .iter()
        .map(|b| UInt8::new_witness(cs.clone(), || Ok(b)))
        .collect::<Result<Vec<_>>>()?;
    m.mark(format!("{who} Schnorr: message alloc ({} UInt8 witnesses)", message.len()));
    <SG as SigVerifyGadget<S, ConstraintF>>::verify(&parameters_var, &pk_var, &msg_var, &signature_var)?
        .enforce_equal(&Boolean::TRUE)?;
    m.mark(format!(
        "{who} Schnorr: verify ([s]G + [e]pk, Blake2s over {} bytes, compare) + enforce TRUE",
        64 + 64 + message.len()
    ));
    Ok((pk_var, msg_var))
}

/// Same circuit as `ShowCircuit::generate_constraints`, returning the per-section meter.
pub fn generate_constraints_instrumented(c: ShowCircuit, cs: ConstraintSystemRef<ConstraintF>) -> Result<Meter> {
    let mut m = Meter::new(cs.clone());

    // ---------------- Public inputs ----------------
    let issuer_pk_x_input = FqVar::new_input(ark_relations::ns!(cs, "issuer_public_key_x"), || Ok(c.issuer_public_key.x))?;
    let statement_digest_var = FqVar::new_input(ark_relations::ns!(cs, "statement_digest"), || Ok(c.statement_digest))?;
    let context_pseudonym_var = FqVar::new_input(ark_relations::ns!(cs, "context_pseudonym"), || Ok(c.context_pseudonym))?;
    m.mark("public inputs: issuer pk.x, statement digest, context pseudonym (3 x FqVar::new_input)");
    let issuer_prf_base_var = JubJubVar::new_input(ark_relations::ns!(cs, "issuer_prf_base"), || Ok(c.issuer_prf_base))?;
    m.mark("public input: H(ipk) as JubJubVar::new_input (x, y; on-curve check only, NO subgroup check)");

    // ---------------- Merkle openings ----------------
    let params_var = JZVectorCommitmentParamsVar::<ConstraintF, MT, MTVar>::new_constant(cs.clone(), &c.db.vc_params)?;
    m.mark("Merkle: Pedersen parameters (circuit constants)");
    let mut root_var = None;
    let mut parsed: Vec<AttributeVar<ConstraintF>> = Vec::new();
    for (k, &index) in OPENED_ATTRIBUTES.iter().enumerate() {
        let name = c.schema.attributes[index].name.clone();
        let mut opening_var = OpeningVar::new_witness(cs.clone(), || Ok(&c.openings[k]))?;
        m.mark(format!("Merkle[{index} {name}]: opening alloc (root point, {} leaf bytes, path)", c.openings[k].record.0.len()));
        generate_constraints_at_position(cs.clone(), &params_var, &mut opening_var, index);
        m.mark(format!("Merkle[{index} {name}]: generate_constraints_at_position (leaf hash + 3 two-to-one + root eq)"));
        match &root_var {
            None => root_var = Some(opening_var.root_var.clone()),
            Some(root) => opening_var.root_var.enforce_equal(root)?,
        }
        m.mark(format!("Merkle[{index} {name}]: root == first opening's root"));
        parsed.push(parse_leaf(&c.schema, index, &opening_var.leaf_var)?);
        m.mark(format!("parse_leaf[{index} {name}] ({:?})", c.schema.attributes[index].ty));
    }
    let root_var = root_var.unwrap();

    // ---------------- Issuer signature on (schema id || root) ----------------
    let issuer_message = issuer_message(&c.schema, &c.db.commitment());
    let (issuer_pk_var, issuer_msg_var) =
        schnorr_section(&mut m, "issuer", cs.clone(), &c.schnorr_parameters, &c.certification, &c.issuer_public_key, &issuer_message)?;
    let issuer_pk_var: SVar = issuer_pk_var;
    issuer_pk_var.pub_key.x.enforce_equal(&issuer_pk_x_input)?;
    m.mark("issuer pk.x == public input");
    let schema_id_var: Vec<UInt8<ConstraintF>> = c.schema.id.iter().map(|b| UInt8::constant(*b)).collect();
    enforce_bytes_eq(&issuer_msg_var[..8], &schema_id_var)?;
    m.mark("issuer msg[0..8] == schema id (constants)");
    let root_bytes = root_var.to_bytes_le()?;
    m.mark("root.to_bytes_le() (strict decomposition of x and y)");
    enforce_bytes_eq(&issuer_msg_var[8..], &root_bytes)?;
    m.mark("issuer msg[8..72] == root bytes (64 x UInt8 enforce_equal)");

    // ---------------- Holder signature on the statement ----------------
    let (user_pk_var, user_msg_var) = schnorr_section(
        &mut m,
        "holder",
        cs.clone(),
        &c.schnorr_parameters,
        &c.attestation,
        &c.user_public_key,
        &encode_statement(&c.statement_digest),
    )?;
    let user_pk_var: SVar = user_pk_var;
    let sd_bytes = statement_digest_var.to_bytes_le()?;
    m.mark("statement_digest.to_bytes_le() (strict decomposition of a public input)");
    enforce_bytes_eq(&user_msg_var, &sd_bytes)?;
    m.mark("holder msg == statement digest bytes (32 x UInt8 enforce_equal)");
    let upk_x_bytes = user_pk_var.pub_key.x.to_bytes_le()?;
    m.mark("holder pk.x.to_bytes_le()");
    parsed[0].enforce_bytes_equal(&upk_x_bytes)?;
    m.mark("leaf pk == holder pk.x bytes");

    // ---------------- Pseudonyms ----------------
    let key_var = KeyVar::<JubjubScalar, ConstraintF>::new_witness(ark_relations::ns!(cs, "prf_key"), || Ok(c.prf_key))?;
    m.mark("PRF key: KeyVar alloc (252 Boolean witnesses)");
    let pseudonym_var = ddh::constraints::evaluate_input_base(&key_var, &issuer_prf_base_var)?;
    m.mark("DDH PRF #1: evaluate_input_base, [K]H(ipk) (variable base, 252-bit double-and-add)");
    let ps_bytes = pseudonym_var.to_bytes_le()?;
    m.mark("PRF #1 output x.to_bytes_le()");
    parsed[1].enforce_bytes_equal(&ps_bytes)?;
    m.mark("leaf pseudonym == PRF #1 output bytes");
    let context_base = ddh::hash_to_curve::<EdwardsConfig>(CONTEXT);
    let ctx_out = ddh::constraints::evaluate_constant_base(&key_var, &context_base)?;
    m.mark("DDH PRF #2: evaluate_constant_base, [K]H(ctx) (fixed base, 2-bit lookups)");
    ctx_out.enforce_equal(&context_pseudonym_var)?;
    m.mark("PRF #2 output == context pseudonym public input");

    // ---------------- Predicates ----------------
    parsed[2].enforce_enum_in(&ALLOWED_COUNTRIES.map(|c| c as u8))?;
    m.mark("predicate: citizenship enforce_enum_in([USA, UK])");
    let (y, mo, d) = SHOW_DATE;
    parsed[3].enforce_date_at_most(y - 18, mo, d)?;
    m.mark("predicate: date_of_birth enforce_date_at_most(constant)");
    parsed[4].enforce_enum_in(&[REQUIRED_OCCUPATION as u8])?;
    m.mark("predicate: occupation enforce_enum_in([Cryptographer])");

    Ok(m)
}
