//! Finer cost breakdowns. Each re-implementation is checked against the total of the real gadget
//! (`reference`) so that the split is trustworthy.

use core::cmp::Ordering;

use ark_crypto_primitives::crh::{CRHSchemeGadget, TwoToOneCRHSchemeGadget};
use ark_ff::PrimeField;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::*;

use ark_ed_on_bls12_381::constraints::EdwardsVar as JubJubVar;
use ark_ed_on_bls12_381::EdwardsProjective as JubJub;

use fp_snark::credential::constraints::{parse_leaf, AttributeVar};
use fp_snark::credential::{AttributeValue, CredentialSchema};
use fp_snark::merkle_tree::constraints::{ConfigGadget, DigestVarConverter, PathVar};
use fp_snark::merkle_tree::Config;
use fp_snark::random_oracle::blake2s::constraints::{ParametersVar as B2SParamsVar, ROGadget};
use fp_snark::random_oracle::blake2s::RO;
use fp_snark::random_oracle::RandomOracleGadget;
use fp_snark::signature::{schnorr, SigVerifyGadget, SignatureScheme};
use fp_snark::utils;
use fp_snark::vector_commitment::bytes::pedersen::constraints::*;

use crate::instrumented::Meter;
use crate::show_vrc::*;

type LH = <MTVar as ConfigGadget<MT, ConstraintF>>::LeafHash;
type TH = <MTVar as ConfigGadget<MT, ConstraintF>>::TwoToOneHash;
type LC = <MTVar as ConfigGadget<MT, ConstraintF>>::LeafInnerConverter;

pub type Rows = Vec<(String, usize, usize)>;

/// One Merkle opening (alloc + `generate_constraints_at_position`), split into steps.
pub fn merkle_breakdown(c: &ShowCircuit, k: usize) -> Result<(Rows, usize)> {
    let index = OPENED_ATTRIBUTES[k];
    let opening = &c.openings[k];

    // reference: the library's allocation + membership gadget
    let cs_ref = ConstraintSystem::<ConstraintF>::new_ref();
    let params_ref = JZVectorCommitmentParamsVar::<ConstraintF, MT, MTVar>::new_constant(cs_ref.clone(), &c.db.vc_params)?;
    let mut ov = OpeningVar::new_witness(cs_ref.clone(), || Ok(opening))?;
    generate_constraints_at_position(cs_ref.clone(), &params_ref, &mut ov, index);
    assert!(cs_ref.is_satisfied()?);
    let reference = cs_ref.num_constraints();

    // re-implementation (same allocation order as JZVectorCommitmentOpeningProofVar::new_variable)
    let cs = ConstraintSystem::<ConstraintF>::new_ref();
    let mut m = Meter::new(cs.clone());
    let params_var = JZVectorCommitmentParamsVar::<ConstraintF, MT, MTVar>::new_constant(cs.clone(), &c.db.vc_params)?;
    let root = JubJubVar::new_witness(cs.clone(), || Ok(opening.root))?;
    m.mark("root: JubJubVar::new_witness (on-curve + cofactor clearing by 3 doublings)");
    let leaf: Vec<UInt8<ConstraintF>> = opening
        .record
        .0
        .iter()
        .map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)))
        .collect::<Result<_>>()?;
    m.mark(format!("leaf: {} UInt8 witnesses", leaf.len()));
    let mut path = PathVar::<MT, ConstraintF, MTVar>::new_witness(cs.clone(), || Ok(&opening.path))?;
    m.mark(format!(
        "path: leaf-sibling + {} inner digests (witness points) + {} position Booleans",
        opening.path.auth_path.len(),
        opening.path.auth_path.len() + 1
    ));
    let num_bits = path.auth_path.len() + 1;
    path.set_leaf_position((0..num_bits).map(|i| Boolean::constant((index >> i) & 1 == 1)).collect());
    let leaf_hash = <LH as CRHSchemeGadget<<MT as Config>::LeafHash, ConstraintF>>::evaluate(&params_var.leaf_crh_params_var, &leaf)?;
    m.mark("leaf hash: Pedersen CRH gadget, 1024-bit zero-padded input");
    let left = path.leaf_is_right_child.select(&path.leaf_sibling, &leaf_hash)?;
    let right = path.leaf_is_right_child.select(&leaf_hash, &path.leaf_sibling)?;
    m.mark("left/right select on a constant position bit");
    let left = <LC as DigestVarConverter<_, [UInt8<ConstraintF>]>>::convert(left)?;
    let right = <LC as DigestVarConverter<_, [UInt8<ConstraintF>]>>::convert(right)?;
    m.mark("leaf digests -> bytes: 2 x AffineVar::to_non_unique_bytes_le");
    let mut cur = <TH as TwoToOneCRHSchemeGadget<<MT as Config>::TwoToOneHash, ConstraintF>>::evaluate(
        &params_var.two_to_one_crh_params_var,
        &left,
        &right,
    )?;
    m.mark("level 1: two-to-one Pedersen CRH gadget (1024 bits)");
    let levels: Vec<_> = path.path.iter().rev().zip(path.auth_path.iter().rev()).collect();
    for (lvl, (bit, sib)) in levels.into_iter().enumerate() {
        let l = bit.select(sib, &cur)?;
        let r = bit.select(&cur, sib)?;
        cur = <TH as TwoToOneCRHSchemeGadget<<MT as Config>::TwoToOneHash, ConstraintF>>::compress(
            &params_var.two_to_one_crh_params_var,
            &l,
            &r,
        )?;
        m.mark(format!("level {}: compress = 2 x AffineVar::to_bytes_le (strict) + two-to-one Pedersen", lvl + 2));
    }
    cur.is_eq(&root)?.enforce_equal(&Boolean::TRUE)?;
    m.mark("computed root == root (is_eq + enforce TRUE)");
    assert!(cs.is_satisfied()?);
    Ok((m.rows, reference))
}

/// The Schnorr verification gadget (`SchnorrSignatureVerifyGadget::verify` and the allocations of
/// `generate_schnorr_verification_constraints`), split into steps.
pub fn schnorr_breakdown(
    params: &schnorr::Parameters<JubJub>,
    pk: &<S as SignatureScheme>::PublicKey,
    msg: &[u8],
    sig: &<S as SignatureScheme>::Signature,
) -> Result<(Rows, usize)> {
    // reference
    let cs_ref = ConstraintSystem::<ConstraintF>::new_ref();
    {
        let p = <SG as SigVerifyGadget<S, ConstraintF>>::ParametersVar::new_constant(cs_ref.clone(), params)?;
        let s = <SG as SigVerifyGadget<S, ConstraintF>>::SignatureVar::new_witness(cs_ref.clone(), || Ok(sig))?;
        let k = <SG as SigVerifyGadget<S, ConstraintF>>::PublicKeyVar::new_witness(cs_ref.clone(), || Ok(pk))?;
        let mv = msg.iter().map(|b| UInt8::new_witness(cs_ref.clone(), || Ok(b))).collect::<Result<Vec<_>>>()?;
        <SG as SigVerifyGadget<S, ConstraintF>>::verify(&p, &k, &mv, &s)?.enforce_equal(&Boolean::TRUE)?;
    }
    assert!(cs_ref.is_satisfied()?);
    let reference = cs_ref.num_constraints();

    // re-implementation, same order as the library
    let cs = ConstraintSystem::<ConstraintF>::new_ref();
    let mut m = Meter::new(cs.clone());
    let generator = JubJubVar::new_constant(cs.clone(), params.generator)?;
    let response_bytes = utils::serialize(&sig.prover_response);
    let s: Vec<UInt8<ConstraintF>> = response_bytes.iter().map(|b| UInt8::new_witness(cs.clone(), || Ok(*b))).collect::<Result<_>>()?;
    let e: Vec<UInt8<ConstraintF>> = sig.verifier_challenge.iter().map(|b| UInt8::new_witness(cs.clone(), || Ok(*b))).collect::<Result<_>>()?;
    m.mark(format!("s ({} bytes) and e (32 bytes) as UInt8 witnesses", response_bytes.len()));
    let pk_var = JubJubVar::new_witness(cs.clone(), || Ok(*pk))?;
    m.mark("pk: JubJubVar::new_witness (on-curve + cofactor clearing)");
    let mv: Vec<UInt8<ConstraintF>> = msg.iter().map(|b| UInt8::new_witness(cs.clone(), || Ok(*b))).collect::<Result<_>>()?;
    m.mark(format!("message: {} UInt8 witnesses", msg.len()));
    let mut r = generator.scalar_mul_le(s.to_bits_le()?.iter())?;
    m.mark("[s]G: CurveVar::scalar_mul_le on a CONSTANT base, 256 bits (generic double-and-add)");
    let epk = pk_var.scalar_mul_le(e.to_bits_le()?.iter())?;
    m.mark("[e]pk: scalar_mul_le on a variable base, 256 bits");
    r += &epk;
    m.mark("R = [s]G + [e]pk (one TE addition)");
    let mut hash_input = Vec::new();
    hash_input.extend_from_slice(&pk_var.to_bytes_le()?);
    m.mark("pk.to_bytes_le() (x||y, strict)");
    hash_input.extend_from_slice(&r.to_bytes_le()?);
    m.mark("R.to_bytes_le() (x||y, strict)");
    hash_input.extend_from_slice(&mv);
    let params_b2s = <B2SParamsVar as AllocVar<(), ConstraintF>>::new_constant(ConstraintSystemRef::None, ())?;
    let digest = <ROGadget as RandomOracleGadget<RO, ConstraintF>>::evaluate(&params_b2s, &hash_input)?.0;
    m.mark(format!("Blake2s gadget over {} bytes ({} blocks)", hash_input.len(), (hash_input.len() + 63) / 64));
    let ok = digest.is_eq(&e)?;
    m.mark("digest == e (Vec<UInt8>::is_eq)");
    ok.enforce_equal(&Boolean::TRUE)?;
    m.mark("enforce TRUE");
    assert!(cs.is_satisfied()?);
    Ok((m.rows, reference))
}

fn alloc_bytes(cs: &ConstraintSystemRef<ConstraintF>, bytes: &[u8]) -> Vec<UInt8<ConstraintF>> {
    bytes.iter().map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)).unwrap()).collect()
}

/// Cost of `parse_leaf` for every type of the show_vrc schema and of every predicate helper.
pub fn predicate_costs() -> Result<Rows> {
    let schema = schema();
    let c = setup_witness(&Scenario::honest());
    let values = attribute_values(&c.user_public_key, &ark_ed_on_bls12_381::Fq::from(5u64), &Scenario::honest());
    let leaves = schema.encode_leaves(&values).unwrap();
    let cs = ConstraintSystem::<ConstraintF>::new_ref();
    let mut m = Meter::new(cs.clone());
    let mut parsed = Vec::new();
    for (i, leaf) in leaves.iter().enumerate() {
        let lv = alloc_bytes(&cs, &leaf.0);
        m.mark(format!("alloc leaf[{i}] ({} bytes)", leaf.0.len()));
        parsed.push(parse_leaf(&schema, i, &lv)?);
        m.mark(format!("parse_leaf[{i} {}] {:?}", schema.attributes[i].name, schema.attributes[i].ty));
    }
    parsed[3].enforce_enum_in(&[0])?;
    m.mark("enforce_enum_in(&[u8]) with 1 allowed label");
    parsed[3].enforce_enum_in(&[0, 2])?;
    m.mark("enforce_enum_in(&[u8]) with 2 allowed labels");
    parsed[4].enforce_date_at_most(2008, 9, 21)?;
    m.mark("enforce_date_at_most(year: u16, month: u8, day: u8)");
    parsed[4].enforce_date_at_least(1900, 1, 1)?;
    m.mark("enforce_date_at_least(year: u16, month: u8, day: u8)");
    parsed[6].enforce_uint_in_range(0, 1 << 35)?;
    m.mark("enforce_uint_in_range(min: u64, max: u64)");
    parsed[2].enforce_string_equals("Alice")?;
    m.mark("enforce_string_equals(&str) (max_len 20)");
    let expected = alloc_bytes(&cs, &leaves[0].0[1..]);
    m.mark("alloc 32 expected bytes for enforce_bytes_equal");
    parsed[0].enforce_bytes_equal(&expected)?;
    m.mark("enforce_bytes_equal(&[UInt8<F>]) (32 bytes)");
    assert!(cs.is_satisfied()?);
    Ok(m.rows)
}

/// Variable (public-input) bound on a parsed date. The library helpers take constants only, but
/// `DateVar::packed` / `AttributeVar::UInt(FpVar)` are public, so FpVar comparisons can be used
/// directly. Returns (rows, satisfied_for_true_statement, satisfied_for_false_statement).
pub fn variable_date_bound(dob: (u16, u8, u8), bound: (u16, u8, u8)) -> Result<(Rows, bool)> {
    let schema = CredentialSchema::new(
        *b"PROBE\0\0\0",
        vec![fp_snark::credential::AttributeSpec::new("dob", fp_snark::credential::AttributeType::Date)],
    )
    .unwrap();
    let leaf = schema.encode_leaf(0, &AttributeValue::Date { year: dob.0, month: dob.1, day: dob.2 }).unwrap();
    let cs = ConstraintSystem::<ConstraintF>::new_ref();
    let mut m = Meter::new(cs.clone());
    let packed_bound = AttributeValue::packed_date(bound.0, bound.1, bound.2) as u64;
    let bound_var = FpVar::new_input(cs.clone(), || Ok(ConstraintF::from(packed_bound)))?;
    m.mark("bound: FpVar::new_input (packed date y*10000+m*100+d)");
    let lv = alloc_bytes(&cs, &leaf.0);
    let parsed = parse_leaf(&schema, 0, &lv)?;
    m.mark("alloc + parse_leaf(Date)");
    // Range-check the bound: makes `enforce_cmp_unchecked` sound even if the bound were
    // prover-influenced (it requires both operands <= (p-1)/2).
    let _ = bound_var.to_bits_le_with_top_bits_zero(32)?;
    m.mark("bound < 2^32 range check (to_bits_le_with_top_bits_zero(32))");
    match &parsed {
        AttributeVar::Date(d) => d.packed.enforce_cmp_unchecked(&bound_var, Ordering::Less, true)?,
        _ => unreachable!(),
    }
    m.mark("packed_dob <= bound: FpVar::enforce_cmp_unchecked(var, Less, true)");
    let sat = cs.is_satisfied()?;
    Ok((m.rows, sat))
}

/// Helper so the binary can print `F::MODULUS_BIT_SIZE` without importing PrimeField.
pub fn modulus_bits<F: PrimeField>() -> u32 {
    F::MODULUS_BIT_SIZE
}

/// Cheaper variable bound: with `packed < 2^32` (guaranteed by parse_leaf: 4 bytes) and
/// `bound < 2^32` (range-checked), `packed <= bound` iff `bound - packed` (in F) has a 32-bit
/// decomposition; otherwise the difference wraps to a value > p - 2^32.
pub fn variable_date_bound_cheap(dob: (u16, u8, u8), bound: (u16, u8, u8)) -> Result<(Rows, bool)> {
    let schema = CredentialSchema::new(
        *b"PROBE\0\0\0",
        vec![fp_snark::credential::AttributeSpec::new("dob", fp_snark::credential::AttributeType::Date)],
    )
    .unwrap();
    let leaf = schema.encode_leaf(0, &AttributeValue::Date { year: dob.0, month: dob.1, day: dob.2 }).unwrap();
    let cs = ConstraintSystem::<ConstraintF>::new_ref();
    let packed_bound = AttributeValue::packed_date(bound.0, bound.1, bound.2) as u64;
    let bound_var = FpVar::new_input(cs.clone(), || Ok(ConstraintF::from(packed_bound)))?;
    let lv = alloc_bytes(&cs, &leaf.0);
    let parsed = parse_leaf(&schema, 0, &lv)?;
    let mut m = Meter::new(cs.clone());
    let _ = bound_var.to_bits_le_with_top_bits_zero(32)?;
    m.mark("bound < 2^32 range check");
    let d = match &parsed {
        AttributeVar::Date(d) => d.packed.clone(),
        _ => unreachable!(),
    };
    let _ = (&bound_var - &d).to_bits_le_with_top_bits_zero(32)?;
    m.mark("bound - packed_dob in [0, 2^32) (32-bit decomposition)");
    let sat = cs.is_satisfied()?;
    Ok((m.rows, sat))
}
