//! Fix for the KeyVar non-canonical-key issue: enforce K <= r_J - 1 on the 252 LE key bits.
use ark_bls12_381::Fr;
use ark_ed_on_bls12_381::Fr as JubjubScalar;
use ark_ff::{BigInteger, PrimeField};
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::ConstraintSystem;
use fp_snark::prf::ddh::constraints::KeyVar;

fn bits_le(n: &num_bigint::BigUint, len: usize) -> Vec<bool> {
    (0..len).map(|i| n.bit(i as u64)).collect()
}

fn main() {
    let r_j: num_bigint::BigUint = JubjubScalar::MODULUS.into();
    let mut r_minus_1 = JubjubScalar::MODULUS;
    r_minus_1.sub_with_borrow(&ark_ff::BigInt::from(1u64));
    let k: num_bigint::BigUint = num_bigint::BigUint::from(12345u64);
    for (label, key) in [("K", k.clone()), ("K + r_J", &k + &r_j), ("r_J - 1", &r_j - 1u32), ("r_J", r_j.clone())] {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let bits: Vec<Boolean<Fr>> = bits_le(&key, 252).into_iter().map(|b| Boolean::new_witness(cs.clone(), || Ok(b)).unwrap()).collect();
        let before = cs.num_constraints();
        Boolean::enforce_smaller_or_equal_than_le(&bits, r_minus_1).unwrap();
        println!("{label:8}: range check K <= r_J - 1 costs {} constraints; satisfied = {}", cs.num_constraints() - before, cs.is_satisfied().unwrap());
    }
    // the library's own KeyVar (canonical decomposition of a field element) passes the check
    let cs = ConstraintSystem::<Fr>::new_ref();
    let key = KeyVar::<JubjubScalar, Fr>::new_witness(cs.clone(), || Ok(JubjubScalar::from(12345u64))).unwrap();
    Boolean::enforce_smaller_or_equal_than_le(&key.bits, r_minus_1).unwrap();
    println!("KeyVar::new_witness(12345) + range check satisfied = {}", cs.is_satisfied().unwrap());
}
