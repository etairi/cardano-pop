//! Footguns in the code paths a voting circuit would reuse, demonstrated on the real circuit/gadgets.

use ark_bls12_381::{Bls12_381, Fr};
use ark_crypto_primitives::crh::poseidon::CRH as PoseidonCRH;
use ark_crypto_primitives::crh::CRHScheme;
use ark_crypto_primitives::sponge::poseidon::{find_poseidon_ark_and_mds, PoseidonConfig};
use ark_ec::{AdditiveGroup, AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::constraints::EdwardsVar as JubJubVar;
use ark_ed_on_bls12_381::{EdwardsAffine, EdwardsConfig, EdwardsProjective, Fq, Fr as JubjubScalar};
use ark_ff::{BigInteger, Field, PrimeField, Zero};
use ark_groth16::Groth16;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_snark::SNARK;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};

use fp_snark::prf::ddh::{self, constraints::PointVar};
use fp_snark::random_oracle::blake2s::constraints::{ParametersVar as B2SParamsVar, ROGadget};
use fp_snark::random_oracle::blake2s::RO;
use fp_snark::random_oracle::RandomOracleGadget;
use fp_snark::utils;

use zkbk_probe::show_vrc::*;

fn bits_le(n: &num_bigint::BigUint, len: usize) -> Vec<bool> {
    (0..len).map(|i| n.bit(i as u64)).collect()
}

fn main() {
    // ------------------------------------------------------------------------------------------
    // (a) H(ipk) is a public input that the circuit does NOT bind to the issuer key.
    // ------------------------------------------------------------------------------------------
    let honest = setup_witness(&Scenario::honest());
    let honest_inputs = public_inputs(&honest);
    let k = honest.prf_key;
    let k2 = JubjubScalar::from(987654321u64); // any other key the holder likes
    let swapped_base = (honest.issuer_prf_base * (k * k2.inverse().unwrap())).into_affine();
    let mut evil = setup_witness(&Scenario::honest());
    evil.prf_key = k2;
    evil.issuer_prf_base = swapped_base;
    evil.context_pseudonym = ddh::evaluate::<EdwardsConfig>(&k2, CONTEXT);
    let evil_nullifier = evil.context_pseudonym;
    let cs = ConstraintSystem::<ConstraintF>::new_ref();
    let evil_inputs_prover = vec![
        evil.issuer_public_key.x,
        evil.statement_digest,
        evil.context_pseudonym,
        swapped_base.x,
        swapped_base.y,
    ];
    let evil_for_cs = {
        let mut e = setup_witness(&Scenario::honest());
        e.prf_key = k2;
        e.issuer_prf_base = swapped_base;
        e.context_pseudonym = evil_nullifier;
        e
    };
    evil_for_cs.generate_constraints(cs.clone()).unwrap();
    println!(
        "(a) same credential, key K2 != K, base' = [K/K2]H(ipk): circuit satisfied = {}; nullifier differs from the honest one = {}",
        cs.is_satisfied().unwrap(),
        evil_nullifier != honest.context_pseudonym
    );
    let (pk, vk) = circuit_setup();
    let pvk = Groth16::<Bls12_381>::process_vk(&vk).unwrap();
    let mut rng = ChaCha8Rng::from_seed([9u8; 32]);
    let proof = Groth16::<Bls12_381>::prove(&pk, evil, &mut rng).unwrap();
    let ok_prover_base = Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &evil_inputs_prover, &proof).unwrap();
    let mut verifier_inputs = honest_inputs.clone(); // verifier recomputes H(ipk) from the issuer key
    verifier_inputs[2] = evil_nullifier;
    let ok_verifier_base = Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &verifier_inputs, &proof).unwrap();
    println!(
        "    Groth16: verifies with the prover-supplied base' = {ok_prover_base}; verifies when the verifier derives H(ipk) itself = {ok_verifier_base}"
    );

    // ------------------------------------------------------------------------------------------
    // (b) Witness allocation of a non-subgroup Jubjub point does not fail: it is mapped into the
    //     prime-order subgroup (cofactor-clearing trick), silently changing the value.
    //     Public-input allocation only checks the curve equation.
    // ------------------------------------------------------------------------------------------
    let g = EdwardsAffine::generator();
    let t = EdwardsAffine::new_unchecked(Fq::zero(), -Fq::ONE); // order-2 point (0, -1)
    let q = (g.into_group() + t.into_group()).into_affine();
    assert!(q.is_on_curve() && !q.is_in_correct_subgroup_assuming_on_curve());
    let cs = ConstraintSystem::<ConstraintF>::new_ref();
    let qv = JubJubVar::new_witness(cs.clone(), || Ok(q)).unwrap();
    let got = qv.value().unwrap().into_affine();
    println!(
        "(b) new_witness(G + T): satisfied = {}, allocated value == G (projected) = {}, == G + T = {}",
        cs.is_satisfied().unwrap(),
        got == g,
        got == q
    );
    let cs = ConstraintSystem::<ConstraintF>::new_ref();
    let qi = JubJubVar::new_input(cs.clone(), || Ok(q)).unwrap();
    println!(
        "    new_input(G + T): satisfied = {} (on-curve check only), coordinates == G + T = {} (AffineVar::value() would panic: TEAffine::new asserts subgroup)",
        cs.is_satisfied().unwrap(),
        (qi.x.value().unwrap(), qi.y.value().unwrap()) == (q.x, q.y)
    );

    // ------------------------------------------------------------------------------------------
    // (c) KeyVar is 252 unconstrained bits: K and K + r_J (if < 2^252) give the same DDH outputs,
    //     but different values when the bits are packed into a field element (e.g. for a Poseidon
    //     nullifier). Gadget bodies replicated from prf::ddh::constraints (KeyVar has a private
    //     field, so it cannot be built from arbitrary bits outside the crate).
    // ------------------------------------------------------------------------------------------
    let r_j: num_bigint::BigUint = JubjubScalar::MODULUS.into();
    let k_small = JubjubScalar::from(12345u64);
    let k_int: num_bigint::BigUint = k_small.into_bigint().into();
    let k_alt = &k_int + &r_j;
    assert!(k_alt.bits() <= 252, "K + r_J must fit in 252 bits");
    let base = ddh::hash_to_curve::<EdwardsConfig>(&encode_public_key(&honest.issuer_public_key));
    let ctx_base = ddh::hash_to_curve::<EdwardsConfig>(CONTEXT);
    let (a1, a2) = (ddh::evaluate_with_base(&k_small, &base), ddh::evaluate_with_base(&k_small, &ctx_base));
    let (ark, mds) = find_poseidon_ark_and_mds::<Fr>(255, 2, 8, 57, 0);
    let pcfg = PoseidonConfig::new(8, 57, 5, mds, ark, 2, 1);
    let ctx_fe = Fr::from(42u64);
    let mut nullifiers = Vec::new();
    for key_int in [&k_int, &k_alt] {
        let cs = ConstraintSystem::<ConstraintF>::new_ref();
        let bits: Vec<Boolean<Fr>> = bits_le(key_int, 252)
            .into_iter()
            .map(|b| Boolean::new_witness(cs.clone(), || Ok(b)).unwrap())
            .collect();
        let base_var = PointVar::<EdwardsConfig>::new_input(cs.clone(), || Ok(base)).unwrap();
        let out1 = base_var.scalar_mul_le(bits.iter()).unwrap().x; // == evaluate_input_base
        let mut multiples = Vec::new();
        let mut m = EdwardsProjective::from(ctx_base);
        for _ in 0..bits.len() {
            multiples.push(m);
            m.double_in_place();
        }
        let mut acc = PointVar::<EdwardsConfig>::zero();
        acc.precomputed_base_scalar_mul_le(bits.iter().zip(multiples.iter())).unwrap(); // == evaluate_constant_base
        out1.enforce_equal(&FpVar::constant(a1)).unwrap();
        acc.x.enforce_equal(&FpVar::constant(a2)).unwrap();
        let k_fp = Boolean::le_bits_to_fp(&bits).unwrap();
        let nf = PoseidonCRH::<Fr>::evaluate(&pcfg, vec![k_fp.value().unwrap(), ctx_fe]).unwrap();
        println!(
            "(c) key bits = {}: DDH PRF outputs match K's: {}; Poseidon(K_bits_as_Fp, ctx) = {}…",
            if key_int == &k_int { "K       " } else { "K + r_J " },
            cs.is_satisfied().unwrap(),
            &hex::encode(nf.into_bigint().to_bytes_be())[..16]
        );
        nullifiers.push(nf);
    }
    println!("    two different Poseidon nullifiers for one certified key: {}", nullifiers[0] != nullifiers[1]);
    let frac = {
        let two252 = num_bigint::BigUint::from(1u8) << 252u32;
        let gap = &two252 - &r_j;
        (gap.to_string().len(), r_j.to_string().len())
    };
    println!("    keys with a second 252-bit representation: K < 2^252 - r_J (decimal digits: {} vs r_J {})", frac.0, frac.1);

    // ------------------------------------------------------------------------------------------
    // (d) Schnorr gadget: s is 32 unconstrained bytes (no s < r_J check), e is compared as raw
    //     bytes. s + r_J verifies in-circuit (replicated SchnorrSignatureVerifyGadget::verify).
    // ------------------------------------------------------------------------------------------
    let msg = encode_statement(&honest.statement_digest);
    let sig = &honest.attestation;
    let s_int: num_bigint::BigUint = sig.prover_response.into_bigint().into();
    for (label, s_val) in [("s", s_int.clone()), ("s + r_J", &s_int + &r_j)] {
        let cs = ConstraintSystem::<ConstraintF>::new_ref();
        let mut s_bytes = s_val.to_bytes_le();
        s_bytes.resize(32, 0);
        let s: Vec<UInt8<Fr>> = s_bytes.iter().map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)).unwrap()).collect();
        let e: Vec<UInt8<Fr>> = sig.verifier_challenge.iter().map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)).unwrap()).collect();
        let pk_var = JubJubVar::new_witness(cs.clone(), || Ok(honest.user_public_key)).unwrap();
        let mv: Vec<UInt8<Fr>> = msg.iter().map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)).unwrap()).collect();
        let gen = JubJubVar::new_constant(cs.clone(), honest.schnorr_parameters.generator).unwrap();
        let mut r = gen.scalar_mul_le(s.to_bits_le().unwrap().iter()).unwrap();
        r += &pk_var.scalar_mul_le(e.to_bits_le().unwrap().iter()).unwrap();
        let mut h = pk_var.to_bytes_le().unwrap();
        h.extend(r.to_bytes_le().unwrap());
        h.extend(mv);
        let p = <B2SParamsVar as AllocVar<(), Fr>>::new_constant(ark_relations::r1cs::ConstraintSystemRef::None, ()).unwrap();
        let d = <ROGadget as RandomOracleGadget<RO, Fr>>::evaluate(&p, &h).unwrap().0;
        d.is_eq(&e).unwrap().enforce_equal(&Boolean::TRUE).unwrap();
        println!("(d) Schnorr gadget with prover_response = {label}: satisfied = {}", cs.is_satisfied().unwrap());
    }
    let _ = utils::serialize(&sig.prover_response);
}
