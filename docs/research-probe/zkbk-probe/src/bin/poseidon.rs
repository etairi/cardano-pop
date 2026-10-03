//! ark-crypto-primitives 0.5 Poseidon over BLS12-381 Fr: parameter generation, native/R1CS APIs,
//! constraint costs, two footguns, and a dump of the t = 3 constants for comparison with the
//! reference implementation (py/check_poseidon.py).

use ark_bls12_381::Fr;
use ark_crypto_primitives::crh::poseidon::constraints::{CRHGadget, CRHParametersVar, TwoToOneCRHGadget};
use ark_crypto_primitives::crh::poseidon::{TwoToOneCRH, CRH};
use ark_crypto_primitives::crh::{CRHScheme, CRHSchemeGadget, TwoToOneCRHScheme, TwoToOneCRHSchemeGadget};
use ark_crypto_primitives::sponge::constraints::CryptographicSpongeVar;
use ark_crypto_primitives::sponge::poseidon::constraints::PoseidonSpongeVar;
use ark_crypto_primitives::sponge::poseidon::{find_poseidon_ark_and_mds, PoseidonConfig, PoseidonSponge};
use ark_crypto_primitives::sponge::{CryptographicSponge, FieldBasedCryptographicSponge};
use ark_ed_on_bls12_381::Fr as JubjubScalar;
use ark_ff::{BigInteger, PrimeField, UniformRand};
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::{ConstraintSystem, ConstraintSystemRef};
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};

use fp_snark::prf::ddh::constraints::KeyVar;

/// Poseidon parameters for BLS12-381 Fr: x^alpha S-box, capacity 1, constants from the Grain LFSR.
pub fn poseidon_config(rate: usize, full_rounds: usize, partial_rounds: usize, alpha: u64) -> PoseidonConfig<Fr> {
    let (ark, mds) = find_poseidon_ark_and_mds::<Fr>(
        Fr::MODULUS_BIT_SIZE as u64, // 255
        rate,
        full_rounds as u64,
        partial_rounds as u64,
        0, // skip_matrices
    );
    PoseidonConfig::new(full_rounds, partial_rounds, alpha, mds, ark, rate, 1)
}

fn witnesses(cs: &ConstraintSystemRef<Fr>, xs: &[Fr]) -> Vec<FpVar<Fr>> {
    xs.iter().map(|x| FpVar::new_witness(cs.clone(), || Ok(*x)).unwrap()).collect()
}

fn hex_fr(f: &Fr) -> String {
    format!("0x{}", hex::encode(f.into_bigint().to_bytes_be()))
}

fn main() {
    let mut rng = ChaCha8Rng::from_seed([7u8; 32]);
    let xs: Vec<Fr> = (0..3).map(|_| Fr::rand(&mut rng)).collect();

    for rate in [2usize, 3] {
        let cfg = poseidon_config(rate, 8, 57, 5);
        println!("\n== Poseidon over BLS12-381 Fr: alpha=5, R_F=8, R_P=57, rate={rate}, capacity=1 (t={}) ==", rate + 1);
        for n in [2usize, 3] {
            let native = CRH::<Fr>::evaluate(&cfg, xs[..n].to_vec()).unwrap();
            // CRHGadget
            let cs = ConstraintSystem::<Fr>::new_ref();
            let inputs = witnesses(&cs, &xs[..n]);
            let params_var = CRHParametersVar::<Fr>::new_constant(cs.clone(), &cfg).unwrap();
            let before = cs.num_constraints();
            let out = CRHGadget::<Fr>::evaluate(&params_var, &inputs).unwrap();
            let crh_cost = cs.num_constraints() - before;
            assert_eq!(out.value().unwrap(), native);
            out.enforce_equal(&FpVar::constant(native)).unwrap();
            assert!(cs.is_satisfied().unwrap());
            // PoseidonSpongeVar directly
            let cs2 = ConstraintSystem::<Fr>::new_ref();
            let inputs2 = witnesses(&cs2, &xs[..n]);
            let before2 = cs2.num_constraints();
            let mut sponge = PoseidonSpongeVar::<Fr>::new(cs2.clone(), &cfg);
            sponge.absorb(&inputs2).unwrap();
            let squeezed = sponge.squeeze_field_elements(1).unwrap();
            let sponge_cost = cs2.num_constraints() - before2;
            assert_eq!(squeezed[0].value().unwrap(), native);
            // native sponge equals CRH
            let mut ns = PoseidonSponge::<Fr>::new(&cfg);
            ns.absorb(&xs[..n].to_vec());
            assert_eq!(ns.squeeze_native_field_elements(1)[0], native);
            let perms = (n + rate - 1) / rate;
            println!(
                "hash of {n} field elements: CRHGadget::evaluate = {crh_cost} constraints, PoseidonSpongeVar absorb+squeeze = {sponge_cost} constraints ({perms} permutation(s)); native == gadget: true"
            );
        }
        // TwoToOneCRH
        let cs = ConstraintSystem::<Fr>::new_ref();
        let ab = witnesses(&cs, &xs[..2]);
        let params_var = CRHParametersVar::<Fr>::new_constant(cs.clone(), &cfg).unwrap();
        let before = cs.num_constraints();
        let out = TwoToOneCRHGadget::<Fr>::compress(&params_var, &ab[0], &ab[1]).unwrap();
        let cost = cs.num_constraints() - before;
        let native = TwoToOneCRH::<Fr>::compress(&cfg, xs[0], xs[1]).unwrap();
        assert_eq!(out.value().unwrap(), native);
        println!("TwoToOneCRHGadget::compress(a, b) = {cost} constraints");
        // footguns
        let h_ab = CRH::<Fr>::evaluate(&cfg, vec![xs[0], xs[1]]).unwrap();
        println!("footgun: TwoToOneCRH::compress(a, b) == CRH::evaluate([a, b]): {}", native == h_ab);
        let h_a = CRH::<Fr>::evaluate(&cfg, vec![xs[0]]).unwrap();
        let h_a0 = CRH::<Fr>::evaluate(&cfg, vec![xs[0], Fr::from(0u64)]).unwrap();
        println!("footgun: CRH::evaluate([a]) == CRH::evaluate([a, 0]) (no length padding): {}", h_a == h_a0);
        if rate == 3 {
            let h_a00 = CRH::<Fr>::evaluate(&cfg, vec![xs[0], Fr::from(0u64), Fr::from(0u64)]).unwrap();
            println!("footgun: CRH::evaluate([a]) == CRH::evaluate([a, 0, 0]): {}", h_a == h_a00);
        }
    }

    // Poseidon-PRF nullifier alternative: N = Poseidon(K, ctx) with ctx a public input and K the same
    // 252-bit KeyVar that feeds the DDH PRF of show_vrc.
    let cfg2 = poseidon_config(2, 8, 57, 5);
    let k = JubjubScalar::from_le_bytes_mod_order(&[42u8; 32]);
    let ctx = Fr::from(123456789u64);
    let k_fr = Fr::from_le_bytes_mod_order(&k.into_bigint().to_bytes_le()); // K < r_J < r, embeds injectively
    let n_native = CRH::<Fr>::evaluate(&cfg2, vec![k_fr, ctx]).unwrap();
    let cs = ConstraintSystem::<Fr>::new_ref();
    let ctx_var = FpVar::new_input(cs.clone(), || Ok(ctx)).unwrap();
    let n_var = FpVar::new_input(cs.clone(), || Ok(n_native)).unwrap();
    let key = KeyVar::<JubjubScalar, Fr>::new_witness(cs.clone(), || Ok(k)).unwrap();
    let c0 = cs.num_constraints();
    let k_fp = Boolean::le_bits_to_fp(&key.bits).unwrap();
    let c1 = cs.num_constraints();
    let params_var = CRHParametersVar::<Fr>::new_constant(cs.clone(), &cfg2).unwrap();
    let out = CRHGadget::<Fr>::evaluate(&params_var, &[k_fp, ctx_var]).unwrap();
    out.enforce_equal(&n_var).unwrap();
    let c2 = cs.num_constraints();
    assert!(cs.is_satisfied().unwrap());
    println!(
        "\nPoseidon nullifier N = Poseidon_rate2(K, ctx), ctx & N public: KeyVar alloc {} + pack bits->Fp {} + hash&compare {} = {} constraints total",
        c0,
        c1 - c0,
        c2 - c1,
        c2
    );

    // Dump t = 3 (rate 2) constants and the permutation of [0, 1, 2] for the reference comparison.
    let cfg = poseidon_config(2, 8, 57, 5);
    let ark: Vec<String> = cfg.ark.iter().flatten().map(|f| format!("\"{}\"", hex_fr(f))).collect();
    let mds: Vec<String> = cfg.mds.iter().map(|row| format!("[{}]", row.iter().map(|f| format!("\"{}\"", hex_fr(f))).collect::<Vec<_>>().join(", "))).collect();
    let mut sp = PoseidonSponge::<Fr>::new(&cfg);
    sp.state = vec![Fr::from(0u64), Fr::from(1u64), Fr::from(2u64)];
    let _ = sp.squeeze_native_field_elements(1); // Absorbing mode: permute, then read
    let perm: Vec<String> = sp.state.iter().map(|f| format!("\"{}\"", hex_fr(f))).collect();
    std::fs::create_dir_all("out").unwrap();
    std::fs::write(
        "out/poseidon_t3.json",
        format!(
            "{{\n  \"ark_flat\": [{}],\n  \"mds\": [{}],\n  \"perm_0_1_2\": [{}]\n}}\n",
            ark.join(", "),
            mds.join(", "),
            perm.join(", ")
        ),
    )
    .unwrap();
    println!("wrote out/poseidon_t3.json (arkworks constants for t=3, R_F=8, R_P=57 and perm([0,1,2]))");
}
