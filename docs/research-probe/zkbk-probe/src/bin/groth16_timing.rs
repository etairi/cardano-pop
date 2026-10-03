//! Groth16/BLS12-381 setup, prove and verify timings of the ShowVRC circuit (release build, rayon
//! with all cores), plus a JSON dump of the VK, one proof and its public inputs in the compressed
//! ZCash encoding (the format Plutus' bls12_381_G1/G2_uncompress expect).

use std::time::{Duration, Instant};

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::Groth16;
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};

use zkbk_probe::show_vrc::*;

fn hex_c<T: CanonicalSerialize>(t: &T) -> String {
    let mut v = Vec::new();
    t.serialize_compressed(&mut v).unwrap();
    hex::encode(v)
}

fn fr_be_hex(f: &Fr) -> String {
    hex::encode(f.into_bigint().to_bytes_be())
}

fn median(v: &mut Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn main() {
    let threads = rayon::current_num_threads();
    println!("rayon threads: {threads}");

    let t = Instant::now();
    let circuit = setup_witness(&Scenario::honest());
    println!("setup_witness (params, keygen, issuance, signatures, openings): {:.2?}", t.elapsed());

    let mut rng = ChaCha8Rng::from_seed([1u8; 32]);
    let t = Instant::now();
    let (pk, vk) = Groth16::<Bls12_381>::circuit_specific_setup(circuit, &mut rng).unwrap();
    let setup_time = t.elapsed();
    println!("Groth16 circuit_specific_setup: {:.2?}", setup_time);
    println!(
        "proving key: {} bytes compressed, {} bytes uncompressed; verifying key: {} bytes compressed ({} gamma_abc_g1 points)",
        pk.compressed_size(),
        pk.uncompressed_size(),
        vk.compressed_size(),
        vk.gamma_abc_g1.len()
    );

    let pvk = Groth16::<Bls12_381>::process_vk(&vk).unwrap();
    let mut prove_times = Vec::new();
    let mut last = None;
    for i in 0..3 {
        let circuit = setup_witness(&Scenario::honest());
        let inputs = public_inputs(&circuit);
        let t = Instant::now();
        let proof = Groth16::<Bls12_381>::prove(&pk, circuit, &mut rng).unwrap();
        let dt = t.elapsed();
        println!("prove #{i}: {:.2?}", dt);
        prove_times.push(dt);
        assert!(Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &inputs, &proof).unwrap());
        last = Some((proof, inputs));
    }
    let (proof, inputs) = last.unwrap();

    // verification timings
    let n = 50;
    let mut v_full = Vec::new();
    let mut v_pvk = Vec::new();
    for _ in 0..n {
        let t = Instant::now();
        assert!(Groth16::<Bls12_381>::verify(&vk, &inputs, &proof).unwrap());
        v_full.push(t.elapsed());
        let t = Instant::now();
        assert!(Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &inputs, &proof).unwrap());
        v_pvk.push(t.elapsed());
    }
    let mut wrong = inputs.clone();
    wrong[2] += Fr::from(1u64);
    assert!(!Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &wrong, &proof).unwrap());
    println!(
        "verify (incl. process_vk), median of {n}: {:.2?}; verify_with_processed_vk, median of {n}: {:.2?}",
        median(&mut v_full),
        median(&mut v_pvk)
    );
    println!("prove median of 3: {:.2?}", median(&mut prove_times));
    println!("proof: {} bytes compressed, {} bytes uncompressed", proof.compressed_size(), proof.uncompressed_size());

    // JSON dump (compressed ZCash encoding, public inputs as decimal and 32-byte big-endian hex)
    let ic: Vec<String> = vk.gamma_abc_g1.iter().map(|p| format!("\"{}\"", hex_c(p))).collect();
    let inp_dec: Vec<String> = inputs.iter().map(|f| format!("\"{}\"", f.into_bigint())).collect();
    let inp_hex: Vec<String> = inputs.iter().map(|f| format!("\"{}\"", fr_be_hex(f))).collect();
    let json = format!(
        "{{\n  \"curve\": \"bls12-381\",\n  \"encoding\": \"arkworks serialize_compressed (ZCash format)\",\n  \"circuit\": \"fp-snark tests/common/show_vrc.rs ShowCircuit, honest scenario, setup seed [1;32]\",\n  \"public_input_order\": [\"issuer_pk.x\", \"statement_digest\", \"context_pseudonym\", \"H(ipk).x\", \"H(ipk).y\"],\n  \"vk\": {{\n    \"alpha_g1\": \"{}\",\n    \"beta_g2\": \"{}\",\n    \"gamma_g2\": \"{}\",\n    \"delta_g2\": \"{}\",\n    \"gamma_abc_g1\": [{}]\n  }},\n  \"proof\": {{ \"a\": \"{}\", \"b\": \"{}\", \"c\": \"{}\" }},\n  \"public_inputs_dec\": [{}],\n  \"public_inputs_be_hex\": [{}]\n}}\n",
        hex_c(&vk.alpha_g1),
        hex_c(&vk.beta_g2),
        hex_c(&vk.gamma_g2),
        hex_c(&vk.delta_g2),
        ic.join(", "),
        hex_c(&proof.a),
        hex_c(&proof.b),
        hex_c(&proof.c),
        inp_dec.join(", "),
        inp_hex.join(", ")
    );
    std::fs::create_dir_all("out").unwrap();
    std::fs::write("out/show_vrc_groth16_vectors.json", json).unwrap();
    println!("wrote out/show_vrc_groth16_vectors.json");
}
