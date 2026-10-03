//! Measurements for `docs/measurements/pop-core.md`.
//!
//! ```text
//! cargo run --release -p pop-core --example measure -- [prove_runs] [setup_runs]
//! ```
//!
//! Prints the circuit size, Groth16 setup / prove / verify times (all cores, `OsRng`), key and
//! proof sizes, and proving-key load times. Run `uptime` before and after: other jobs may load
//! the machine.

use std::time::{Duration, Instant};

use ark_serialize::CanonicalSerialize;
use pop_core::circuit::{build_witness, AttestCircuit};
use pop_core::groth16::{
    circuit_stats, prepare, proof_bytes, prove, proving_key_sizes, read_proving_key, read_proving_key_sequential, setup, verify,
    verify_prepared, verifying_key_bytes, write_proving_key,
};
use pop_core::issuance::{issue, HolderSecrets, IssuePolicy, IssueRequest, IssuerSecret, MockPav, RequestedAttributes};
use pop_core::plutus::{OutputReference, ToPlutusData};
use pop_core::registry::Registration;
use pop_core::statement::{days_from_civil, Date, SurveyRef};
use rand::rngs::OsRng;

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn main() {
    let mut args = std::env::args().skip(1);
    let prove_runs: usize = args.next().map(|s| s.parse().unwrap()).unwrap_or(5);
    let setup_runs: usize = args.next().map(|s| s.parse().unwrap()).unwrap_or(2);
    println!("rayon threads: {}", rayon::current_num_threads());

    // circuit size
    let stats = circuit_stats(AttestCircuit::sample(&mut OsRng)).unwrap();
    println!(
        "circuit: {} constraints, {} instance variables (incl. the constant 1), {} witness variables; constraints + instance = {}; QAP domain {} (2^{}); satisfied = {}",
        stats.num_constraints,
        stats.num_instance_variables,
        stats.num_witness_variables,
        stats.num_constraints + stats.num_instance_variables,
        stats.qap_domain_size,
        stats.qap_domain_size.trailing_zeros(),
        stats.satisfied
    );

    for (label, n) in AttestCircuit::sample(&mut OsRng).constraint_breakdown().unwrap() {
        println!("  {n:>7}  {label}");
    }

    // setup
    let mut setup_times = Vec::new();
    let mut keys = None;
    for _ in 0..setup_runs {
        let t = Instant::now();
        let k = setup(&mut OsRng).unwrap();
        setup_times.push(t.elapsed());
        keys = Some(k);
    }
    let (pk, vk) = keys.unwrap();
    println!("setup: {:?} (runs: {setup_runs})", setup_times);

    // witness and proofs
    let issuer = IssuerSecret::generate(&mut OsRng);
    let holder = HolderSecrets::generate(&mut OsRng);
    let attrs = RequestedAttributes { name: "Bench".into(), date_of_birth: Date::parse("1990-01-01").unwrap(), citizenship: 0 };
    // issuance and registration: medians over `n_small` runs (sub-millisecond to milliseconds)
    let n_small = 50;
    let today = days_from_civil(2026, 10, 2) as u32;
    let (mut t_req, mut t_verify_req, mut t_issue, mut t_reg) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut cred = None;
    let mut reg = None;
    for k in 0..n_small {
        let t = Instant::now();
        let req = IssueRequest::new(&holder, &issuer.pk, attrs.clone(), &format!("bench-{k}"), &mut OsRng);
        t_req.push(t.elapsed());
        let t = Instant::now();
        req.verify_proofs().unwrap();
        t_verify_req.push(t.elapsed());
        let t = Instant::now();
        cred = Some(issue(&issuer, &req, &mut MockPav::in_memory(), IssuePolicy { today, validity_days: 365 }, &mut OsRng).unwrap());
        t_issue.push(t.elapsed());
        let t = Instant::now();
        reg = Some(Registration::new(&issuer, OutputReference { transaction_id: [9; 32], output_index: k }, &[3; 28], &mut OsRng).unwrap());
        t_reg.push(t.elapsed());
    }
    let cred = cred.unwrap();
    let reg = reg.unwrap();
    println!(
        "issue request (P_U, pi_PRF, pi_pk): median {:.2?}; issuer's proof checks alone: median {:.2?}; issuance (all checks + Merkle tree + signature, in-memory PAV): median {:.2?} ({n_small} runs each)",
        median(t_req),
        median(t_verify_req),
        median(t_issue)
    );
    println!(
        "registration (H(ipk) hint, authorization, checks): median {:.2?} ({n_small} runs, one issuer key: hint counter {}); Register redeemer {} B, IssuerDatum {} B (CBOR)",
        median(t_reg),
        reg.prf_hint().unwrap().counter,
        reg.redeemer.to_cbor().len(),
        reg.datum.to_cbor().len()
    );
    let survey = SurveyRef { tx_id: [7; 32], index: 0 };
    let mut prove_times = Vec::new();
    let mut witness_times = Vec::new();
    let mut last = None;
    for _ in 0..prove_runs {
        let t = Instant::now();
        let (c, public) = build_witness(&cred, &holder, &survey, &[1; 28], today, &mut OsRng).unwrap();
        witness_times.push(t.elapsed());
        let t = Instant::now();
        let proof = prove(&pk, c, &mut OsRng).unwrap();
        prove_times.push(t.elapsed());
        last = Some((proof, public.public_inputs()));
    }
    println!("witness build: median {:.2?} of {:?}", median(witness_times.clone()), witness_times);
    println!(
        "prove: median {:.2?}, min {:.2?}, max {:.2?} over {prove_runs}: {:?}",
        median(prove_times.clone()),
        prove_times.iter().min().unwrap(),
        prove_times.iter().max().unwrap(),
        prove_times
    );
    let (proof, inputs) = last.unwrap();

    // verify
    let n = 100;
    let mut v_plain = Vec::new();
    for _ in 0..n {
        let t = Instant::now();
        assert!(verify(&vk, &inputs, &proof).unwrap());
        v_plain.push(t.elapsed());
    }
    let pvk = prepare(&vk);
    let mut v_prep = Vec::new();
    for _ in 0..n {
        let t = Instant::now();
        assert!(verify_prepared(&pvk, &inputs, &proof).unwrap());
        v_prep.push(t.elapsed());
    }
    println!(
        "verify (incl. preparing the key): median {:.2?}; with a prepared key: median {:.2?} ({n} runs each)",
        median(v_plain),
        median(v_prep)
    );

    // sizes
    let (pk_c, pk_u) = proving_key_sizes(&pk);
    println!(
        "sizes: proving key {} B compressed / {} B uncompressed; verifying key {} B compressed ({} B uncompressed); proof {} B compressed",
        pk_c,
        pk_u,
        verifying_key_bytes(&vk).len(),
        vk.uncompressed_size(),
        proof_bytes(&proof).len()
    );

    // proving key load times
    let dir = std::env::temp_dir().join(format!("pop-core-measure-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("attest.pk");
    let t = Instant::now();
    write_proving_key(&path, &pk).unwrap();
    println!("write proving key (compressed): {:.2?}", t.elapsed());
    let t = Instant::now();
    let pk2 = read_proving_key(&path).unwrap();
    println!("read proving key, parallel decompression: {:.2?}", t.elapsed());
    assert!(pk2 == pk);
    let t = Instant::now();
    let pk3 = read_proving_key_sequential(&path).unwrap();
    println!("read proving key, arkworks sequential decompression: {:.2?}", t.elapsed());
    assert!(pk3 == pk);
    std::fs::remove_dir_all(&dir).unwrap();
}
