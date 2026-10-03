//! **SLOW** (Groth16): setup takes several seconds and so does each proof (see
//! `docs/measurements/pop-core.md`). One setup, drawn from `OsRng`, is shared by the tests of
//! this file. Run with `cargo test --release -p pop-core --test groth16`.
//!
//! * the prove/verify round trip, with verification rejecting every modified public input;
//! * a proof of an unsatisfied instance does not verify;
//! * key and proof (de)serialization, `circuit_id` determinism;
//! * the high-level attestation flow and its native verification against the registry datum of a
//!   [`Registration`], including the tampered variants the on-chain verifier must reject;
//! * a second real proof from the same credential against a "copycat" registry entry: it passes
//!   every check of `pop_attest`, so the registry must refuse such entries at `Register`, which it
//!   does since SPEC v1.1 (and the off-chain trust check catches them too).

mod common;

use std::sync::OnceLock;

use ark_ff::Field;
use common::Fixture;
use num_bigint::BigUint;
use pop_core::attestation::{create_attestation, public_inputs_from_chain, verify_attestation, AttestationRequest};
use pop_core::consts::q;
use pop_core::credential::issuer_prf_base;
use pop_core::encoding::{fq_to_biguint, issuer_asset_name};
use pop_core::groth16::{
    circuit_id, prepare, proof_bytes, proof_from_parts, proof_to_parts, prove, read_proving_key, read_verifying_key, setup, verify,
    write_proving_key, write_verifying_key, ProvingKey, VerifyingKey,
};
use pop_core::plutus::{Attestation, FromPlutusData, OutputReference, PlutusData, PlutusVerifyingKey, ToPlutusData};
use pop_core::registry::{check_register_datum, Registration};
use pop_core::statement::nullifier;
use pop_core::{Fq, H2CHint};
use rand::rngs::OsRng;

fn keys() -> &'static (ProvingKey, VerifyingKey) {
    static KEYS: OnceLock<(ProvingKey, VerifyingKey)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let t = std::time::Instant::now();
        let keys = setup(&mut OsRng).unwrap();
        println!("Groth16 setup (OsRng): {:.2?}", t.elapsed());
        keys
    })
}

#[test]
fn slow_prove_verify_roundtrip_rejects_modified_inputs() {
    let (pk, vk) = keys();
    let mut f = Fixture::new(40);
    let (c, public) = f.witness();
    let inputs = public.public_inputs();
    let t = std::time::Instant::now();
    let proof = prove(pk, c, &mut OsRng).unwrap();
    println!("prove: {:.2?}", t.elapsed());
    assert!(verify(vk, &inputs, &proof).unwrap());
    for i in 0..inputs.len() {
        let mut bad = inputs.clone();
        bad[i] += Fq::ONE;
        assert!(!verify(vk, &bad, &proof).unwrap(), "modified input {i} must not verify");
    }
    let mut swapped = inputs.clone();
    swapped.swap(3, 5);
    swapped.swap(4, 6);
    assert!(!verify(vk, &swapped, &proof).unwrap(), "H(ipk) and H(ctx) swapped");
    assert!(verify(vk, &inputs[..7], &proof).is_err(), "wrong number of inputs");

    // the proof survives its encodings
    let (a, b, c) = proof_to_parts(&proof);
    assert_eq!((a.len(), b.len(), c.len()), (48, 96, 48));
    assert_eq!(proof_bytes(&proof), [&a[..], &b[..], &c[..]].concat());
    let back = proof_from_parts(&a, &b, &c).unwrap();
    assert_eq!(back, proof);
    assert!(verify(vk, &inputs, &back).unwrap());
}

/// arkworks does not check satisfiability when proving in release builds; a proof of an
/// unsatisfied instance (here: nullifier + 1) must still not verify.
#[test]
fn slow_proof_of_unsatisfied_instance_does_not_verify() {
    let (pk, vk) = keys();
    let mut f = Fixture::new(41);
    let (mut c, _) = f.witness();
    c.nullifier += Fq::ONE;
    let inputs = c.public_inputs();
    let proof = prove(pk, c, &mut OsRng).unwrap();
    assert!(!verify(vk, &inputs, &proof).unwrap());
}

#[test]
fn slow_key_files_and_circuit_id() {
    let (pk, vk) = keys();
    let dir = std::env::temp_dir().join(format!("pop-core-keys-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (pk_path, vk_path) = (dir.join("attest.pk"), dir.join("attest.vk"));
    write_proving_key(&pk_path, pk).unwrap();
    write_verifying_key(&vk_path, vk).unwrap();
    let t = std::time::Instant::now();
    let pk2 = read_proving_key(&pk_path).unwrap();
    println!("read proving key ({} bytes): {:.2?}", std::fs::metadata(&pk_path).unwrap().len(), t.elapsed());
    let vk2 = read_verifying_key(&vk_path).unwrap();
    assert_eq!(&vk2, vk);
    assert_eq!(&pk2, pk, "the parallel compressed reader restores the proving key exactly");
    assert_eq!(circuit_id(&vk2), circuit_id(vk), "circuit_id is a function of the key");
    // the Plutus record form of the key round-trips through CBOR
    let pvk = PlutusVerifyingKey::from_vk(vk);
    let cbor = pvk.to_plutus_data().to_cbor();
    let back = PlutusVerifyingKey::from_plutus_data(&PlutusData::from_cbor(&cbor).unwrap()).unwrap();
    assert_eq!(back.to_vk().unwrap(), *vk);
    assert_eq!(back.ic.len(), 9);
    // a proof made with the reloaded proving key verifies under the original verifying key
    let mut f = Fixture::new(42);
    let (c, public) = f.witness();
    let proof = prove(&pk2, c, &mut OsRng).unwrap();
    assert!(verify(vk, &public.public_inputs(), &proof).unwrap());
    std::fs::remove_dir_all(&dir).unwrap();
    // an independent setup gives another key and another circuit_id
    let (_, vk3) = setup(&mut OsRng).unwrap();
    assert_ne!(circuit_id(&vk3), circuit_id(vk));
}

#[test]
fn slow_attestation_end_to_end() {
    let (pk, vk) = keys();
    let pvk = prepare(vk);
    let mut f = Fixture::new(43);
    let seed = OutputReference { transaction_id: [0x0d; 32], output_index: 1 };
    let reg = Registration::new(&f.issuer, seed, &[0xad; 28], &mut OsRng).unwrap();
    let (asset, datum) = (reg.asset_name, reg.datum.clone());
    assert_eq!(asset, issuer_asset_name(&seed.transaction_id, 1).unwrap());
    datum.issuer_public().unwrap();
    assert!(datum.authorization_ok(&asset));
    let req = AttestationRequest { survey: f.survey, voter: f.kh, today: f.today, issuer_asset_name: asset };
    let (att, public) = create_attestation(pk, &f.credential, &f.holder, &req, &mut f.rng).unwrap();
    verify_attestation(&pvk, &att, &datum).unwrap();
    assert_eq!(public_inputs_from_chain(&att, &datum).unwrap(), public.public_inputs());

    // CBOR and JSON round trips
    let d = att.to_plutus_data();
    let att2 = Attestation::from_plutus_data(&PlutusData::from_cbor(&d.to_cbor()).unwrap()).unwrap();
    assert_eq!(att2, att);
    let att3: Attestation = serde_json::from_str(&serde_json::to_string(&att).unwrap()).unwrap();
    assert_eq!(att3, att);
    let att4 = Attestation::from_plutus_data(&PlutusData::from_json_detailed(&d.to_json_detailed()).unwrap()).unwrap();
    assert_eq!(att4, att);

    // tampered variants
    let mut t = att.clone();
    t.today += 1;
    assert!(verify_attestation(&pvk, &t, &datum).is_err(), "wrong today");
    let mut t = att.clone();
    t.voter[0] ^= 1;
    assert!(verify_attestation(&pvk, &t, &datum).is_err(), "wrong voter");
    let mut t = att.clone();
    t.nullifier = &t.nullifier + q();
    assert!(verify_attestation(&pvk, &t, &datum).is_err(), "nullifier + q is out of range");
    let mut t = att.clone();
    t.nullifier = (&t.nullifier + 1u32) % q();
    assert!(verify_attestation(&pvk, &t, &datum).is_err(), "nullifier + 1");
    let mut t = att.clone();
    t.survey_index += 1;
    assert!(verify_attestation(&pvk, &t, &datum).is_err(), "another survey (hint and statement change)");
    let mut t = att.clone();
    t.h2c.x8 = (&t.h2c.x8 + 1u32) % q();
    assert!(verify_attestation(&pvk, &t, &datum).is_err(), "tampered hint");
    let mut t = att.clone();
    t.today = 1 << 32;
    assert!(verify_attestation(&pvk, &t, &datum).is_err(), "today out of range");
    let mut other_datum = datum.clone();
    other_datum.prf_base_x = BigUint::from(1u8);
    assert!(verify_attestation(&pvk, &att, &other_datum).is_err(), "another H(ipk)");
    // the proof does not care about the asset name (the registry lookup binds it on-chain)
    let mut t = att.clone();
    t.issuer = [0; 32];
    verify_attestation(&pvk, &t, &datum).unwrap();
}

/// A "copycat" registry entry (the honest issuer's `ipk`, `prf_base = −H(ipk)`): a second, real
/// proof from the *same* credential, with the key `−K`, passes every check `pop_attest` makes
/// against it (`verify_attestation`, including the datum's range checks), with nullifier `q − N`.
/// Under SPEC v1 anyone could register this entry; since SPEC v1.1 the registry refuses it at
/// `Register`: no hint yields `−H(ipk)` for `T_IPK ‖ LE32(ipk_x)`, not even the fully consistent
/// other-root hint, which fails only the root-sign check. The off-chain trust check
/// (`IssuerDatum::issuer_public`) rejects it too (defence in depth).
#[test]
fn slow_copycat_registry_entry_is_refused_at_registration() {
    let (pk, vk) = keys();
    let pvk = prepare(vk);
    let mut f = Fixture::new(44);
    let reg =
        Registration::new(&f.issuer, OutputReference { transaction_id: [0x0d; 32], output_index: 1 }, &[0xad; 28], &mut OsRng).unwrap();
    let honest = reg.datum.clone();
    let honest_hint = reg.prf_hint().unwrap().clone();
    check_register_datum(&honest, &honest_hint).unwrap();
    honest.issuer_public().unwrap();
    let req =
        AttestationRequest { survey: f.survey, voter: f.kh, today: f.today, issuer_asset_name: issuer_asset_name(&[0x0d; 32], 1).unwrap() };
    let (att, _) = create_attestation(pk, &f.credential, &f.holder, &req, &mut f.rng).unwrap();
    verify_attestation(&pvk, &att, &honest).unwrap();

    // the copycat entry: same ipk and admin-chosen fields, prf_base = −H(ipk) = (−x, y)
    let h = issuer_prf_base(&f.issuer.pk);
    let mut copycat = honest.clone();
    copycat.prf_base_x = fq_to_biguint(&(-h).x);
    copycat.prf_base_y = fq_to_biguint(&(-h).y);
    copycat.info = b"copycat".to_vec();
    copycat.validate().expect("passes the range checks of Register");
    // the registry refuses it with the honest hint, and with the other-root hint (which yields
    // exactly −H(ipk))
    assert!(check_register_datum(&copycat, &honest_hint).is_err());
    let neg = |v: &BigUint| (q() - v) % q();
    let other_root = H2CHint {
        x: neg(&honest_hint.x),
        x2: neg(&honest_hint.x2),
        x4: neg(&honest_hint.x4),
        x8: neg(&honest_hint.x8),
        ..honest_hint.clone()
    };
    assert_eq!((other_root.x8.clone(), other_root.y8.clone()), (copycat.prf_base_x.clone(), copycat.prf_base_y.clone()));
    assert!(check_register_datum(&copycat, &other_root).is_err());
    assert!(copycat.issuer_public().is_err(), "the trust check rejects it");

    // the same credential, the same survey, voter key and day; base −H(ipk) and key −K
    let minus_k = -f.holder.prf_key;
    let (mut c, _) = f.witness();
    c.issuer_prf_base = -h;
    c.prf_key = minus_k;
    c.nullifier = nullifier(&minus_k, &f.survey);
    let t = std::time::Instant::now();
    let proof = prove(pk, c, &mut OsRng).unwrap();
    println!("prove (copycat instance): {:.2?}", t.elapsed());
    let mut att2 = att.clone();
    att2.issuer = issuer_asset_name(&[0x0e; 32], 0).unwrap(); // the copycat entry's NFT
    att2.nullifier = fq_to_biguint(&nullifier(&minus_k, &f.survey));
    att2.set_proof(&proof);
    verify_attestation(&pvk, &att2, &copycat).expect("pop_attest's checks accept the second attestation");

    // one credential, one survey, two valid attestations: nullifiers N and q − N
    assert_ne!(att2.nullifier, att.nullifier);
    assert_eq!(&att.nullifier + &att2.nullifier, *q());
    // each proof verifies only against its own entry
    assert!(verify_attestation(&pvk, &att2, &honest).is_err());
    assert!(verify_attestation(&pvk, &att, &copycat).is_err());
}
