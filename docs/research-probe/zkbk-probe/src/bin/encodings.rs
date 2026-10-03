//! Byte-level facts about the primitives, written to out/encodings.json for an independent
//! Python cross-check (py/check_vectors.py).

use ark_bls12_381::{G1Affine, G2Affine};
use ark_crypto_primitives::crh::CRHScheme;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::{EdwardsAffine, EdwardsConfig, EdwardsProjective, Fq as JubjubBase, Fr as JubjubScalar};
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::CanonicalSerialize;
use digest::Digest;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};

use fp_snark::credential::{CredentialSchema, Leaf};
use fp_snark::merkle_tree::Config;
use fp_snark::prf::ddh;
use fp_snark::random_oracle::{blake2s::RO, RandomOracle};
use fp_snark::signature::{schnorr, SignatureScheme};
use fp_snark::utils;
use fp_snark::vector_commitment::bytes::pedersen::{verify_proof, JZVectorCommitmentParams};

use zkbk_probe::show_vrc::*;

fn hc<T: CanonicalSerialize>(t: &T) -> String {
    let mut v = Vec::new();
    t.serialize_compressed(&mut v).unwrap();
    hex::encode(v)
}
fn hu<T: CanonicalSerialize>(t: &T) -> String {
    let mut v = Vec::new();
    t.serialize_uncompressed(&mut v).unwrap();
    hex::encode(v)
}
fn dec<F: PrimeField>(f: &F) -> String {
    f.into_bigint().to_string()
}

fn main() {
    let mut j: Vec<(String, String)> = Vec::new(); // (key, raw JSON value)
    let mut put = |k: &str, v: String| j.push((k.to_string(), v));
    let q = |s: String| format!("\"{}\"", s);

    // ---------------- BLS12-381 point encodings ----------------
    let g1 = G1Affine::generator();
    let g2 = G2Affine::generator();
    put("g1_compressed", q(hc(&g1)));
    put("g2_compressed", q(hc(&g2)));
    put("neg_g1_compressed", q(hc(&(-g1))));
    put("neg_g2_compressed", q(hc(&(-g2))));
    put("g1_zero_compressed", q(hc(&G1Affine::zero())));
    put("g2_zero_compressed", q(hc(&G2Affine::zero())));
    put("g1_uncompressed", q(hu(&g1)));
    put("g1_x", q(dec(&g1.x)));
    put("g1_y", q(dec(&g1.y)));
    put("g2_x_c0", q(dec(&g2.x.c0)));
    put("g2_x_c1", q(dec(&g2.x.c1)));
    put("g2_y_c0", q(dec(&g2.y.c0)));
    put("g2_y_c1", q(dec(&g2.y.c1)));
    println!("arkworks G1 generator compressed: {}", hc(&g1));
    println!("arkworks G2 generator compressed: {}", hc(&g2));
    println!("arkworks -G1 compressed:          {}", hc(&(-g1)));
    println!("arkworks G1 identity compressed:  {}", hc(&G1Affine::zero()));
    println!("arkworks G1 generator uncompressed ({} bytes): {}", hu(&g1).len() / 2, hu(&g1));

    // ---------------- Jubjub ----------------
    let jg = EdwardsAffine::generator();
    put("jubjub_gen_x", q(dec(&jg.x)));
    put("jubjub_gen_y", q(dec(&jg.y)));
    put("jubjub_gen_in_subgroup", format!("{}", jg.is_in_correct_subgroup_assuming_on_curve()));
    put("jubjub_base_bits", format!("{}", JubjubBase::MODULUS_BIT_SIZE));
    put("jubjub_scalar_bits", format!("{}", JubjubScalar::MODULUS_BIT_SIZE));
    put("jubjub_scalar_modulus", q(JubjubScalar::MODULUS.to_string()));
    put("jubjub_gen_compressed", q(hc(&jg)));
    put("jubjub_gen_uncompressed", q(hu(&jg)));

    // ---------------- Schnorr (from the show_vrc issuance) ----------------
    let c = setup_witness(&Scenario::honest());
    let params = &c.schnorr_parameters;
    assert_eq!(params.generator, EdwardsAffine::generator(), "Schnorr::setup uses the arkworks Jubjub generator");
    assert!(params.salt.is_none(), "Schnorr::setup sets salt = None");
    let pk = c.issuer_public_key;
    let msg = issuer_message(&c.schema, &c.db.commitment());
    let sig = &c.certification;
    // independent recomputation of the challenge: e = Blake2s(pk_x||pk_y||R_x||R_y||msg), each LE32
    let e_fe = JubjubScalar::from_le_bytes_mod_order(&sig.verifier_challenge);
    let r = (EdwardsAffine::generator() * sig.prover_response + pk * e_fe).into_affine();
    let mut buf = Vec::new();
    buf.extend(pk.x.into_bigint().to_bytes_le());
    buf.extend(pk.y.into_bigint().to_bytes_le());
    buf.extend(r.x.into_bigint().to_bytes_le());
    buf.extend(r.y.into_bigint().to_bytes_le());
    buf.extend(&msg);
    let e2 = blake2::Blake2s::digest(&buf);
    assert_eq!(e2.as_slice(), &sig.verifier_challenge[..], "challenge = Blake2s(pk||R||msg), points as x||y LE");
    assert_eq!(utils::serialize(&pk), [pk.x.into_bigint().to_bytes_le(), pk.y.into_bigint().to_bytes_le()].concat());
    let mut sig_bytes = Vec::new();
    sig.serialize_compressed(&mut sig_bytes).unwrap();
    let mut sig_bytes_u = Vec::new();
    sig.serialize_uncompressed(&mut sig_bytes_u).unwrap();
    assert_eq!(sig_bytes, sig_bytes_u);
    assert_eq!(&sig_bytes[..32], &sig.prover_response.into_bigint().to_bytes_le()[..]);
    assert_eq!(&sig_bytes[32..], &sig.verifier_challenge[..]);
    println!("Schnorr: challenge recomputed independently: OK; Signature serializes to {} bytes = s(LE32)||e(32)", sig_bytes.len());
    assert!(S::verify(params, &pk, &msg, sig).unwrap());
    put("schnorr_issuer_pk_x", q(dec(&pk.x)));
    put("schnorr_issuer_pk_y", q(dec(&pk.y)));
    put("schnorr_issuer_pk_in_subgroup", format!("{}", pk.is_in_correct_subgroup_assuming_on_curve()));
    put("schnorr_msg_hex", q(hex::encode(&msg)));
    put("schnorr_s", q(dec(&sig.prover_response)));
    put("schnorr_e_hex", q(hex::encode(sig.verifier_challenge)));
    put("schnorr_sig_bytes_hex", q(hex::encode(&sig_bytes)));
    put("schnorr_pk_utils_serialize_hex", q(hex::encode(utils::serialize(&pk))));
    put("schnorr_pk_compressed_hex", q(hc(&pk)));
    // holder signature too
    let hmsg = encode_statement(&c.statement_digest);
    put("schnorr_holder_pk_x", q(dec(&c.user_public_key.x)));
    put("schnorr_holder_pk_y", q(dec(&c.user_public_key.y)));
    put("schnorr_holder_msg_hex", q(hex::encode(&hmsg)));
    put("schnorr_holder_s", q(dec(&c.attestation.prover_response)));
    put("schnorr_holder_e_hex", q(hex::encode(c.attestation.verifier_challenge)));

    // ---------------- Merkle tree / credential ----------------
    let root = c.db.commitment();
    put("root_x", q(dec(&root.x)));
    put("root_y", q(dec(&root.y)));
    put("issuer_message_hex", q(hex::encode(&msg)));
    assert_eq!(msg.len(), 72);
    assert_eq!(&msg[..8], &c.schema.id[..]);
    assert_eq!(&msg[8..40], &root.x.into_bigint().to_bytes_le()[..]);
    assert_eq!(&msg[40..72], &root.y.into_bigint().to_bytes_le()[..]);
    println!("issuer message = schema.id (8) || root.x LE32 || root.y LE32 (72 bytes): OK");
    let values = attribute_values(&c.user_public_key, &ddh::evaluate_with_base(&c.prf_key, &c.issuer_prf_base), &Scenario::honest());
    let leaves = CredentialSchema::pad_leaves_to_pow2(c.schema.encode_leaves(&values).unwrap());
    let leaves_hex: Vec<String> = leaves.iter().map(|l| q(hex::encode(&l.0))).collect();
    put("leaves_hex", format!("[{}]", leaves_hex.join(", ")));
    println!("credential leaves (after pad_leaves_to_pow2: {} leaves):", leaves.len());
    for (i, l) in leaves.iter().enumerate() {
        println!("  leaf[{i}] ({:>2} bytes) {}", l.0.len(), hex::encode(&l.0));
    }
    for (k, o) in c.openings.iter().enumerate() {
        assert_eq!(o.path.auth_path.len(), 2);
        assert_eq!(o.path.leaf_index, OPENED_ATTRIBUTES[k]);
    }
    // determinism / RNG use of trusted_setup
    let p0a = JZVectorCommitmentParams::<MT>::trusted_setup(&mut ChaCha8Rng::from_seed([0u8; 32]));
    let p0b = JZVectorCommitmentParams::<MT>::trusted_setup(&mut ChaCha8Rng::from_seed([0u8; 32]));
    let p1 = JZVectorCommitmentParams::<MT>::trusted_setup(&mut ChaCha8Rng::from_seed([1u8; 32]));
    let same_seed_same = p0a.leaf_crh_params.generators == p0b.leaf_crh_params.generators
        && p0a.two_to_one_params.generators == p0b.two_to_one_params.generators;
    let diff_seed_diff = p0a.leaf_crh_params.generators != p1.leaf_crh_params.generators;
    let leaf_vs_inner_differ = p0a.leaf_crh_params.generators != p0a.two_to_one_params.generators;
    let same_as_show_vrc = p0a.leaf_crh_params.generators == c.db.vc_params.leaf_crh_params.generators
        && p0a.two_to_one_params.generators == c.db.vc_params.two_to_one_params.generators;
    let all_in_subgroup = p0a
        .leaf_crh_params
        .generators
        .iter()
        .chain(p0a.two_to_one_params.generators.iter())
        .flatten()
        .all(|g: &EdwardsProjective| g.into_affine().is_in_correct_subgroup_assuming_on_curve());
    let num_windows = p0a.leaf_crh_params.generators.len();
    let window_powers = p0a.leaf_crh_params.generators[0].len();
    let powers_are_doublings = p0a
        .leaf_crh_params
        .generators
        .iter()
        .all(|w| (1..w.len()).all(|i| w[i] == w[i - 1] + w[i - 1]));
    println!(
        "Pedersen params: windows={num_windows} x powers={window_powers}; same seed -> same params: {same_seed_same}; different seed -> different: {diff_seed_diff}; leaf and two-to-one generators differ: {leaf_vs_inner_differ}; show_vrc params == trusted_setup(seed [0;32]): {same_as_show_vrc}; all generators in prime-order subgroup: {all_in_subgroup}; window powers are G,2G,4G,8G: {powers_are_doublings}"
    );
    put("pedersen_same_seed_same", format!("{same_seed_same}"));
    put("pedersen_diff_seed_diff", format!("{diff_seed_diff}"));
    put("pedersen_leaf_vs_inner_differ", format!("{leaf_vs_inner_differ}"));
    put("pedersen_all_in_subgroup", format!("{all_in_subgroup}"));
    put("pedersen_first_leaf_generator_compressed", q(hc(&p0a.leaf_crh_params.generators[0][0].into_affine())));
    // zero padding of the leaf hash: H(leaf) == H(leaf || 0x00)
    let leaf3 = leaves[3].0.clone();
    let mut leaf3z = leaf3.clone();
    leaf3z.push(0);
    let h1 = <MT as Config>::LeafHash::evaluate(&c.db.vc_params.leaf_crh_params, leaf3.as_slice()).unwrap();
    let h2 = <MT as Config>::LeafHash::evaluate(&c.db.vc_params.leaf_crh_params, leaf3z.as_slice()).unwrap();
    let padded_opening_verifies = verify_proof(&c.db.vc_params, &root, &Leaf(leaf3z.clone()), &c.db.proof(3));
    println!(
        "Pedersen leaf hash zero-padding: H({}) == H({}): {}; native verify_proof of the longer leaf at index 3: {}",
        hex::encode(&leaf3),
        hex::encode(&leaf3z),
        h1 == h2,
        padded_opening_verifies
    );
    put("pedersen_leaf_zero_padding_collision", format!("{}", h1 == h2));

    // ---------------- DDH PRF ----------------
    let inputs: Vec<(String, Vec<u8>)> = vec![
        ("empty".into(), vec![]),
        ("example.org/forum".into(), CONTEXT.to_vec()),
        ("issuer_pk_x_le32".into(), encode_public_key(&pk)),
    ];
    let mut h2c = Vec::new();
    for (name, inp) in &inputs {
        let p = ddh::hash_to_curve::<EdwardsConfig>(inp);
        assert!(p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve());
        h2c.push(format!(
            "{{\"name\": \"{}\", \"input_hex\": \"{}\", \"x\": \"{}\", \"y\": \"{}\"}}",
            name,
            hex::encode(inp),
            dec(&p.x),
            dec(&p.y)
        ));
    }
    put("hash_to_curve", format!("[{}]", h2c.join(", ")));
    assert_eq!(c.issuer_prf_base, ddh::hash_to_curve::<EdwardsConfig>(&encode_public_key(&pk)));
    let k = JubjubScalar::from_le_bytes_mod_order(&[42u8; 32]);
    assert_eq!(k, c.prf_key);
    let y_ctx = ddh::evaluate::<EdwardsConfig>(&k, CONTEXT);
    assert_eq!(y_ctx, c.context_pseudonym);
    put("prf_key", q(dec(&k)));
    put("prf_ctx_output", q(dec(&y_ctx)));
    put("prf_ipk_output", q(dec(&ddh::evaluate_with_base(&k, &c.issuer_prf_base))));
    println!("DDH: KeyVar bit length = Jubjub Fr MODULUS_BIT_SIZE = {}", JubjubScalar::MODULUS_BIT_SIZE);

    // ---------------- Blake2s RO + bit helpers ----------------
    put("ro_blake2s_abc", q(hex::encode(RO::evaluate(&(), b"abc").unwrap())));
    put("utils_bytes_to_bits_01_80", format!("{:?}", utils::bytes_to_bits(&[0x01, 0x80])));
    put("schnorr_bytes_to_bits_01_80", format!("{:?}", schnorr::bytes_to_bits(&[0x01, 0x80])));
    println!("utils::bytes_to_bits([0x01,0x80])   = {:?}", utils::bytes_to_bits(&[0x01, 0x80]));
    println!("schnorr::bytes_to_bits([0x01,0x80]) = {:?}", schnorr::bytes_to_bits(&[0x01, 0x80]));
    println!("utils::serialize(Fr(1)) = {} (uncompressed, LE)", hex::encode(utils::serialize(&ark_bls12_381::Fr::from(1u64))));

    // ---------------- write JSON ----------------
    let body: Vec<String> = j.iter().map(|(k, v)| format!("  \"{k}\": {v}")).collect();
    std::fs::create_dir_all("out").unwrap();
    std::fs::write("out/encodings.json", format!("{{\n{}\n}}\n", body.join(",\n"))).unwrap();
    println!("wrote out/encodings.json");
}
