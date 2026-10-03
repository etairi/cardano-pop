//! The attestation circuit (SPEC §5.2–5.3): the honest instance is satisfied (and its size is
//! reported), the public inputs are allocated in SPEC order, one negative test per
//! constraint of SPEC §5.3 shows that breaking it makes the instance unsatisfiable, and the
//! tests around `H(ipk)` and `H(ctx)` show which bindings only the verifier can provide (the
//! on-chain derivation of `H(ctx)` and, since SPEC v1.1, the registry's check of `H(ipk)` at
//! `Register`, SPEC §6.1).
//!
//! Each test synthesizes the full circuit (~2.6·10⁵ constraints) once; no Groth16 here.

mod common;

use ark_ec::CurveGroup;
use ark_ed_on_bls12_381::EdwardsConfig;
use ark_ff::{BigInteger, Field, PrimeField};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use common::Fixture;
use fp_snark::prf::ddh;
use fp_snark::signature::SignatureScheme;
use pop_core::circuit::{encode_statement, AttestCircuit};
use pop_core::consts::{ATTR_ADULT_SINCE, ATTR_EXPIRY, SCHEMA_ID};
use pop_core::credential::{issuer_prf_base, schnorr_params, signature_from_bytes, signature_to_bytes, Schnorr};
use pop_core::encoding::{encode_public_key, jubjub_uncompressed};
use pop_core::groth16::circuit_stats;
use pop_core::issuance::{HolderSecrets, IssuerSecret};
use pop_core::statement::{h_ctx, nullifier, statement, SurveyRef};
use pop_core::{Fq, JubjubAffine, JubjubScalar, PopError};

fn satisfied(c: AttestCircuit) -> bool {
    let cs = ConstraintSystem::<Fq>::new_ref();
    c.generate_constraints(cs.clone()).unwrap();
    cs.is_satisfied().unwrap()
}

/// Index of the opening of attribute `attr` in `AttestCircuit::openings`.
fn slot(attr: usize) -> usize {
    pop_core::consts::OPENED_ATTRIBUTES.iter().position(|&a| a == attr).unwrap()
}

#[test]
fn honest_circuit_is_satisfied_and_reports_size() {
    let mut f = Fixture::new(1);
    let (c, _) = f.witness();
    let stats = circuit_stats(c).unwrap();
    println!(
        "AttestCircuit: {} constraints, {} instance variables (incl. 1), {} witness variables, QAP domain {} = 2^{}",
        stats.num_constraints,
        stats.num_instance_variables,
        stats.num_witness_variables,
        stats.qap_domain_size,
        stats.qap_domain_size.trailing_zeros()
    );
    assert!(stats.satisfied);
    assert_eq!(stats.num_instance_variables, 1 + 8);
    // the target of SPEC §1.2: num_constraints + num_instance_variables <= 2^18
    assert!(stats.num_constraints + stats.num_instance_variables <= 1 << 18);
    assert_eq!(stats.qap_domain_size, 1 << 18);
    // per-part breakdown; the parts add up to the total
    let (c, _) = f.witness();
    let parts = c.constraint_breakdown().unwrap();
    for (label, n) in &parts {
        println!("  {n:>7}  {label}");
    }
    assert_eq!(parts.iter().map(|(_, n)| n).sum::<usize>(), stats.num_constraints);
}

/// The instance assignment is `[1, ipk.x, statement, nullifier, H(ipk).x, H(ipk).y, H(ctx).x,
/// H(ctx).y, today]`, and equals what the verifier computes from public data.
#[test]
fn public_inputs_follow_spec_allocation_order() {
    let mut f = Fixture::new(2);
    let (c, public) = f.witness();
    let expected = vec![
        f.issuer.pk.x,
        statement(&f.survey, &f.kh),
        nullifier(&f.holder.prf_key, &f.survey),
        issuer_prf_base(&f.issuer.pk).x,
        issuer_prf_base(&f.issuer.pk).y,
        h_ctx(&f.survey).x,
        h_ctx(&f.survey).y,
        Fq::from(f.today as u64),
    ];
    assert_eq!(c.public_inputs(), expected);
    assert_eq!(public.public_inputs(), expected);
    let cs = ConstraintSystem::<Fq>::new_ref();
    c.generate_constraints(cs.clone()).unwrap();
    let instance = cs.borrow().unwrap().instance_assignment.clone();
    assert_eq!(instance[0], Fq::ONE);
    assert_eq!(&instance[1..], &expected[..]);
}

#[test]
fn boundary_days_are_accepted() {
    let mut f = Fixture::new(3);
    let a = f.credential.attributes.clone();
    let (c, _) = f.witness_on(a.adult_since);
    assert!(satisfied(c), "today == adult_since");
    let (c, _) = f.witness_on(a.expiry);
    assert!(satisfied(c), "today == expiry");
    // the witness builder refuses ineligible days natively
    assert!(matches!(
        pop_core::build_witness(&f.credential, &f.holder, &f.survey, &f.kh, a.expiry + 1, &mut f.rng),
        Err(PopError::NotEligible(_))
    ));
    assert!(matches!(
        pop_core::build_witness(&f.credential, &f.holder, &f.survey, &f.kh, a.adult_since - 1, &mut f.rng),
        Err(PopError::NotEligible(_))
    ));
}

/// The extreme day numbers issuance can produce: a holder who turned 18 before 1970 (here born
/// 1940-01-01, so `adult_since` is clamped to 0) with a credential valid until day `2³² − 1`
/// (the largest `UInt{32}` expiry; issued on day 0 for `u32::MAX` days). This exercises the
/// predicate's 32-bit decompositions at both ends: `today − adult_since` and `expiry − today`
/// each take the values 0, 1, `2³² − 2` and `2³² − 1`.
#[test]
fn extreme_day_numbers_are_accepted() {
    let mut f = Fixture::custom(25, "1940-01-01", 0, u32::MAX, 0);
    let a = f.credential.attributes.clone();
    assert_eq!((a.adult_since, a.expiry), (0, u32::MAX));
    for today in [0, 1, u32::MAX - 1, u32::MAX] {
        let (c, _) = f.witness_on(today);
        assert!(satisfied(c), "today = {today}");
    }
    // one step past either end: today = 2³² (not 32 bits, and expiry − today = −1) and
    // today = −1 = q − 1 (today − adult_since wraps)
    let (mut c, _) = f.witness_on(u32::MAX);
    c.today = Fq::from(1u64 << 32);
    assert!(!satisfied(c));
    let (mut c, _) = f.witness_on(0);
    c.today = -Fq::ONE;
    assert!(!satisfied(c));
}

// ---------------------------------------------------------------------------------------------
// §5.3 item 1: openings
// ---------------------------------------------------------------------------------------------

/// A leaf value changed without the issuer's signature: the Merkle root no longer matches.
#[test]
fn neg_tampered_opened_leaf() {
    let mut f = Fixture::new(4);
    let (mut c, _) = f.witness();
    // move adult_since 1000 days earlier (byte 1 is the low byte of the little-endian value)
    let rec = &mut c.openings[slot(ATTR_ADULT_SINCE)].record.0;
    let v = u32::from_le_bytes([rec[1], rec[2], rec[3], rec[4]]) - 1000;
    rec[1..5].copy_from_slice(&v.to_le_bytes());
    assert!(!satisfied(c));
}

/// Opening the expiry leaf (same length, a larger value) in the adult_since slot: rejected by the
/// position pin and the leaf's index byte.
#[test]
fn neg_opening_from_another_position() {
    let mut f = Fixture::new(5);
    let (mut c, _) = f.witness();
    c.openings[slot(ATTR_ADULT_SINCE)] = c.openings[slot(ATTR_EXPIRY)].clone();
    assert!(!satisfied(c));
}

// ---------------------------------------------------------------------------------------------
// §5.3 item 2: issuer signature on schema_id ‖ root, key bound to input 0
// ---------------------------------------------------------------------------------------------

#[test]
fn neg_wrong_issuer_key_x() {
    let mut f = Fixture::new(6);
    let (mut c, _) = f.witness();
    let other = IssuerSecret::generate(&mut f.rng);
    c.issuer_pk_x = other.pk.x;
    assert!(!satisfied(c));
    // also: a key whose x is off by one
    let (mut c, _) = f.witness();
    c.issuer_pk_x += Fq::ONE;
    assert!(!satisfied(c));
}

/// The issuer key actually used in-circuit is another issuer's, which signed the same root:
/// input 0 still says the registered issuer, so the binding `pk.x == input 0` fails.
#[test]
fn neg_root_signed_by_another_issuer() {
    let mut f = Fixture::new(7);
    let (mut c, _) = f.witness();
    let other = IssuerSecret::generate(&mut f.rng);
    let sk = fp_snark::signature::schnorr::SecretKey { secret_key: other.sk, public_key: other.pk };
    c.issuer_signature = Schnorr::sign(&schnorr_params(), &sk, &c.issuer_message, &mut f.rng).unwrap();
    c.issuer_public_key = other.pk;
    assert!(!satisfied(c));
}

/// A valid issuer signature on `other_schema_id ‖ root`: the schema id bytes are constants.
#[test]
fn neg_issuer_signature_under_another_schema() {
    let mut f = Fixture::new(8);
    let (mut c, _) = f.witness();
    let mut msg = b"PHC/v1\0\0".to_vec();
    assert_ne!(&msg[..], &SCHEMA_ID[..]);
    msg.extend_from_slice(&jubjub_uncompressed(&f.credential.root));
    let sk = fp_snark::signature::schnorr::SecretKey { secret_key: f.issuer.sk, public_key: f.issuer.pk };
    c.issuer_signature = Schnorr::sign(&schnorr_params(), &sk, &msg, &mut f.rng).unwrap();
    c.issuer_message = msg;
    assert!(!satisfied(c));
}

/// A corrupted issuer signature.
#[test]
fn neg_bad_issuer_signature() {
    let mut f = Fixture::new(9);
    let (mut c, _) = f.witness();
    let mut bytes = signature_to_bytes(&c.issuer_signature);
    bytes[40] ^= 1;
    c.issuer_signature = signature_from_bytes(&bytes).unwrap();
    assert!(!satisfied(c));
}

// ---------------------------------------------------------------------------------------------
// §5.3 item 3: holder signature on LE32(statement), key = leaf 0
// ---------------------------------------------------------------------------------------------

/// The holder signed the statement for `kh`, but the public statement is for another voter key:
/// the binding `message == LE32(input 1)` fails.
#[test]
fn neg_statement_mismatch() {
    let mut f = Fixture::new(10);
    let (mut c, _) = f.witness();
    c.statement = statement(&f.survey, &[0x77; 28]);
    assert!(!satisfied(c));
    // and if the prover also swaps the message, the signature no longer verifies
    let (mut c, _) = f.witness();
    c.statement = statement(&f.survey, &[0x77; 28]);
    c.holder_message = encode_statement(&c.statement).to_vec();
    assert!(!satisfied(c));
}

/// A valid signature on the right statement, but by a key the credential does not certify.
#[test]
fn neg_holder_signature_by_uncertified_key() {
    let mut f = Fixture::new(11);
    let (mut c, _) = f.witness();
    let mallory = HolderSecrets::generate(&mut f.rng);
    c.holder_signature = Schnorr::sign(&schnorr_params(), &mallory.schnorr_secret_key(), &c.holder_message, &mut f.rng).unwrap();
    c.holder_public_key = mallory.pk;
    assert!(!satisfied(c));
}

#[test]
fn neg_bad_holder_signature() {
    let mut f = Fixture::new(12);
    let (mut c, _) = f.witness();
    let mut bytes = signature_to_bytes(&c.holder_signature);
    bytes[63] ^= 0x80;
    c.holder_signature = signature_from_bytes(&bytes).unwrap();
    assert!(!satisfied(c));
}

// ---------------------------------------------------------------------------------------------
// §5.3 item 4: x([K]·H(ipk)) = leaf 1
// ---------------------------------------------------------------------------------------------

/// Another PRF key K' (with its own, consistent nullifier): the certified pseudonym does not
/// match.
#[test]
fn neg_wrong_prf_key() {
    let mut f = Fixture::new(13);
    let (mut c, _) = f.witness();
    let k2 = f.holder.prf_key + JubjubScalar::from(1u64);
    c.prf_key = k2;
    c.nullifier = nullifier(&k2, &f.survey);
    assert!(!satisfied(c));
}

/// `H(ipk)` replaced by the hash of something else, or by the SPEC v1 base (zkbk's BLAKE2b-512
/// `ddh::hash_to_curve(encode_public_key(ipk))`): a credential issued under SPEC v1.1 certifies
/// the pseudonym for `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x))` only.
#[test]
fn neg_wrong_h_ipk_base() {
    let mut f = Fixture::new(14);
    let (mut c, _) = f.witness();
    c.issuer_prf_base = ddh::hash_to_curve::<EdwardsConfig>(b"not the issuer key");
    assert!(!satisfied(c));
    let v1_base = ddh::hash_to_curve::<EdwardsConfig>(&encode_public_key(&f.issuer.pk));
    assert_ne!(v1_base, issuer_prf_base(&f.issuer.pk));
    let (mut c, _) = f.witness();
    c.issuer_prf_base = v1_base;
    assert!(!satisfied(c));
}

/// Why the verifier, not the prover, must supply `H(ipk)`: with a prover-chosen base
/// `B' = [K/K2]·H(ipk)` and key `K2`, the certified pseudonym still matches, and the same
/// credential yields a different nullifier. The circuit accepts this instance; `pop_attest`
/// takes `H(ipk)` from the registry datum instead, which is only as good as the registry's check
/// of it: a *public* bad base in a registry entry would be worse than this per-holder one
/// (`copycat_prf_base_gives_every_holder_extra_nullifiers`).
#[test]
fn prover_chosen_h_ipk_would_give_a_second_nullifier() {
    let mut f = Fixture::new(15);
    let (mut c, _) = f.witness();
    let k = f.holder.prf_key;
    let k2 = k + JubjubScalar::from(5u64);
    let base2 = (issuer_prf_base(&f.issuer.pk) * (k * k2.inverse().unwrap())).into_affine();
    c.issuer_prf_base = base2;
    c.prf_key = k2;
    c.nullifier = nullifier(&k2, &f.survey);
    assert_ne!(c.nullifier, nullifier(&k, &f.survey));
    assert!(satisfied(c));
}

/// Why a registry entry's `prf_base` must be exactly `H(ipk)`, and why a subgroup check of the
/// base would not suffice: the bases below are computable from the public `ipk` alone, lie in
/// the prime-order subgroup, and give *every* holder of the issuer a further nullifier for the
/// same survey while the certified pseudonym still matches. Registration is permissionless and
/// `pop_attest` reads both `ipk` and the base from the entry's datum, so under SPEC v1 anyone
/// could register such a "copycat" entry; since SPEC v1.1 the registry checks the base at
/// `Register` from a hint and refuses these entries (`pop_core::registry` tests
/// `register_checks_refuse_every_other_base`).
#[test]
fn copycat_prf_base_gives_every_holder_extra_nullifiers() {
    let mut f = Fixture::new(24);
    let h = issuer_prf_base(&f.issuer.pk);
    let k = f.holder.prf_key;
    let n = nullifier(&k, &f.survey);
    assert!(h.is_in_correct_subgroup_assuming_on_curve() && (-h).is_in_correct_subgroup_assuming_on_curve());

    // base −H(ipk), key −K: [−K]·(−H) = [K]·H, nullifier x([−K]·H(ctx)) = q − N
    let (mut c, _) = f.witness();
    c.issuer_prf_base = -h;
    c.prf_key = -k;
    c.nullifier = nullifier(&-k, &f.survey);
    assert_eq!(c.nullifier, -n);
    assert!(satisfied(c));
    // control: with the honest base, the key −K does not reproduce the certified pseudonym
    let (mut c, _) = f.witness();
    c.prf_key = -k;
    c.nullifier = -n;
    assert!(!satisfied(c));

    // base [2]·H(ipk), key K/2: a third nullifier, x([K/2]·H(ctx))
    let two = JubjubScalar::from(2u64);
    let k_half = k * two.inverse().unwrap();
    let (mut c, _) = f.witness();
    c.issuer_prf_base = (h * two).into_affine();
    c.prf_key = k_half;
    c.nullifier = nullifier(&k_half, &f.survey);
    assert!(c.nullifier != n && c.nullifier != -n);
    assert!(satisfied(c));
}

/// The same with a base outside the prime-order subgroup: `H(ipk) + T₂`, `T₂ = (0, −1)` of order
/// 2, is on the curve, which is all `new_input` checks. For a holder whose `K` (as an integer
/// below ℓ) is even, `[K]·(H + T₂) = [K]·H` and `[ℓ − K]·(H + T₂) = −[K]·H + T₂ = (x([K]·H), −y)`:
/// both keys reproduce the certified pseudonym, with nullifiers `N` and `q − N`. (A subgroup
/// check would reject this base, but not `−H(ipk)` of the previous test.)
#[test]
fn torsion_prf_base_gives_holders_with_even_keys_a_second_nullifier() {
    // the first test-only fixture seed from 30 on whose holder key is even
    let mut f = (30u8..).map(Fixture::new).find(|f| f.holder.prf_key.into_bigint().is_even()).unwrap();
    let h = issuer_prf_base(&f.issuer.pk);
    let base = JubjubAffine::new_unchecked(-h.x, -h.y); // = H + T₂
    assert!(base.is_on_curve() && !base.is_in_correct_subgroup_assuming_on_curve());
    let k = f.holder.prf_key;
    let n = nullifier(&k, &f.survey);
    for (key, expected, label) in [(k, n, "K"), (-k, -n, "−K")] {
        let (mut c, _) = f.witness();
        c.issuer_prf_base = base;
        c.prf_key = key;
        c.nullifier = nullifier(&key, &f.survey);
        assert_eq!(c.nullifier, expected);
        assert!(satisfied(c), "key {label} with the base H(ipk) + T₂");
    }

    // control: for an odd K neither key works with this base (the T₂ component flips the sign of
    // the x-coordinate: [K]·(H + T₂) = (−x, −y), [ℓ − K]·(H + T₂) = (−x, y))
    let mut g = (30u8..).map(Fixture::new).find(|f| !f.holder.prf_key.into_bigint().is_even()).unwrap();
    let h = issuer_prf_base(&g.issuer.pk);
    let k = g.holder.prf_key;
    for key in [k, -k] {
        let (mut c, _) = g.witness();
        c.issuer_prf_base = JubjubAffine::new_unchecked(-h.x, -h.y);
        c.prf_key = key;
        c.nullifier = nullifier(&key, &g.survey);
        assert!(!satisfied(c));
    }
}

// ---------------------------------------------------------------------------------------------
// §5.3 item 5: x([K]·H(ctx)) = input 2
// ---------------------------------------------------------------------------------------------

/// `H(ctx)` of another survey with this survey's nullifier.
#[test]
fn neg_h_ctx_of_another_survey() {
    let mut f = Fixture::new(16);
    let (mut c, _) = f.witness();
    c.ctx_base = h_ctx(&SurveyRef { tx_id: f.survey.tx_id, index: f.survey.index + 1 });
    assert!(!satisfied(c));
}

/// The circuit does not tie `H(ctx)` to the statement: an instance with another survey's
/// `H(ctx)` and the matching nullifier is satisfied. `pop_attest` derives both `H(ctx)` (from
/// the hints) and `statement` from the same `survey_ref`, which is what binds them.
#[test]
fn ctx_binding_is_the_verifiers_job() {
    let mut f = Fixture::new(17);
    let (mut c, _) = f.witness();
    let other = SurveyRef { tx_id: f.survey.tx_id, index: f.survey.index + 1 };
    c.ctx_base = h_ctx(&other);
    c.nullifier = nullifier(&f.holder.prf_key, &other);
    assert!(satisfied(c));
}

#[test]
fn neg_nullifier_mismatch() {
    let mut f = Fixture::new(18);
    let (mut c, _) = f.witness();
    c.nullifier += Fq::ONE;
    assert!(!satisfied(c));
    // the certified pseudonym is not a valid nullifier either
    let (mut c, _) = f.witness();
    c.nullifier = ddh::evaluate_with_base::<EdwardsConfig>(&f.holder.prf_key, &issuer_prf_base(&f.issuer.pk));
    assert!(!satisfied(c));
}

// ---------------------------------------------------------------------------------------------
// §5.3 item 6: today < 2^32, adult_since ≤ today ≤ expiry
// ---------------------------------------------------------------------------------------------

#[test]
fn neg_today_before_adult_since() {
    let mut f = Fixture::new(19);
    let a = f.credential.attributes.clone();
    let (mut c, _) = f.witness();
    c.today = Fq::from(a.adult_since as u64 - 1);
    assert!(!satisfied(c));
}

#[test]
fn neg_today_after_expiry() {
    let mut f = Fixture::new(20);
    let a = f.credential.attributes.clone();
    let (mut c, _) = f.witness();
    c.today = Fq::from(a.expiry as u64 + 1);
    assert!(!satisfied(c));
}

/// `today ≥ 2^32` (and `today = −1 mod q`) are rejected.
#[test]
fn neg_today_not_32_bits() {
    let mut f = Fixture::new(21);
    let (mut c, _) = f.witness();
    c.today = Fq::from(1u64 << 32);
    assert!(!satisfied(c));
    let (mut c, _) = f.witness();
    c.today = Fq::from((1u64 << 32) + f.today as u64);
    assert!(!satisfied(c));
    let (mut c, _) = f.witness();
    c.today = -Fq::ONE;
    assert!(!satisfied(c));
}

/// The setup and prove modes give the same shape (sanity for Groth16).
#[test]
fn shape_is_independent_of_the_witness() {
    let mut f = Fixture::new(22);
    let (c1, _) = f.witness();
    let (c2, _) = Fixture::new(23).witness();
    let s1 = circuit_stats(c1).unwrap();
    let s2 = circuit_stats(c2).unwrap();
    assert_eq!((s1.num_constraints, s1.num_witness_variables), (s2.num_constraints, s2.num_witness_variables));
    let cs = ConstraintSystem::<Fq>::new_ref();
    cs.set_mode(ark_relations::r1cs::SynthesisMode::Setup);
    let (c3, _) = f.witness();
    c3.generate_constraints(cs.clone()).unwrap();
    assert_eq!(cs.num_constraints(), s1.num_constraints);
}
