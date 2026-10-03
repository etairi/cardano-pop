//! Groth16 over BLS12-381 for the attestation circuit: setup, prove, verify, key files, and the
//! `circuit_id` of a verifying key (SPEC §2.3).
//!
//! **Setup randomness.** [`setup`] draws the toxic waste (`α, β, γ, δ` and the generators,
//! arkworks `generate_random_parameters_with_reduction`) from the caller's RNG and discards it.
//! Production callers must pass `rand::rngs::OsRng`. zkbk's ShowVRC `circuit_setup()` seeds this
//! RNG with a fixed value, which makes the trapdoor recomputable (a forged proof was
//! demonstrated); never do that outside tests, and tests that seed it must say so.
//!
//! Key files are arkworks `CanonicalSerialize` in compressed form (BLS12-381 points ZCash
//! compressed): `*.pk` = `ProvingKey`, `*.vk` = `VerifyingKey`. The verifying key is decoded with
//! validation (curve and subgroup checks); the proving key, a local trusted artefact of ~72 MB
//! (72,260,784 B compressed, `docs/measurements/pop-core.md`), is decoded without the (slow)
//! subgroup checks.

use std::io::{BufReader, BufWriter};
use std::path::Path;

use ark_bls12_381::Bls12_381;
use ark_groth16::Groth16;
use ark_poly::{EvaluationDomain, GeneralEvaluationDomain};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem, OptimizationGoal, SynthesisMode};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use ark_snark::SNARK;
use rand::{CryptoRng, RngCore};

use crate::circuit::AttestCircuit;
use crate::consts::NUM_PUBLIC_INPUTS;
use crate::encoding::{blake2b_256, g1_from_bytes, g1_to_bytes, g2_from_bytes, g2_to_bytes};
use crate::{Fq, JubjubAffine, PopError, Result};

/// A Groth16 proof (A ∈ G1, B ∈ G2, C ∈ G1).
pub type Proof = ark_groth16::Proof<Bls12_381>;
/// The proving key.
pub type ProvingKey = ark_groth16::ProvingKey<Bls12_381>;
/// The verifying key: `α ∈ G1`, `β, γ, δ ∈ G2`, `ic = gamma_abc_g1` (`NUM_PUBLIC_INPUTS + 1`
/// points of G1).
pub type VerifyingKey = ark_groth16::VerifyingKey<Bls12_381>;
/// A verifying key with the pairing `e(α, β)` precomputed.
pub type PreparedVerifyingKey = ark_groth16::PreparedVerifyingKey<Bls12_381>;

/// Circuit-specific setup with randomness from `rng` (use `OsRng`). The shape of the circuit is
/// fixed by an honest sample instance (also drawn from `rng`; its values are not used by the
/// setup, which synthesizes in `SynthesisMode::Setup`).
pub fn setup<R: RngCore + CryptoRng>(rng: &mut R) -> Result<(ProvingKey, VerifyingKey)> {
    let circuit = AttestCircuit::sample(rng);
    let (pk, vk) = Groth16::<Bls12_381>::circuit_specific_setup(circuit, rng)?;
    if vk.gamma_abc_g1.len() != NUM_PUBLIC_INPUTS + 1 {
        return Err(PopError::Invalid(format!("unexpected number of public inputs: {}", vk.gamma_abc_g1.len() - 1)));
    }
    Ok((pk, vk))
}

/// Proves an [`AttestCircuit`] instance; `rng` provides the zero-knowledge randomness `r, s`
/// (use `OsRng`). The proof is only meaningful if the circuit is satisfied (the witness builder
/// checks eligibility natively; [`verify`] the result if in doubt).
pub fn prove<R: RngCore + CryptoRng>(pk: &ProvingKey, circuit: AttestCircuit, rng: &mut R) -> Result<Proof> {
    Ok(Groth16::<Bls12_381>::prove(pk, circuit, rng)?)
}

/// The public-input vector of SPEC §5.2, in Groth16 (allocation) order:
/// `[ipk.x, statement, nullifier, H(ipk).x, H(ipk).y, H(ctx).x, H(ctx).y, today]`.
/// See also [`crate::circuit::AttestPublic::public_inputs`] (from public data) and
/// [`crate::attestation::public_inputs_from_chain`] (from a redeemer entry and a registry datum,
/// as `pop_attest` derives them).
pub fn public_inputs(ipk_x: Fq, statement: Fq, nullifier: Fq, h_ipk: &JubjubAffine, h_ctx: &JubjubAffine, today: u64) -> Vec<Fq> {
    vec![ipk_x, statement, nullifier, h_ipk.x, h_ipk.y, h_ctx.x, h_ctx.y, Fq::from(today)]
}

/// Verifies `proof` against the 8 public inputs of SPEC §5.2.
pub fn verify(vk: &VerifyingKey, public_inputs: &[Fq], proof: &Proof) -> Result<bool> {
    if public_inputs.len() != NUM_PUBLIC_INPUTS || vk.gamma_abc_g1.len() != NUM_PUBLIC_INPUTS + 1 {
        return Err(PopError::Invalid(format!("expected {NUM_PUBLIC_INPUTS} public inputs, got {}", public_inputs.len())));
    }
    Ok(Groth16::<Bls12_381>::verify(vk, public_inputs, proof)?)
}

/// Prepares a verifying key (precomputes `e(α, β)`).
pub fn prepare(vk: &VerifyingKey) -> PreparedVerifyingKey {
    ark_groth16::prepare_verifying_key(vk)
}

/// Verifies with a prepared key.
pub fn verify_prepared(pvk: &PreparedVerifyingKey, public_inputs: &[Fq], proof: &Proof) -> Result<bool> {
    if public_inputs.len() != NUM_PUBLIC_INPUTS {
        return Err(PopError::Invalid(format!("expected {NUM_PUBLIC_INPUTS} public inputs, got {}", public_inputs.len())));
    }
    Ok(Groth16::<Bls12_381>::verify_with_processed_vk(pvk, public_inputs, proof)?)
}

// ---------------------------------------------------------------------------------------------
// Encodings
// ---------------------------------------------------------------------------------------------

/// The proof as ZCash-compressed `(A: 48 B, B: 96 B, C: 48 B)`, the form of the `proof_a`,
/// `proof_b`, `proof_c` redeemer fields (SPEC §6.2).
pub fn proof_to_parts(proof: &Proof) -> ([u8; 48], [u8; 96], [u8; 48]) {
    (g1_to_bytes(&proof.a), g2_to_bytes(&proof.b), g1_to_bytes(&proof.c))
}

/// Inverse of [`proof_to_parts`] (points validated).
pub fn proof_from_parts(a: &[u8], b: &[u8], c: &[u8]) -> Result<Proof> {
    Ok(Proof { a: g1_from_bytes(a)?, b: g2_from_bytes(b)?, c: g1_from_bytes(c)? })
}

/// A verifying key as compressed points `(alpha, beta, gamma, delta, ic)`.
pub type VkParts = ([u8; 48], [u8; 96], [u8; 96], [u8; 96], Vec<[u8; 48]>);

/// The compressed verifying key in the order of the Plutus `VerifyingKey` record:
/// `(alpha 48 B, beta 96 B, gamma 96 B, delta 96 B, ic: [48 B])`.
pub fn vk_to_parts(vk: &VerifyingKey) -> VkParts {
    (
        g1_to_bytes(&vk.alpha_g1),
        g2_to_bytes(&vk.beta_g2),
        g2_to_bytes(&vk.gamma_g2),
        g2_to_bytes(&vk.delta_g2),
        vk.gamma_abc_g1.iter().map(g1_to_bytes).collect(),
    )
}

/// Inverse of [`vk_to_parts`] (points validated).
pub fn vk_from_parts(alpha: &[u8], beta: &[u8], gamma: &[u8], delta: &[u8], ic: &[Vec<u8>]) -> Result<VerifyingKey> {
    Ok(VerifyingKey {
        alpha_g1: g1_from_bytes(alpha)?,
        beta_g2: g2_from_bytes(beta)?,
        gamma_g2: g2_from_bytes(gamma)?,
        delta_g2: g2_from_bytes(delta)?,
        gamma_abc_g1: ic.iter().map(|b| g1_from_bytes(b)).collect::<Result<Vec<_>>>()?,
    })
}

/// `circuit_id = B256(alpha ‖ beta ‖ gamma ‖ delta ‖ BE2(n) ‖ ic_0 ‖ … ‖ ic_n)` with compressed
/// points and `n` the number of public inputs (SPEC §2.3). It identifies the verifying key in a
/// survey's `personhood_policy` (SPEC §7).
pub fn circuit_id(vk: &VerifyingKey) -> [u8; 32] {
    let (alpha, beta, gamma, delta, ic) = vk_to_parts(vk);
    let n = u16::try_from(ic.len() - 1).expect("fewer than 65536 public inputs");
    let mut pre = Vec::with_capacity(48 + 3 * 96 + 2 + 48 * ic.len());
    pre.extend_from_slice(&alpha);
    pre.extend_from_slice(&beta);
    pre.extend_from_slice(&gamma);
    pre.extend_from_slice(&delta);
    pre.extend_from_slice(&n.to_be_bytes());
    for p in &ic {
        pre.extend_from_slice(p);
    }
    blake2b_256(&[&pre])
}

// ---------------------------------------------------------------------------------------------
// Key files
// ---------------------------------------------------------------------------------------------

/// Writes the proving key (compressed). The buffer is flushed and the file synced explicitly:
/// dropping a `BufWriter` ignores errors of its final flush, which could leave a truncated key
/// behind a successful return.
pub fn write_proving_key(path: &Path, pk: &ProvingKey) -> Result<()> {
    let mut w = BufWriter::new(std::fs::File::create(path)?);
    pk.serialize_compressed(&mut w)?;
    let file = w.into_inner().map_err(|e| PopError::Io(e.into_error()))?;
    file.sync_all()?;
    Ok(())
}

/// Reads a proving key written by [`write_proving_key`]. The verifying-key part is fully
/// validated; the query vectors are decompressed in parallel (rayon) without subgroup checks,
/// because the file is a trusted local artefact and arkworks' sequential decompression of the
/// ~1.5 M points takes tens of seconds (see `docs/measurements/pop-core.md`).
pub fn read_proving_key(path: &Path) -> Result<ProvingKey> {
    proving_key_from_compressed_bytes(&std::fs::read(path)?)
}

/// Parses the arkworks compressed serialization of a [`ProvingKey`]
/// (`vk ‖ beta_g1 ‖ delta_g1 ‖ a_query ‖ b_g1_query ‖ b_g2_query ‖ h_query ‖ l_query`, each vector
/// prefixed by its length as `u64` little-endian), decompressing the vectors in parallel.
/// Equivalent to `ProvingKey::deserialize_with_mode(bytes, Compress::Yes, Validate::No)` except
/// that the embedded verifying key is validated.
pub fn proving_key_from_compressed_bytes(bytes: &[u8]) -> Result<ProvingKey> {
    use ark_bls12_381::{G1Affine, G2Affine};
    use rayon::prelude::*;

    fn take<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        if r.len() < n {
            return Err(PopError::Encoding("truncated proving key".into()));
        }
        let (head, tail) = r.split_at(n);
        *r = tail;
        Ok(head)
    }
    fn vec_of<T: CanonicalDeserialize + Send>(r: &mut &[u8], size: usize) -> Result<Vec<T>> {
        let n = u64::from_le_bytes(take(r, 8)?.try_into().expect("8 bytes"));
        let n = usize::try_from(n).map_err(|_| PopError::Encoding("vector too long".into()))?;
        let total = n.checked_mul(size).ok_or_else(|| PopError::Encoding("vector too long".into()))?;
        let body = take(r, total)?;
        body.par_chunks(size).map(|c| T::deserialize_with_mode(c, Compress::Yes, Validate::No).map_err(PopError::from)).collect()
    }

    let mut r = bytes;
    let vk = VerifyingKey::deserialize_compressed(&mut r)?;
    let beta_g1 = G1Affine::deserialize_with_mode(&mut r, Compress::Yes, Validate::No)?;
    let delta_g1 = G1Affine::deserialize_with_mode(&mut r, Compress::Yes, Validate::No)?;
    let a_query = vec_of::<G1Affine>(&mut r, 48)?;
    let b_g1_query = vec_of::<G1Affine>(&mut r, 48)?;
    let b_g2_query = vec_of::<G2Affine>(&mut r, 96)?;
    let h_query = vec_of::<G1Affine>(&mut r, 48)?;
    let l_query = vec_of::<G1Affine>(&mut r, 48)?;
    if !r.is_empty() {
        return Err(PopError::Encoding(format!("{} trailing bytes after the proving key", r.len())));
    }
    Ok(ProvingKey { vk, beta_g1, delta_g1, a_query, b_g1_query, b_g2_query, h_query, l_query })
}

/// arkworks' own (sequential) reader of a compressed proving key, without subgroup checks; kept
/// for comparison and measurements.
pub fn read_proving_key_sequential(path: &Path) -> Result<ProvingKey> {
    let r = BufReader::new(std::fs::File::open(path)?);
    Ok(ProvingKey::deserialize_with_mode(r, Compress::Yes, Validate::No)?)
}

/// Writes the verifying key (compressed).
pub fn write_verifying_key(path: &Path, vk: &VerifyingKey) -> Result<()> {
    std::fs::write(path, verifying_key_bytes(vk))?;
    Ok(())
}

/// Reads a verifying key written by [`write_verifying_key`] (fully validated).
pub fn read_verifying_key(path: &Path) -> Result<VerifyingKey> {
    verifying_key_from_bytes(&std::fs::read(path)?)
}

/// The compressed verifying key bytes (arkworks `serialize_compressed`).
pub fn verifying_key_bytes(vk: &VerifyingKey) -> Vec<u8> {
    let mut v = Vec::new();
    vk.serialize_compressed(&mut v).expect("serialize to vec");
    v
}

/// Inverse of [`verifying_key_bytes`] (validated).
pub fn verifying_key_from_bytes(bytes: &[u8]) -> Result<VerifyingKey> {
    let vk = VerifyingKey::deserialize_compressed(bytes)?;
    if vk.gamma_abc_g1.len() != NUM_PUBLIC_INPUTS + 1 {
        return Err(PopError::Invalid(format!(
            "verifying key has {} public inputs, expected {NUM_PUBLIC_INPUTS}",
            vk.gamma_abc_g1.len() - 1
        )));
    }
    Ok(vk)
}

/// The compressed proof bytes `A ‖ B ‖ C` (192 bytes).
pub fn proof_bytes(proof: &Proof) -> Vec<u8> {
    let mut v = Vec::new();
    proof.serialize_compressed(&mut v).expect("serialize to vec");
    v
}

/// Serialized sizes in bytes `(compressed, uncompressed)` of a proving key.
pub fn proving_key_sizes(pk: &ProvingKey) -> (usize, usize) {
    (pk.compressed_size(), pk.uncompressed_size())
}

// ---------------------------------------------------------------------------------------------
// Circuit size
// ---------------------------------------------------------------------------------------------

/// The size of the attestation circuit as Groth16 sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CircuitStats {
    pub num_constraints: usize,
    /// Including the constant `1`.
    pub num_instance_variables: usize,
    pub num_witness_variables: usize,
    /// `|D|` for `D::new(num_constraints + num_instance_variables)` (arkworks
    /// `LibsnarkReduction`), the FFT domain of the prover.
    pub qap_domain_size: usize,
    /// Whether the synthesized instance satisfies the constraints.
    pub satisfied: bool,
}

/// Synthesizes `circuit` as ark-groth16 does (`OptimizationGoal::Constraints`, finalized) and
/// reports its size.
pub fn circuit_stats(circuit: AttestCircuit) -> Result<CircuitStats> {
    let cs = ConstraintSystem::<Fq>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Prove { construct_matrices: true });
    circuit.generate_constraints(cs.clone())?;
    cs.finalize();
    let satisfied = cs.is_satisfied()?;
    let n = cs.num_constraints() + cs.num_instance_variables();
    let domain = GeneralEvaluationDomain::<Fq>::new(n).ok_or_else(|| PopError::Invalid("domain too large".into()))?;
    Ok(CircuitStats {
        num_constraints: cs.num_constraints(),
        num_instance_variables: cs.num_instance_variables(),
        num_witness_variables: cs.num_witness_variables(),
        qap_domain_size: domain.size(),
        satisfied,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::{G1Affine, G2Affine};
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::UniformRand;
    use rand::SeedableRng;

    /// A structurally valid verifying key with random points (no setup needed). Test-only seed.
    fn random_vk(seed: u8) -> VerifyingKey {
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([seed; 32]);
        let g1 = |rng: &mut rand_chacha::ChaCha8Rng| (G1Affine::generator() * ark_bls12_381::Fr::rand(rng)).into_affine();
        let g2 = |rng: &mut rand_chacha::ChaCha8Rng| (G2Affine::generator() * ark_bls12_381::Fr::rand(rng)).into_affine();
        VerifyingKey {
            alpha_g1: g1(&mut rng),
            beta_g2: g2(&mut rng),
            gamma_g2: g2(&mut rng),
            delta_g2: g2(&mut rng),
            gamma_abc_g1: (0..=NUM_PUBLIC_INPUTS).map(|_| g1(&mut rng)).collect(),
        }
    }

    #[test]
    fn circuit_id_definition_and_determinism() {
        let vk = random_vk(1);
        let id = circuit_id(&vk);
        assert_eq!(id, circuit_id(&vk.clone()), "deterministic");
        // recompute by hand from the arkworks compressed encodings
        let mut pre = Vec::new();
        vk.alpha_g1.serialize_compressed(&mut pre).unwrap();
        for p in [&vk.beta_g2, &vk.gamma_g2, &vk.delta_g2] {
            p.serialize_compressed(&mut pre).unwrap();
        }
        pre.extend_from_slice(&[0, 8]);
        for p in &vk.gamma_abc_g1 {
            p.serialize_compressed(&mut pre).unwrap();
        }
        assert_eq!(pre.len(), 48 + 3 * 96 + 2 + 9 * 48);
        assert_eq!(id, blake2b_256(&[&pre]));
        // every component matters
        let mut other = vk.clone();
        other.gamma_abc_g1[8] = random_vk(2).gamma_abc_g1[8];
        assert_ne!(circuit_id(&other), id);
        let mut other = vk.clone();
        other.delta_g2 = random_vk(3).delta_g2;
        assert_ne!(circuit_id(&other), id);
        assert_ne!(circuit_id(&random_vk(4)), id);
    }

    /// `x · x = y` with public `y`: a toy circuit whose keys are small, to compare the parallel
    /// proving-key reader with arkworks' reader.
    struct Square(ark_bls12_381::Fr);
    impl ConstraintSynthesizer<Fq> for Square {
        fn generate_constraints(self, cs: ark_relations::r1cs::ConstraintSystemRef<Fq>) -> ark_relations::r1cs::Result<()> {
            use ark_r1cs_std::prelude::*;
            let y = ark_r1cs_std::fields::fp::FpVar::new_input(cs.clone(), || Ok(self.0 * self.0))?;
            let x = ark_r1cs_std::fields::fp::FpVar::new_witness(cs.clone(), || Ok(self.0))?;
            for _ in 0..20 {
                (&x * &x).enforce_equal(&y)?;
            }
            Ok(())
        }
    }

    #[test]
    fn parallel_proving_key_reader_matches_arkworks() {
        // test-only fixed seed (toy circuit; the keys are thrown away)
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([9u8; 32]);
        let (pk, _vk) = Groth16::<Bls12_381>::circuit_specific_setup(Square(ark_bls12_381::Fr::from(3u64)), &mut rng).unwrap();
        let mut bytes = Vec::new();
        pk.serialize_compressed(&mut bytes).unwrap();
        let ours = proving_key_from_compressed_bytes(&bytes).unwrap();
        let theirs = ProvingKey::deserialize_with_mode(&bytes[..], Compress::Yes, Validate::No).unwrap();
        assert_eq!(ours, theirs);
        assert_eq!(ours, pk);
        assert!(proving_key_from_compressed_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(proving_key_from_compressed_bytes(&longer).is_err());
        // the key-file functions round-trip it, byte for byte
        let dir = std::env::temp_dir().join(format!("pop-core-toy-pk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("toy.pk");
        write_proving_key(&path, &pk).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(read_proving_key(&path).unwrap(), pk);
        assert_eq!(read_proving_key_sequential(&path).unwrap(), pk);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn vk_parts_and_bytes_roundtrip() {
        let vk = random_vk(5);
        let (a, b, g, d, ic) = vk_to_parts(&vk);
        let ic: Vec<Vec<u8>> = ic.iter().map(|p| p.to_vec()).collect();
        assert_eq!(vk_from_parts(&a, &b, &g, &d, &ic).unwrap(), vk);
        let bytes = verifying_key_bytes(&vk);
        assert_eq!(bytes.len(), 48 + 3 * 96 + 8 + 9 * 48, "arkworks prefixes the ic vector with a u64 length");
        assert_eq!(verifying_key_from_bytes(&bytes).unwrap(), vk);
        let mut short = vk.clone();
        short.gamma_abc_g1.pop();
        assert!(verifying_key_from_bytes(&verifying_key_bytes(&short)).is_err());
    }
}
