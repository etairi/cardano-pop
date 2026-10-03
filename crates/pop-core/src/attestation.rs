//! High-level attestation API: the holder creates an [`Attestation`] (the `pop_attest` redeemer
//! entry of SPEC §6.2) for `(survey_ref, kh, today)`; anyone verifies it natively against the
//! issuer's registry datum ([`verify_attestation`], the off-chain mirror of `pop_attest`'s checks
//! 2, 5 and 6; checks 1, 3 and 4 need the transaction and are the ledger's job).

use crate::circuit::{build_witness, AttestPublic};
use crate::consts::KEY_HASH_LEN;
use crate::credential::Credential;
use crate::encoding::{fq_from_biguint, fq_to_biguint};
use crate::groth16::{prove, verify_prepared, PreparedVerifyingKey, ProvingKey};
use crate::h2c::verify_hint;
use crate::issuance::HolderSecrets;
use crate::plutus::{Attestation, IssuerDatum};
use crate::statement::{ctx_bytes, h_ctx_with_hint, statement, SurveyRef};
use crate::{Fq, PopError, Result};
use rand::{CryptoRng, RngCore};

/// What the holder attests to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttestationRequest {
    pub survey: SurveyRef,
    /// `kh`: the fresh per-survey payment key hash (CIP-179 Keyholder credential `[0, kh]`).
    pub voter: [u8; KEY_HASH_LEN],
    /// Day number of the vote transaction's validity interval.
    pub today: u32,
    /// The registry NFT asset name of the credential's issuer.
    pub issuer_asset_name: [u8; 32],
}

/// Creates the attestation: builds the witness (checking eligibility natively), proves, computes
/// the `H(ctx)` hint, and assembles the redeemer entry. `rng` must be `OsRng` in production (it
/// provides the holder signature nonce and the Groth16 zero-knowledge randomness).
pub fn create_attestation<R: RngCore + CryptoRng>(
    pk: &ProvingKey,
    credential: &Credential,
    holder: &HolderSecrets,
    request: &AttestationRequest,
    rng: &mut R,
) -> Result<(Attestation, AttestPublic)> {
    let (circuit, public) = build_witness(credential, holder, &request.survey, &request.voter, request.today, rng)?;
    let (h, hint) = h_ctx_with_hint(&request.survey)?;
    debug_assert_eq!(h, circuit.ctx_base);
    let proof = prove(pk, circuit, rng)?;
    let mut att = Attestation {
        survey_tx_id: request.survey.tx_id,
        survey_index: request.survey.index as u64,
        issuer: request.issuer_asset_name,
        voter: request.voter,
        today: request.today as u64,
        nullifier: fq_to_biguint(&public.nullifier),
        h2c: hint,
        proof_a: [0; 48],
        proof_b: [0; 96],
        proof_c: [0; 48],
    };
    att.set_proof(&proof);
    Ok((att, public))
}

/// The public inputs of SPEC §5.2 as `pop_attest` derives them: `ipk.x` and `H(ipk)` from the
/// issuer datum, `statement` from `(survey_ref, voter)`, `nullifier` and `today` from the
/// redeemer (range-checked), `H(ctx)` from the hint (verified). Errors exactly where the
/// on-chain script fails (also for an `att` decoded from Plutus Data: the decoder reduces `skips`
/// modulo `q`, which does not change the verdict; see `FromPlutusData for H2CHint` in
/// [`crate::plutus`]).
pub fn public_inputs_from_chain(att: &Attestation, datum: &IssuerDatum) -> Result<Vec<Fq>> {
    att.validate()?;
    datum.validate()?;
    let survey = SurveyRef::new(att.survey_tx_id, att.survey_index)?;
    let (hx, hy) =
        verify_hint(&ctx_bytes(&survey), &att.h2c).ok_or_else(|| PopError::Verification("H(ctx) hint does not verify".into()))?;
    Ok(vec![
        fq_from_biguint(&datum.ipk_x)?,
        statement(&survey, &att.voter),
        fq_from_biguint(&att.nullifier)?,
        fq_from_biguint(&datum.prf_base_x)?,
        fq_from_biguint(&datum.prf_base_y)?,
        fq_from_biguint(&hx)?,
        fq_from_biguint(&hy)?,
        Fq::from(att.today),
    ])
}

/// Native verification of an attestation against the issuer datum (range checks, the `H(ctx)`
/// hint, the Groth16 proof), exactly as `pop_attest` checks it. The caller is responsible for
/// matching `att.issuer` to the datum's registry NFT and for the transaction-level checks
/// (signature by `voter`, validity interval within `today`).
///
/// **Like `pop_attest`, this takes the datum as given.** It accepts proofs against a datum whose
/// `prf_base` is not `H(ipk)`, and such a datum would let one credential produce several valid
/// attestations with different nullifiers in the same survey (test
/// `slow_copycat_registry_entry_is_refused_at_registration`). On-chain, the registry refuses such
/// datums at `Register` (SPEC §6.1, since v1.1), and since v1.2 also an `ipk` of small order, under
/// which anyone could forge credentials; so a datum read from an entry of the accepted registry is
/// sound. For a datum from anywhere else, run [`IssuerDatum::issuer_public`] first (it is cheap
/// defence in depth either way).
pub fn verify_attestation(pvk: &PreparedVerifyingKey, att: &Attestation, datum: &IssuerDatum) -> Result<()> {
    let inputs = public_inputs_from_chain(att, datum)?;
    if !verify_prepared(pvk, &inputs, &att.proof()?)? {
        return Err(PopError::Verification("Groth16 proof does not verify".into()));
    }
    Ok(())
}
