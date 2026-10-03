//! Chain-data input model for the tally.
//!
//! A data source (pop-cli, from the Yaci Store API) fills one [`ChainTx`] per relevant
//! transaction: every transaction carrying label-17 metadata and every transaction carrying a
//! `pop_attest` withdrawal (SPEC §6.2). Ledger-state questions the tally cannot answer from
//! transactions (role membership, governance-action links, native scripts resolved by hash,
//! issuer-registry entries) go through the [`LedgerView`] trait; [`StaticLedger`] is an
//! in-memory implementation. The trusted `pop_attest` deployment of SPEC §8 is part of the
//! [`TallyConfig`] ([`AcceptedDeployment`]).
//!
//! Label-17 data enters as CBOR ([`ChainTx::set_metadata_17_cbor`], and the JSON form of
//! [`ChainTx`]), so that no on-chain value can make reading the input fail: a value this crate
//! cannot decode is kept raw and reported by the tally.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::cbor::{self, CborError};
use crate::hashing::blake2b_224;
use crate::metadatum::{MetaInt, Metadatum};
use crate::model::{Credential, Hash28, Hash32, IssuerRef, PersonhoodPolicy, Role, SurveyRef};
use crate::report::{DeploymentMismatch, EntryViolation};

/// Conway `gov_action_id = [transaction_id, gov_action_index : uint .size 2]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GovActionId {
    /// Transaction that proposed the action.
    pub tx_id: Hash32,
    /// Index of the proposal in that transaction.
    pub index: u16,
}

impl fmt::Display for GovActionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.tx_id, self.index)
    }
}

/// Conway `vote = 0 .. 2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Vote {
    /// 0.
    No,
    /// 1.
    Yes,
    /// 2.
    Abstain,
}

/// One `voting_procedures` entry of a transaction (Conway CDDL `voter` × `gov_action_id`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteRecord {
    /// Conway voter tag: 0 CC hot key, 1 CC hot script, 2 DRep key, 3 DRep script, 4 SPO key.
    pub voter_tag: u8,
    /// The voter's key or script hash.
    pub credential_hash: Hash28,
    /// The action voted on.
    pub gov_action_id: GovActionId,
    /// The vote.
    pub vote: Vote,
}

impl VoteRecord {
    /// CIP-179 "Conway voter tag to CIP-179 role mapping".
    pub fn role(&self) -> Option<Role> {
        match self.voter_tag {
            0 | 1 => Some(Role::Cc),
            2 | 3 => Some(Role::DRep),
            4 => Some(Role::Spo),
            _ => None,
        }
    }

    /// The voter credential (tags 0, 2, 4 are key credentials; 1, 3 script credentials).
    pub fn credential(&self) -> Option<Credential> {
        match self.voter_tag {
            0 | 2 | 4 => Some(Credential::Key(self.credential_hash)),
            1 | 3 => Some(Credential::Script(self.credential_hash)),
            _ => None,
        }
    }
}

/// One `Attestation` entry of a `pop_attest` withdraw redeemer (SPEC §6.2), as decoded by the
/// data source. The ledger already guarantees, for a transaction with `is_valid = true`, that the
/// Groth16 proof verified and that `voter_kh` signed (SPEC §8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationRecord {
    /// Script hash of the `pop_attest` instance whose reward account was withdrawn from.
    pub verifier_script_hash: Hash28,
    /// `Attestation.survey_tx_id`.
    pub survey_tx_id: Hash32,
    /// `Attestation.survey_index` (`< 65536`, range-checked on-chain).
    pub survey_index: u16,
    /// `registry_policy`, the policy of the issuer NFT. It is a parameter of the `pop_attest`
    /// script (SPEC §6.2), not a redeemer field, so the data source fills it from the known
    /// parameterisation of the script with hash `verifier_script_hash`: for the verifier of the
    /// [`AcceptedDeployment`] that is the deployment's `registry_policy` `R`. The tally matches
    /// `(issuer_policy, issuer_asset)` against key 9's issuers, which all have policy id `R`
    /// once the deployment check has passed (SPEC §8: `(R, e.issuer)` is listed), so a record
    /// that claims another policy is ignored rather than trusted.
    pub issuer_policy: Hash28,
    /// `Attestation.issuer`, the issuer NFT asset name.
    pub issuer_asset: Hash32,
    /// `Attestation.voter`, the attested key hash `kh`.
    pub voter_kh: Hash28,
    /// `Attestation.nullifier` as `BE32` (SPEC §2.3); canonical values are `< q`.
    pub nullifier: Hash32,
    /// `Attestation.today` (day number).
    pub today: u32,
    /// Position of the entry in the redeemer list.
    pub entry_index: u32,
}

impl AttestationRecord {
    /// The survey this attestation is for.
    pub fn survey(&self) -> SurveyRef {
        SurveyRef {
            tx_id: self.survey_tx_id,
            index: self.survey_index,
        }
    }

    /// The issuer this attestation names.
    pub fn issuer(&self) -> IssuerRef {
        IssuerRef {
            registry_policy: self.issuer_policy,
            asset_name: self.issuer_asset,
        }
    }
}

/// The trusted `pop_attest` deployment a tally accepts (SPEC §8, "Accepted deployment").
///
/// SPEC §8 configures a tally with `(VK, pop_attest template, R)`: a Groth16 verifying key from
/// a setup the operator trusts, the published `pop_attest` script before parameter application,
/// and `R`, the hash of the published `issuer_registry` script. This crate holds no scripts and
/// does no cryptography, so the operator supplies the three hashes derived from them, and the
/// tally compares hashes:
///
/// * `verifier_script_hash`: the script hash of the template applied to `(R, VK)`, in that
///   order (what `onchain/scripts/apply_params.sh` computes);
/// * `circuit_id`: `circuit_id(VK)` (SPEC §2.3);
/// * `registry_policy`: `R`.
///
/// A survey's key 9 is applied only if its `script_hash` and `circuit_id` equal the first two
/// and every `issuer_ref` has policy id `R` ([`AcceptedDeployment::mismatches`]). Without a
/// configured deployment the personhood rule never runs (fail closed). Reports disclose the
/// triple; how it was established is for the operator to state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedDeployment {
    /// Script hash of `pop_attest` applied to `(registry_policy, VK)` (SPEC §6.2).
    pub verifier_script_hash: Hash28,
    /// `circuit_id` of the trusted verifying key `VK` (SPEC §2.3).
    pub circuit_id: Hash32,
    /// `R`: policy id (= script hash) of the published `issuer_registry` (SPEC §6.1).
    pub registry_policy: Hash28,
}

impl AcceptedDeployment {
    /// How `policy` differs from this deployment (SPEC §8): in order, a different
    /// `script_hash`, a different `circuit_id`, and one entry per `issuer_ref` (in policy
    /// order) whose registry policy id is not `registry_policy`. Empty iff the policy names this
    /// deployment.
    pub fn mismatches(&self, policy: &PersonhoodPolicy) -> Vec<DeploymentMismatch> {
        let mut out = Vec::new();
        if policy.script_hash != self.verifier_script_hash {
            out.push(DeploymentMismatch::VerifierScriptHash {
                expected: self.verifier_script_hash,
                found: policy.script_hash,
            });
        }
        if policy.circuit_id != self.circuit_id {
            out.push(DeploymentMismatch::CircuitId {
                expected: self.circuit_id,
                found: policy.circuit_id,
            });
        }
        for issuer in &policy.issuers {
            if issuer.registry_policy != self.registry_policy {
                out.push(DeploymentMismatch::RegistryPolicy {
                    expected: self.registry_policy,
                    issuer: *issuer,
                });
            }
        }
        out
    }

    /// Does `policy` name this deployment?
    pub fn accepts(&self, policy: &PersonhoodPolicy) -> bool {
        self.mismatches(policy).is_empty()
    }
}

/// What the data source established about one issuer-registry entry (SPEC §6.1) that a key-9
/// `issuer_ref` names, for SPEC §8 rule 5: the issuer's authorization of the entry, and whether
/// the entry's datum satisfies the `Register` rules of SPEC §6.1.
///
/// **Authorization** (reported only). The registry lets anyone register an entry for any issuer
/// key, and does not bind the entry's `admin` to that key. The issuer therefore authorizes the
/// entries it controls by publishing, in the datum's `info` field, its zkbk Schnorr signature
/// (64 bytes, `s LE32 ‖ e`) under `ipk` on `T_AUTH ‖ asset_name ‖ admin` (SPEC §3.1). Checking
/// that signature needs Jubjub arithmetic, which this crate does not have, so the data source
/// checks it and reports the result here. The entry's key fields and `admin` never change (SPEC
/// §6.1), so a signature valid in any datum of the entry stays valid; a closed entry can be
/// judged from its last datum. Attestations under an unauthorized or unchecked entry still
/// count, because the registry enforces `prf_base = H(ipk)` at registration, so such an entry
/// yields the same nullifiers as an authorized entry for the same key (SPEC §6.1); the report
/// carries a warning instead.
///
/// **Datum check** (decides). Every datum of the reference registry satisfies the `Register`
/// rules of SPEC §6.1 (`Update` keeps the checked fields). An entry known to violate one, by
/// the data source's [`IssuerEntryStatus::datum_check`] or because its `ipk_x` is 0, is
/// therefore not from the reference registry, and the deployment is not accepted
/// ([`IssuerEntryStatus::violation`]; SPEC §8 rule 5): personhood is not applicable to the
/// survey and nothing is counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerEntryStatus {
    /// Policy id of the entry's NFT (the registry script hash).
    pub registry_policy: Hash28,
    /// Asset name of the entry's NFT.
    pub asset_name: Hash32,
    /// `Some(true)`: `info` holds a valid authorization signature by `ipk` (SPEC §3.1).
    /// `Some(false)`: checked, and it does not (no signature, a malformed one, or one that
    /// fails). `None`: not checked.
    ///
    /// Validity must include that `ipk` is a point of the prime-order subgroup other than the
    /// identity (SPEC §3.1): under a key of small order Schnorr signatures can be made without a
    /// secret key (under the identity `R = [s]·G` whatever `e` is, so any `s` with
    /// `e = H(…, R, …)` verifies).
    pub authorized: Option<bool>,
    /// `BE32(ipk_x)` of the entry's `IssuerDatum` (SPEC §2.3, §6.1), the issuer key the entry
    /// carries.
    pub ipk_x: Hash32,
    /// The data source's check of the entry's datum against the `Register` rules of SPEC §6.1
    /// (SPEC §8 rule 5). `None`: not checked (statuses written before SPEC v1.2 have none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datum_check: Option<EntryDatumCheck>,
}

impl IssuerEntryStatus {
    /// The entry, as a key-9 `issuer_ref`.
    pub fn issuer(&self) -> IssuerRef {
        IssuerRef {
            registry_policy: self.registry_policy,
            asset_name: self.asset_name,
        }
    }

    /// The SPEC §6.1 rule this status shows the entry to violate (SPEC §8 rule 5): the data
    /// source's [`IssuerEntryStatus::datum_check`] if it reports a violation, otherwise
    /// [`EntryViolation::IpkXZero`] when `ipk_x` is 0 (which needs no Jubjub arithmetic: on the
    /// curve, `x = 0` is the identity or `(0, −1)`, both of small order), otherwise `None`.
    pub fn violation(&self) -> Option<EntryViolation> {
        match self.datum_check.and_then(EntryDatumCheck::violation) {
            Some(v) => Some(v),
            None if self.ipk_x == crate::model::Hash([0; 32]) => Some(EntryViolation::IpkXZero),
            None => None,
        }
    }
}

/// A data source's check of a registry entry's datum against the `Register` rules of SPEC
/// v1.2 §6.1 (SPEC §8 rule 5): [`EntryDatumCheck::Passes`], or the first rule the datum
/// violates in the order the script checks them. The rules need Jubjub arithmetic, which this
/// crate does not have, so the data source evaluates them (pop-cli with pop-core:
/// `pop_core::registry::register_datum_violation`).
///
/// The small-order rule is no prime-order check: keys outside the prime-order subgroup that are
/// not of small order, such as the twin `(x, −y)` of an honest key or an honest key plus a point
/// of order 4 or 8, satisfy SPEC §6.1 and must be reported as passing (SPEC §6.1 explains why
/// they are harmless).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryDatumCheck {
    /// The datum satisfies every rule: integers in `[0, q)` and a 28-byte `admin`, `ipk` a point
    /// of Jubjub that is not of small order, `prf_base = H(ipk)`.
    Passes,
    /// An integer of the datum is outside `[0, q)`, or `admin` is not 28 bytes.
    OutOfRange,
    /// `(ipk_x, ipk_y)` is not a point of Jubjub.
    IpkOffCurve,
    /// `ipk` is of small order: `ipk_x = 0`, `ipk_y = 0` or `ipk_x² + ipk_y² ≡ 0 (mod q)`, which
    /// for a curve point means `[8]·ipk = O`.
    IpkSmallOrder,
    /// `(prf_base_x, prf_base_y) ≠ H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk_x))`.
    PrfBaseNotHIpk,
}

impl EntryDatumCheck {
    /// The violated rule, `None` for [`EntryDatumCheck::Passes`].
    pub fn violation(self) -> Option<EntryViolation> {
        match self {
            EntryDatumCheck::Passes => None,
            EntryDatumCheck::OutOfRange => Some(EntryViolation::OutOfRange),
            EntryDatumCheck::IpkOffCurve => Some(EntryViolation::IpkOffCurve),
            EntryDatumCheck::IpkSmallOrder => Some(EntryViolation::IpkSmallOrder),
            EntryDatumCheck::PrfBaseNotHIpk => Some(EntryViolation::PrfBaseNotHIpk),
        }
    }
}

/// BLS12-381 scalar field order `q` (SPEC preamble), big-endian.
pub const BLS12_381_FR_MODULUS_BE: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// Is a `BE32` field element canonical (`< q`, SPEC §2.3)?
pub fn is_canonical_field_element(be: &Hash32) -> bool {
    be.0 < BLS12_381_FR_MODULUS_BE
}

/// A Cardano native (timelock) script, `native_script` of the Conway CDDL. `serde` uses the
/// cardano-cli JSON form (`{"type": "sig", "keyHash": …}`, `"all"`, `"any"`, `"atLeast"`,
/// `"after"`, `"before"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum NativeScript {
    /// `[0, addr_keyhash]`.
    Sig {
        /// Required signer.
        #[serde(rename = "keyHash")]
        key_hash: Hash28,
    },
    /// `[1, [* native_script]]`.
    All {
        /// Sub-scripts.
        scripts: Vec<NativeScript>,
    },
    /// `[2, [* native_script]]`.
    Any {
        /// Sub-scripts.
        scripts: Vec<NativeScript>,
    },
    /// `[3, n, [* native_script]]`.
    AtLeast {
        /// `n` (int64).
        required: i64,
        /// Sub-scripts.
        scripts: Vec<NativeScript>,
    },
    /// `[4, slot]` (`script_invalid_before`): valid from `slot` on.
    After {
        /// Slot.
        slot: u64,
    },
    /// `[5, slot]` (`script_invalid_hereafter`): valid before `slot`.
    Before {
        /// Slot.
        slot: u64,
    },
}

impl NativeScript {
    /// Decodes `native_script` CBOR (the script body, without the `[0, …]` script-language
    /// envelope).
    pub fn from_cbor(bytes: &[u8]) -> Result<NativeScript, String> {
        let m = Metadatum::from_cbor(bytes).map_err(|e| e.to_string())?;
        Self::from_metadatum(&m)
    }

    fn from_metadatum(m: &Metadatum) -> Result<NativeScript, String> {
        let xs = m.as_list().ok_or("native script must be an array")?;
        let tag = xs
            .first()
            .and_then(Metadatum::as_u64)
            .ok_or("native script tag")?;
        let scripts = |v: Option<&Metadatum>| -> Result<Vec<NativeScript>, String> {
            v.and_then(Metadatum::as_list)
                .ok_or_else(|| "expected a list of native scripts".to_string())?
                .iter()
                .map(Self::from_metadatum)
                .collect()
        };
        let slot = |v: Option<&Metadatum>| {
            v.and_then(Metadatum::as_u64)
                .ok_or_else(|| "expected a slot".to_string())
        };
        let expect_len = |n: usize| {
            if xs.len() == n {
                Ok(())
            } else {
                Err(format!("native script tag {tag}: expected {n} elements"))
            }
        };
        match tag {
            0 => {
                expect_len(2)?;
                let h = xs[1]
                    .as_bytes()
                    .and_then(Hash28::from_slice)
                    .ok_or("expected a 28-byte key hash")?;
                Ok(NativeScript::Sig { key_hash: h })
            }
            1 => expect_len(2).and_then(|_| {
                Ok(NativeScript::All {
                    scripts: scripts(xs.get(1))?,
                })
            }),
            2 => expect_len(2).and_then(|_| {
                Ok(NativeScript::Any {
                    scripts: scripts(xs.get(1))?,
                })
            }),
            3 => {
                expect_len(3)?;
                let n = xs[1]
                    .as_int()
                    .and_then(MetaInt::as_i64)
                    .ok_or("expected an int64 threshold")?;
                Ok(NativeScript::AtLeast {
                    required: n,
                    scripts: scripts(xs.get(2))?,
                })
            }
            4 => expect_len(2).and_then(|_| {
                Ok(NativeScript::After {
                    slot: slot(xs.get(1))?,
                })
            }),
            5 => expect_len(2).and_then(|_| {
                Ok(NativeScript::Before {
                    slot: slot(xs.get(1))?,
                })
            }),
            t => Err(format!("unknown native script tag {t}")),
        }
    }

    fn to_metadatum(&self) -> Metadatum {
        let list = |scripts: &[NativeScript]| {
            Metadatum::List(scripts.iter().map(NativeScript::to_metadatum).collect())
        };
        match self {
            NativeScript::Sig { key_hash } => Metadatum::List(vec![
                Metadatum::uint(0),
                Metadatum::bytes(key_hash.0.to_vec()),
            ]),
            NativeScript::All { scripts } => {
                Metadatum::List(vec![Metadatum::uint(1), list(scripts)])
            }
            NativeScript::Any { scripts } => {
                Metadatum::List(vec![Metadatum::uint(2), list(scripts)])
            }
            NativeScript::AtLeast { required, scripts } => Metadatum::List(vec![
                Metadatum::uint(3),
                Metadatum::int(*required),
                list(scripts),
            ]),
            NativeScript::After { slot } => {
                Metadatum::List(vec![Metadatum::uint(4), Metadatum::uint(*slot)])
            }
            NativeScript::Before { slot } => {
                Metadatum::List(vec![Metadatum::uint(5), Metadatum::uint(*slot)])
            }
        }
    }

    /// Deterministic CBOR of the script body.
    pub fn to_cbor(&self) -> Vec<u8> {
        self.to_metadatum().to_cbor()
    }

    /// Script hash of the deterministic encoding: BLAKE2b-224 of `0x00 ‖ cbor` (language tag 0 =
    /// native). A script published with a non-deterministic encoding has a different hash; use
    /// [`native_script_hash`] on its original bytes in that case.
    pub fn hash(&self) -> Hash28 {
        native_script_hash(&self.to_cbor())
    }

    /// Evaluation with `signers` as the set of witnessing keys and the transaction validity
    /// interval `[validity_start, validity_end)`: `After s` holds iff the transaction has a lower
    /// bound `≥ s`; `Before s` iff it has an upper bound `≤ s`.
    ///
    /// Provenance: the half-open interval semantics are from the Conway CDDL comments on
    /// `script_invalid_before` / `script_invalid_hereafter`; the rule that a missing bound fails
    /// the clause is the Allegra ledger's `evalTimelock` as recalled, not re-checked against the
    /// ledger source. The reference implementation (Tessera `cip-179`) instead treats timelock
    /// clauses as satisfied, so the two can differ when a data source omits the bounds.
    pub fn evaluate(
        &self,
        signers: &BTreeSet<Hash28>,
        validity_start: Option<u64>,
        validity_end: Option<u64>,
    ) -> bool {
        match self {
            NativeScript::Sig { key_hash } => signers.contains(key_hash),
            NativeScript::All { scripts } => scripts
                .iter()
                .all(|s| s.evaluate(signers, validity_start, validity_end)),
            NativeScript::Any { scripts } => scripts
                .iter()
                .any(|s| s.evaluate(signers, validity_start, validity_end)),
            NativeScript::AtLeast { required, scripts } => {
                let ok = scripts
                    .iter()
                    .filter(|s| s.evaluate(signers, validity_start, validity_end))
                    .count();
                (ok as i128) >= (*required as i128)
            }
            NativeScript::After { slot } => validity_start.is_some_and(|start| *slot <= start),
            NativeScript::Before { slot } => validity_end.is_some_and(|end| end <= *slot),
        }
    }
}

/// BLAKE2b-224 of `0x00 ‖ script_cbor`: the hash of a native script from its original bytes.
pub fn native_script_hash(script_cbor: &[u8]) -> Hash28 {
    let mut pre = Vec::with_capacity(script_cbor.len() + 1);
    pre.push(0u8);
    pre.extend_from_slice(script_cbor);
    crate::model::Hash(blake2b_224(&pre))
}

/// A native script witnessed by a transaction, with its hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeScriptWitness {
    /// Script hash.
    pub script_hash: Hash28,
    /// Script.
    pub script: NativeScript,
}

/// A witnessed native script that this crate cannot decode: nesting beyond [`cbor::MAX_DEPTH`]
/// (the ledger accepts any depth a transaction can hold). It is not evaluated: mechanism A for
/// its hash fails with [`crate::proof::ProofFailure::NativeScriptUndecodable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndecodableNativeScript {
    /// Script hash, as supplied.
    pub script_hash: Hash28,
    /// The script's CBOR (`native_script`), as supplied.
    pub cbor: Vec<u8>,
    /// Why it does not decode.
    pub error: String,
}

/// A label-17 value that is present on chain but that this crate cannot decode.
///
/// The ledger rejects every malformed metadatum, so for chain data this means nesting beyond
/// [`cbor::MAX_DEPTH`], a resource limit of this crate (the metadata CDDL has no depth bound).
/// Keeping the bytes lets the tally report the transaction instead of failing, and lets the
/// JSON form of [`ChainTx`] round-trip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndecodableMetadatum {
    /// The CBOR of the label-17 value, as supplied.
    pub cbor: Vec<u8>,
    /// Why it does not decode.
    pub error: CborError,
}

/// One transaction as the tally sees it.
///
/// **JSON form** (`serde`): an object with the field names below, except for the two
/// `…_undecodable` fields, which have no key of their own:
///
/// * `metadata_17` holds the lowercase hex of the label-17 value's CBOR (or `null`), whichever
///   of `metadata_17` and `metadata_17_undecodable` is set;
/// * `native_scripts` is a list of `{"script_hash": hex, "script": hex CBOR}` holding both
///   `native_scripts` and `native_scripts_undecodable`.
///
/// Chain data that can nest is never written as nested JSON: `serde_json` stops at 128 nested
/// JSON levels by default (about 60 levels of metadata in the detailed schema, or of native
/// scripts in the cardano-cli form), and anyone can reach that depth on chain, with an otherwise
/// valid response (a custom answer or an unrecognized key, which decoders ignore) or a native
/// script their own transaction witnesses, so one such transaction would make a whole JSON array
/// of transactions unreadable. Reading the hex goes through [`ChainTx::set_metadata_17_cbor`] and
/// [`ChainTx::add_native_script_cbor`], so CBOR that does not decode is kept as undecodable
/// rather than failing the read. Invalid hex is an error: it cannot come from the chain, only
/// from a faulty data source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ChainTxJson", into = "ChainTxJson")]
pub struct ChainTx {
    /// Transaction id.
    pub tx_hash: Hash32,
    /// Slot of the containing block.
    pub slot: u64,
    /// Height of the containing block.
    pub block_height: u64,
    /// Position of the transaction inside its block.
    pub tx_index: u32,
    /// Epoch of the containing block.
    pub epoch: u64,
    /// `is_valid` (Yaci Store: `invalid = false`). Transactions with `false` are ignored
    /// entirely (SPEC §8.1); their metadata is in the block but has no effect.
    pub valid: bool,
    /// The label-17 metadatum, if any.
    pub metadata_17: Option<Metadatum>,
    /// A label-17 value that does not decode; consulted only when `metadata_17` is `None`.
    /// [`ChainTx::set_metadata_17_cbor`] sets exactly one of the two.
    pub metadata_17_undecodable: Option<UndecodableMetadatum>,
    /// Body field 14 `required_signers`.
    pub required_signers: Vec<Hash28>,
    /// Body field 19 `voting_procedures`, flattened.
    pub votes: Vec<VoteRecord>,
    /// Entries of the `pop_attest` withdraw redeemer(s), if any.
    pub attestations: Vec<AttestationRecord>,
    /// Native scripts in the witness set (for mechanism A on script credentials).
    pub native_scripts: Vec<NativeScriptWitness>,
    /// Witnessed native scripts that do not decode ([`UndecodableNativeScript`]).
    pub native_scripts_undecodable: Vec<UndecodableNativeScript>,
    /// Validity interval lower bound (`invalid_before`), for native-script timelocks.
    pub validity_start: Option<u64>,
    /// Validity interval upper bound (`invalid_hereafter`), for native-script timelocks.
    pub validity_end: Option<u64>,
}

impl ChainTx {
    /// A transaction at the given position with everything else empty (`valid = true`).
    pub fn new(
        tx_hash: Hash32,
        slot: u64,
        block_height: u64,
        tx_index: u32,
        epoch: u64,
    ) -> ChainTx {
        ChainTx {
            tx_hash,
            slot,
            block_height,
            tx_index,
            epoch,
            valid: true,
            metadata_17: None,
            metadata_17_undecodable: None,
            required_signers: vec![],
            votes: vec![],
            attestations: vec![],
            native_scripts: vec![],
            native_scripts_undecodable: vec![],
            validity_start: None,
            validity_end: None,
        }
    }

    /// Adds a witnessed native script from its CBOR (`native_script`, without the language
    /// tag) and its hash, as a data source reads them from the witness set: to `native_scripts`
    /// when [`NativeScript::from_cbor`] decodes it, to `native_scripts_undecodable` otherwise.
    /// The hash is taken as given (it is the hash of the original bytes; see
    /// [`native_script_hash`]). Returns whether it decoded.
    pub fn add_native_script_cbor(&mut self, script_hash: Hash28, cbor: &[u8]) -> bool {
        match NativeScript::from_cbor(cbor) {
            Ok(script) => {
                self.native_scripts.push(NativeScriptWitness {
                    script_hash,
                    script,
                });
                true
            }
            Err(error) => {
                self.native_scripts_undecodable
                    .push(UndecodableNativeScript {
                        script_hash,
                        cbor: cbor.to_vec(),
                        error,
                    });
                false
            }
        }
    }

    /// Chain order key `(slot, tx_index)`.
    pub fn position(&self) -> (u64, u32) {
        (self.slot, self.tx_index)
    }

    /// Sets the label-17 value from its CBOR: for example the per-label CBOR an indexer returns,
    /// or the slice [`crate::metadatum::metadata_label_cbor`] locates in a whole metadata map.
    /// The value is decoded into `metadata_17` when [`cbor::decode`] accepts it and is kept raw
    /// in `metadata_17_undecodable` otherwise; the other field is cleared. Returns whether it
    /// decoded.
    pub fn set_metadata_17_cbor(&mut self, cbor: &[u8]) -> bool {
        match cbor::decode(cbor) {
            Ok(m) => {
                self.metadata_17 = Some(m);
                self.metadata_17_undecodable = None;
                true
            }
            Err(error) => {
                self.metadata_17 = None;
                self.metadata_17_undecodable = Some(UndecodableMetadatum {
                    cbor: cbor.to_vec(),
                    error,
                });
                false
            }
        }
    }
}

/// The JSON form of [`ChainTx`] (see its documentation).
#[derive(Serialize, Deserialize)]
struct ChainTxJson {
    tx_hash: Hash32,
    slot: u64,
    block_height: u64,
    tx_index: u32,
    epoch: u64,
    valid: bool,
    /// Hex CBOR of the label-17 value.
    #[serde(default)]
    metadata_17: Option<String>,
    #[serde(default)]
    required_signers: Vec<Hash28>,
    #[serde(default)]
    votes: Vec<VoteRecord>,
    #[serde(default)]
    attestations: Vec<AttestationRecord>,
    #[serde(default)]
    native_scripts: Vec<NativeScriptJson>,
    #[serde(default)]
    validity_start: Option<u64>,
    #[serde(default)]
    validity_end: Option<u64>,
}

/// A native-script witness in the JSON form of [`ChainTx`].
#[derive(Serialize, Deserialize)]
struct NativeScriptJson {
    script_hash: Hash28,
    /// Hex CBOR of the `native_script`.
    script: String,
}

impl TryFrom<ChainTxJson> for ChainTx {
    type Error = String;

    fn try_from(j: ChainTxJson) -> Result<ChainTx, String> {
        let mut t = ChainTx::new(j.tx_hash, j.slot, j.block_height, j.tx_index, j.epoch);
        t.valid = j.valid;
        if let Some(h) = j.metadata_17 {
            let bytes = hex::decode(h.trim()).map_err(|e| {
                format!(
                    "transaction {}: metadata_17 must be the hex CBOR of the label-17 value: {e}",
                    j.tx_hash
                )
            })?;
            t.set_metadata_17_cbor(&bytes);
        }
        for w in j.native_scripts {
            let bytes = hex::decode(w.script.trim()).map_err(|e| {
                format!(
                    "transaction {}: a native script must be hex CBOR: {e}",
                    j.tx_hash
                )
            })?;
            t.add_native_script_cbor(w.script_hash, &bytes);
        }
        t.required_signers = j.required_signers;
        t.votes = j.votes;
        t.attestations = j.attestations;
        t.validity_start = j.validity_start;
        t.validity_end = j.validity_end;
        Ok(t)
    }
}

impl From<ChainTx> for ChainTxJson {
    fn from(t: ChainTx) -> ChainTxJson {
        let metadata_17 = match (&t.metadata_17, &t.metadata_17_undecodable) {
            (Some(m), _) => Some(hex::encode(cbor::encode_in_order(m))),
            (None, Some(u)) => Some(hex::encode(&u.cbor)),
            (None, None) => None,
        };
        let native_scripts = t
            .native_scripts
            .iter()
            .map(|w| NativeScriptJson {
                script_hash: w.script_hash,
                script: hex::encode(w.script.to_cbor()),
            })
            .chain(
                t.native_scripts_undecodable
                    .iter()
                    .map(|u| NativeScriptJson {
                        script_hash: u.script_hash,
                        script: hex::encode(&u.cbor),
                    }),
            )
            .collect();
        ChainTxJson {
            tx_hash: t.tx_hash,
            slot: t.slot,
            block_height: t.block_height,
            tx_index: t.tx_index,
            epoch: t.epoch,
            valid: t.valid,
            metadata_17,
            required_signers: t.required_signers,
            votes: t.votes,
            attestations: t.attestations,
            native_scripts,
            validity_start: t.validity_start,
            validity_end: t.validity_end,
        }
    }
}

/// Answer of a role-membership query.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Membership {
    /// The credential holds the role.
    Member,
    /// The credential does not hold the role.
    NotMember,
    /// The view cannot tell (treated as not validated: "tools MUST NOT trust unvalidated role
    /// claims").
    Unknown,
}

/// A governance action that links a survey through its CIP-108 anchor (`body.cip179`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedAction {
    /// The linking action (`linked_action_id`).
    pub action_id: GovActionId,
    /// The action's expiry epoch: proposal epoch + `govActionLifetime` (the ledger's
    /// `gasExpiresAfter`; db-sync/Koios `expiration` is one higher). CIP-179: the survey's
    /// `end_epoch` MUST equal it.
    pub expiry_epoch: u64,
}

/// Ledger state the tally needs beyond transactions.
pub trait LedgerView {
    /// Does `credential` hold `role` at the end of `epoch`? Asked for roles DRep, SPO, CC and
    /// Stakeholder (CIP-179 "Role validation"); Keyholder needs no ledger state. The tally asks
    /// at the response's epoch (validation phase 1) and at the snapshot epoch (phase 2).
    fn role_membership(&self, role: Role, credential: &Credential, epoch: u64) -> Membership;

    /// Governance actions whose anchor links `survey` (already resolved off-chain by the data
    /// source; the tally checks the epoch alignment).
    fn linked_actions(&self, survey: &SurveyRef) -> Vec<LinkedAction> {
        let _ = survey;
        Vec::new()
    }

    /// A native script resolved by hash through chain indexing (CIP-179 mechanism A for
    /// native-script credentials), when the transaction does not witness it.
    fn native_script(&self, script_hash: &Hash28) -> Option<NativeScript> {
        let _ = script_hash;
        None
    }

    /// What the data source established about the registry entry `issuer` (SPEC §8 rule 5;
    /// see [`IssuerEntryStatus`]). Asked for every entry listed by a key 9 that names the
    /// accepted deployment; `None`, the default, is reported as "unknown". A status naming another
    /// entry than `issuer` is disregarded. A status showing a violation of SPEC §6.1
    /// ([`IssuerEntryStatus::violation`]) makes the deployment unaccepted; otherwise the answer
    /// is only reported, so a data source need not find the entry at tally time (it may have
    /// been closed since).
    fn issuer_entry(&self, issuer: &IssuerRef) -> Option<IssuerEntryStatus> {
        let _ = issuer;
        None
    }
}

/// Membership of `credential` in `role` during epochs `from_epoch ..= until_epoch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleMembership {
    /// Role.
    pub role: Role,
    /// Credential.
    pub credential: Credential,
    /// First epoch of membership.
    pub from_epoch: u64,
    /// Last epoch of membership (inclusive); `None` = still a member.
    pub until_epoch: Option<u64>,
}

/// An in-memory [`LedgerView`].
///
/// Membership is answered from `memberships`; for roles listed in `complete_roles` an absent
/// credential is [`Membership::NotMember`], otherwise [`Membership::Unknown`]. Issuer-entry
/// statuses are answered from `issuer_entries` (the first one naming the entry).
///
/// Its `serde` form writes native scripts in the nested cardano-cli JSON form, which
/// `serde_json` cannot read back beyond about 60 script levels; it is meant for fixtures and
/// trusted data. A data source resolving scripts from the chain should implement [`LedgerView`]
/// directly (see the JSON form of [`ChainTx`] for the hazard).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticLedger {
    /// Membership intervals.
    #[serde(default)]
    pub memberships: Vec<RoleMembership>,
    /// Roles for which `memberships` is complete.
    #[serde(default)]
    pub complete_roles: Vec<Role>,
    /// Survey links.
    #[serde(default)]
    pub links: Vec<(SurveyRef, LinkedAction)>,
    /// Native scripts by hash.
    #[serde(default)]
    pub native_scripts: Vec<NativeScriptWitness>,
    /// Issuer-registry entry statuses.
    #[serde(default)]
    pub issuer_entries: Vec<IssuerEntryStatus>,
}

impl StaticLedger {
    /// Adds a membership interval.
    pub fn with_member(
        mut self,
        role: Role,
        credential: Credential,
        from_epoch: u64,
        until_epoch: Option<u64>,
    ) -> Self {
        self.memberships.push(RoleMembership {
            role,
            credential,
            from_epoch,
            until_epoch,
        });
        self
    }

    /// Declares the membership data of `role` complete.
    pub fn complete(mut self, role: Role) -> Self {
        self.complete_roles.push(role);
        self
    }

    /// Adds a survey link.
    pub fn with_link(mut self, survey: SurveyRef, action: LinkedAction) -> Self {
        self.links.push((survey, action));
        self
    }

    /// Adds a native script.
    pub fn with_native_script(mut self, script: NativeScript) -> Self {
        self.native_scripts.push(NativeScriptWitness {
            script_hash: script.hash(),
            script,
        });
        self
    }

    /// Adds an issuer-registry entry status.
    pub fn with_issuer_entry(mut self, status: IssuerEntryStatus) -> Self {
        self.issuer_entries.push(status);
        self
    }
}

impl LedgerView for StaticLedger {
    fn role_membership(&self, role: Role, credential: &Credential, epoch: u64) -> Membership {
        let member = self.memberships.iter().any(|m| {
            m.role == role
                && &m.credential == credential
                && m.from_epoch <= epoch
                && m.until_epoch.is_none_or(|u| epoch <= u)
        });
        if member {
            Membership::Member
        } else if self.complete_roles.contains(&role) {
            Membership::NotMember
        } else {
            Membership::Unknown
        }
    }

    fn linked_actions(&self, survey: &SurveyRef) -> Vec<LinkedAction> {
        self.links
            .iter()
            .filter(|(s, _)| s == survey)
            .map(|(_, a)| *a)
            .collect()
    }

    fn native_script(&self, script_hash: &Hash28) -> Option<NativeScript> {
        self.native_scripts
            .iter()
            .find(|w| &w.script_hash == script_hash)
            .map(|w| w.script.clone())
    }

    fn issuer_entry(&self, issuer: &IssuerRef) -> Option<IssuerEntryStatus> {
        self.issuer_entries
            .iter()
            .find(|s| &s.issuer() == issuer)
            .copied()
    }
}

/// Tally parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TallyConfig {
    /// Current (tip) epoch. The tally is final once it exceeds the survey's `end_epoch`; until
    /// then role re-verification (phase 2) uses the current epoch and the report is provisional.
    /// `None`: unknown, the tally is reported as provisional and phase 2 uses `end_epoch`.
    pub current_epoch: Option<u64>,
    /// Free-form label shown in reports (e.g. "Yaci DevKit devnet").
    pub label: Option<String>,
    /// Caller-supplied generation time, copied into reports (the tally itself reads no clock,
    /// so equal inputs give byte-identical reports).
    pub generated_at: Option<String>,
    /// The trusted `pop_attest` deployment (SPEC §8). `None` fails closed: the personhood rule
    /// does not run, and a survey with key 9 reports "personhood not applicable: no accepted
    /// deployment configured". The CIP-179 tally does not depend on it.
    #[serde(default)]
    pub accepted_deployment: Option<AcceptedDeployment>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Hash;

    fn kh(b: u8) -> Hash28 {
        Hash([b; 28])
    }

    #[test]
    fn native_script_cbor_json_and_hash() {
        let s = NativeScript::All {
            scripts: vec![
                NativeScript::Sig { key_hash: kh(1) },
                NativeScript::AtLeast {
                    required: 1,
                    scripts: vec![
                        NativeScript::Sig { key_hash: kh(2) },
                        NativeScript::Sig { key_hash: kh(3) },
                    ],
                },
                NativeScript::After { slot: 100 },
            ],
        };
        let cbor = s.to_cbor();
        assert_eq!(NativeScript::from_cbor(&cbor).unwrap(), s);
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["type"], "all");
        assert_eq!(json["scripts"][0]["type"], "sig");
        assert_eq!(json["scripts"][0]["keyHash"], "01".repeat(28));
        assert_eq!(json["scripts"][1]["type"], "atLeast");
        assert_eq!(
            json["scripts"][2],
            serde_json::json!({"type": "after", "slot": 100})
        );
        assert_eq!(serde_json::from_value::<NativeScript>(json).unwrap(), s);
        assert_eq!(s.hash(), native_script_hash(&cbor));
        assert!(NativeScript::from_cbor(&hex::decode("8206").unwrap()).is_err());
    }

    /// Hash of the native script `[0, 0x00..00]` (sig with an all-zero key hash), recomputed
    /// independently in Python: blake2b(b'\x00' + bytes.fromhex('8200581c' + '00'*28), digest_size=28).
    #[test]
    fn native_script_hash_known_answer() {
        let s = NativeScript::Sig { key_hash: kh(0) };
        assert_eq!(
            hex::encode(s.to_cbor()),
            format!("8200581c{}", "00".repeat(28))
        );
        assert_eq!(
            s.hash().to_hex(),
            "9dcfe5a661b6bc3af0999d06416d95842ba7c693dc0e246f5e0a5e33"
        );
    }

    #[test]
    fn native_script_evaluation() {
        let signers: BTreeSet<Hash28> = [kh(1), kh(2)].into_iter().collect();
        let sig = |b| NativeScript::Sig { key_hash: kh(b) };
        assert!(sig(1).evaluate(&signers, None, None));
        assert!(!sig(3).evaluate(&signers, None, None));
        assert!(NativeScript::AtLeast {
            required: 2,
            scripts: vec![sig(1), sig(2), sig(3)]
        }
        .evaluate(&signers, None, None));
        assert!(!NativeScript::AtLeast {
            required: 3,
            scripts: vec![sig(1), sig(2), sig(3)]
        }
        .evaluate(&signers, None, None));
        assert!(NativeScript::Any {
            scripts: vec![sig(3), sig(2)]
        }
        .evaluate(&signers, None, None));
        assert!(!NativeScript::Any { scripts: vec![] }.evaluate(&signers, None, None));
        assert!(NativeScript::All { scripts: vec![] }.evaluate(&signers, None, None));
        // Timelocks follow the ledger: they need the corresponding validity bound.
        let after = NativeScript::After { slot: 100 };
        assert!(!after.evaluate(&signers, None, None));
        assert!(!after.evaluate(&signers, Some(99), None));
        assert!(after.evaluate(&signers, Some(100), None));
        let before = NativeScript::Before { slot: 200 };
        assert!(!before.evaluate(&signers, None, None));
        assert!(before.evaluate(&signers, None, Some(200)));
        assert!(!before.evaluate(&signers, None, Some(201)));
    }

    #[test]
    fn voter_tags() {
        let v = |t| VoteRecord {
            voter_tag: t,
            credential_hash: kh(9),
            gov_action_id: GovActionId {
                tx_id: Hash([1; 32]),
                index: 0,
            },
            vote: Vote::Yes,
        };
        assert_eq!(v(0).role(), Some(Role::Cc));
        assert_eq!(v(1).credential(), Some(Credential::Script(kh(9))));
        assert_eq!(v(2).role(), Some(Role::DRep));
        assert_eq!(v(3).role(), Some(Role::DRep));
        assert_eq!(v(4).role(), Some(Role::Spo));
        assert_eq!(v(4).credential(), Some(Credential::Key(kh(9))));
        assert_eq!(v(5).role(), None);
    }

    #[test]
    fn field_element_canonicity() {
        let q = Hash(BLS12_381_FR_MODULUS_BE);
        assert!(!is_canonical_field_element(&q));
        let mut below = BLS12_381_FR_MODULUS_BE;
        below[31] = 0;
        assert!(is_canonical_field_element(&Hash(below)));
        assert!(is_canonical_field_element(&Hash([0; 32])));
        assert!(!is_canonical_field_element(&Hash([0xff; 32])));
    }

    #[test]
    fn static_ledger() {
        let drep = Credential::Key(kh(7));
        let l = StaticLedger::default()
            .with_member(Role::DRep, drep, 5, Some(9))
            .complete(Role::DRep);
        assert_eq!(
            l.role_membership(Role::DRep, &drep, 4),
            Membership::NotMember
        );
        assert_eq!(l.role_membership(Role::DRep, &drep, 5), Membership::Member);
        assert_eq!(l.role_membership(Role::DRep, &drep, 9), Membership::Member);
        assert_eq!(
            l.role_membership(Role::DRep, &drep, 10),
            Membership::NotMember
        );
        assert_eq!(l.role_membership(Role::Spo, &drep, 6), Membership::Unknown);

        // Issuer entries are looked up by (registry policy, asset name).
        let entry = |asset: u8, authorized| IssuerEntryStatus {
            registry_policy: kh(0x70),
            asset_name: Hash([asset; 32]),
            authorized,
            ipk_x: Hash([asset; 32]),
            datum_check: (asset == 1).then_some(EntryDatumCheck::Passes),
        };
        let l = l
            .with_issuer_entry(entry(1, Some(true)))
            .with_issuer_entry(entry(2, None));
        assert_eq!(
            l.issuer_entry(&entry(2, None).issuer()),
            Some(entry(2, None))
        );
        assert_eq!(l.issuer_entry(&entry(3, None).issuer()), None);
        let other_policy = IssuerRef {
            registry_policy: kh(0x71),
            asset_name: Hash([1; 32]),
        };
        assert_eq!(l.issuer_entry(&other_policy), None);
        let json = serde_json::to_string(&l).unwrap();
        assert_eq!(serde_json::from_str::<StaticLedger>(&json).unwrap(), l);
        assert!(json.contains(r#""datum_check":"passes""#));
        // Older fixtures without the field still read.
        let old: StaticLedger = serde_json::from_str(r#"{"memberships": []}"#).unwrap();
        assert!(old.issuer_entries.is_empty());
        // A status written before SPEC v1.2 (no datum_check) reads as unchecked.
        let v11: IssuerEntryStatus = serde_json::from_value(serde_json::json!({
            "registry_policy": "70".repeat(28), "asset_name": "02".repeat(32),
            "authorized": null, "ipk_x": "02".repeat(32)
        }))
        .unwrap();
        assert_eq!(v11, entry(2, None));
    }

    /// SPEC §8 rule 5: the violation a status shows is the data source's verdict, or else
    /// `ipk_x = 0`, which needs no Jubjub arithmetic.
    #[test]
    fn issuer_entry_violation() {
        let status = |datum_check, x: u8| IssuerEntryStatus {
            registry_policy: kh(0x70),
            asset_name: Hash([1; 32]),
            authorized: None,
            ipk_x: Hash([x; 32]),
            datum_check,
        };
        use EntryDatumCheck as C;
        use EntryViolation as V;
        for (check, expected) in [
            (None, None),
            (Some(C::Passes), None),
            (Some(C::OutOfRange), Some(V::OutOfRange)),
            (Some(C::IpkOffCurve), Some(V::IpkOffCurve)),
            (Some(C::IpkSmallOrder), Some(V::IpkSmallOrder)),
            (Some(C::PrfBaseNotHIpk), Some(V::PrfBaseNotHIpk)),
        ] {
            assert_eq!(status(check, 7).violation(), expected, "{check:?}");
        }
        // ipk_x = 0: a violation whatever the data source says, unless it names another one
        for check in [None, Some(C::Passes)] {
            assert_eq!(status(check, 0).violation(), Some(V::IpkXZero));
        }
        assert_eq!(
            status(Some(C::IpkSmallOrder), 0).violation(),
            Some(V::IpkSmallOrder)
        );
        // serde: snake_case names
        assert_eq!(
            serde_json::to_value(C::PrfBaseNotHIpk).unwrap(),
            serde_json::json!("prf_base_not_h_ipk")
        );
        assert_eq!(
            serde_json::to_value(V::IpkXZero).unwrap(),
            serde_json::json!("ipk_x_zero")
        );
    }

    /// SPEC §8 "Accepted deployment": the three hashes, each mismatch reported, in order.
    #[test]
    fn accepted_deployment_mismatches() {
        let issuer = |policy: u8, asset: u8| IssuerRef {
            registry_policy: kh(policy),
            asset_name: Hash([asset; 32]),
        };
        let dep = AcceptedDeployment {
            verifier_script_hash: kh(0x50),
            circuit_id: Hash([0xc1; 32]),
            registry_policy: kh(0x70),
        };
        let policy = PersonhoodPolicy {
            script_hash: kh(0x50),
            circuit_id: Hash([0xc1; 32]),
            issuers: vec![issuer(0x70, 1), issuer(0x70, 2)],
            sybil_model: 0,
        };
        assert!(dep.accepts(&policy) && dep.mismatches(&policy).is_empty());
        let bad = PersonhoodPolicy {
            script_hash: kh(0x51),
            circuit_id: Hash([0xc2; 32]),
            issuers: vec![issuer(0x70, 1), issuer(0x71, 2), issuer(0x72, 3)],
            sybil_model: 0,
        };
        assert!(!dep.accepts(&bad));
        assert_eq!(
            dep.mismatches(&bad),
            vec![
                DeploymentMismatch::VerifierScriptHash {
                    expected: kh(0x50),
                    found: kh(0x51)
                },
                DeploymentMismatch::CircuitId {
                    expected: Hash([0xc1; 32]),
                    found: Hash([0xc2; 32])
                },
                DeploymentMismatch::RegistryPolicy {
                    expected: kh(0x70),
                    issuer: issuer(0x71, 2)
                },
                DeploymentMismatch::RegistryPolicy {
                    expected: kh(0x70),
                    issuer: issuer(0x72, 3)
                },
            ]
        );
        let json = serde_json::to_value(dep).unwrap();
        assert_eq!(json["registry_policy"], "70".repeat(28));
        assert_eq!(
            serde_json::from_value::<AcceptedDeployment>(json).unwrap(),
            dep
        );
    }

    /// The JSON form of the tally input: every field round-trips, and a minimal object (no
    /// metadata, signers, votes, attestations, scripts or validity bounds) uses the defaults.
    #[test]
    fn chain_tx_json() {
        let mut t = ChainTx::new(Hash([0xaa; 32]), 120, 7, 2, 3);
        t.metadata_17 = Some(Metadatum::List(vec![
            Metadatum::uint(2),
            Metadatum::List(vec![]),
        ]));
        t.required_signers = vec![kh(1)];
        t.votes = vec![VoteRecord {
            voter_tag: 2,
            credential_hash: kh(1),
            gov_action_id: GovActionId {
                tx_id: Hash([0xbb; 32]),
                index: 1,
            },
            vote: Vote::Abstain,
        }];
        t.attestations = vec![AttestationRecord {
            verifier_script_hash: kh(0x50),
            survey_tx_id: Hash([0xcc; 32]),
            survey_index: 0,
            issuer_policy: kh(0x70),
            issuer_asset: Hash([0x01; 32]),
            voter_kh: kh(1),
            nullifier: Hash([0x02; 32]),
            today: 20_000,
            entry_index: 0,
        }];
        t.native_scripts = vec![NativeScriptWitness {
            script_hash: kh(9),
            script: NativeScript::Before { slot: 99 },
        }];
        t.validity_start = Some(100);
        t.validity_end = Some(200);
        let json = serde_json::to_value(&t).unwrap();
        // Label 17 travels as hex CBOR: [2, []] = 82 02 80.
        assert_eq!(json["metadata_17"], "820280");
        assert!(json.get("metadata_17_undecodable").is_none());
        assert_eq!(json["votes"][0]["vote"], "abstain");
        assert_eq!(json["attestations"][0]["nullifier"], "02".repeat(32));
        // Native scripts travel as hex CBOR too: [5, 99] = 82 05 18 63.
        assert_eq!(
            json["native_scripts"][0],
            serde_json::json!({"script_hash": "09".repeat(28), "script": "82051863"})
        );
        assert_eq!(serde_json::from_value::<ChainTx>(json).unwrap(), t);
        let minimal = serde_json::json!({
            "tx_hash": "aa".repeat(32), "slot": 120, "block_height": 7, "tx_index": 2, "epoch": 3, "valid": false
        });
        let m: ChainTx = serde_json::from_value(minimal).unwrap();
        assert!(
            !m.valid
                && m.metadata_17.is_none()
                && m.metadata_17_undecodable.is_none()
                && m.attestations.is_empty()
                && m.validity_end.is_none()
        );
    }

    /// The hex form keeps map entries in wire order, so a non-canonical map round-trips exactly.
    #[test]
    fn chain_tx_json_keeps_wire_order() {
        let unsorted = Metadatum::Map(vec![
            (Metadatum::uint(7), Metadatum::uint(0)),
            (Metadatum::uint(0), Metadatum::uint(1)),
        ]);
        let mut t = ChainTx::new(Hash([0xaa; 32]), 1, 1, 0, 1);
        t.metadata_17 = Some(Metadatum::List(vec![
            Metadatum::uint(1),
            Metadatum::List(vec![unsorted]),
        ]));
        let json = serde_json::to_value(&t).unwrap();
        assert_eq!(json["metadata_17"], "820181a207000001");
        assert_eq!(serde_json::from_value::<ChainTx>(json).unwrap(), t);
    }

    /// Label-17 CBOR that does not decode (here: nesting beyond MAX_DEPTH, which the ledger
    /// accepts) is kept raw instead of failing the read, and is written back unchanged.
    #[test]
    fn chain_tx_json_tolerates_undecodable_label17() {
        let deep = format!("{}00", "81".repeat(cbor::MAX_DEPTH + 88));
        let json = serde_json::json!({
            "tx_hash": "aa".repeat(32), "slot": 1, "block_height": 1, "tx_index": 0, "epoch": 1,
            "valid": true, "metadata_17": deep
        });
        let t: ChainTx = serde_json::from_value(json.clone()).unwrap();
        assert!(t.metadata_17.is_none());
        let u = t.metadata_17_undecodable.as_ref().unwrap();
        assert_eq!(u.error.kind, cbor::CborErrorKind::DepthExceeded);
        assert_eq!(hex::encode(&u.cbor), deep);
        let back = serde_json::to_value(&t).unwrap();
        assert_eq!(back["metadata_17"], json["metadata_17"]);
        assert_eq!(serde_json::from_value::<ChainTx>(back).unwrap(), t);

        // Invalid hex is a data-source bug and an error, naming the transaction.
        let mut bad = json.clone();
        bad["metadata_17"] = serde_json::json!("zz");
        let err = serde_json::from_value::<ChainTx>(bad)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("metadata_17") && err.contains(&"aa".repeat(32)),
            "{err}"
        );

        // A witnessed native script nested beyond the limit is kept raw as well.
        let deep_script = format!("{}8200581c{}", "820181".repeat(300), "01".repeat(28));
        let mut with_script = json.clone();
        with_script["native_scripts"] =
            serde_json::json!([{"script_hash": "05".repeat(28), "script": deep_script}]);
        let t: ChainTx = serde_json::from_value(with_script).unwrap();
        assert!(t.native_scripts.is_empty());
        let u = &t.native_scripts_undecodable[0];
        assert_eq!(
            (u.script_hash, hex::encode(&u.cbor)),
            (Hash([5; 28]), deep_script)
        );
        assert!(u.error.contains("nesting deeper than"), "{}", u.error);
        let back = serde_json::to_value(&t).unwrap();
        assert_eq!(serde_json::from_value::<ChainTx>(back).unwrap(), t);

        // The setter keeps exactly one of the two fields.
        let mut t = ChainTx::new(Hash([0xbb; 32]), 1, 1, 0, 1);
        assert!(!t.set_metadata_17_cbor(&hex::decode(&deep).unwrap()));
        assert!(t.metadata_17.is_none() && t.metadata_17_undecodable.is_some());
        assert!(t.set_metadata_17_cbor(&[0x80]));
        assert_eq!(t.metadata_17, Some(Metadatum::List(vec![])));
        assert!(t.metadata_17_undecodable.is_none());
    }
}
