//! Credential proof (CIP-179 "Responder Identity and Deduplication" → "Credential proof").
//!
//! * **Mechanism A** (`required_signers`): a key credential `[0, keyhash]` is proven iff
//!   `keyhash` is in the transaction body's `required_signers` (the ledger then enforces the
//!   signature). A native-script credential `[1, script_hash]` is proven iff the script —
//!   witnessed by the transaction or resolved by hash through [`LedgerView::native_script`] —
//!   is satisfied by the `required_signers` (timelocks evaluated against the transaction's
//!   validity interval, as the ledger does). A Plutus-script credential has no mechanism-A path:
//!   no native script has its hash, so it is reported as unresolved.
//! * **Mechanism B** (governance-vote binding, linked surveys only): a `voting_procedures` entry
//!   whose voter credential (hash *and* key/script kind) equals the response credential, that
//!   votes on one of the survey's linked actions, and whose voter-tag role equals the claimed
//!   role. A binding proves on its own; an entry failing any check is "simply not a binding" and
//!   never invalidates (v5).
//!
//! The same mechanism A proves a definition's or a cancellation's `owner` (mechanism B applies
//! to responses only).

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::chain::{ChainTx, GovActionId, LedgerView};
use crate::model::{Credential, Hash28, Role};

/// How a credential was proven.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mechanism", rename_all = "snake_case")]
pub enum ProofMethod {
    /// Mechanism A, key credential in `required_signers`.
    RequiredSigner,
    /// Mechanism A, native script satisfied by `required_signers`.
    NativeScript {
        /// Whether the script came from the witness set (`true`) or from the ledger view.
        witnessed: bool,
    },
    /// Mechanism B, vote on a linked action.
    VoteBinding {
        /// The linked action voted on.
        action: GovActionId,
    },
}

impl fmt::Display for ProofMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProofMethod::RequiredSigner => write!(f, "A (required_signers)"),
            ProofMethod::NativeScript { witnessed: true } => {
                write!(f, "A (native script, witnessed)")
            }
            ProofMethod::NativeScript { witnessed: false } => {
                write!(f, "A (native script, resolved by hash)")
            }
            ProofMethod::VoteBinding { action } => write!(f, "B (vote on {action})"),
        }
    }
}

/// Why mechanism A (and B, if tried) did not prove a credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofFailure {
    /// Key credential absent from `required_signers`.
    KeyNotInRequiredSigners,
    /// The native script is not satisfied by `required_signers` and the validity interval.
    NativeScriptNotSatisfied,
    /// No native script with this hash is witnessed or resolvable (Plutus-script credentials
    /// always end here: they have no mechanism-A path).
    ScriptNotResolved,
    /// A native script with this hash is witnessed, but this crate cannot decode it (nesting
    /// beyond [`crate::cbor::MAX_DEPTH`], a resource limit of this implementation), so it is not
    /// evaluated ([`crate::chain::UndecodableNativeScript`]).
    NativeScriptUndecodable,
}

impl fmt::Display for ProofFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProofFailure::KeyNotInRequiredSigners => write!(f, "key hash not in required_signers"),
            ProofFailure::NativeScriptNotSatisfied => write!(f, "native script not satisfied by required_signers"),
            ProofFailure::ScriptNotResolved => write!(
                f,
                "script credential not resolvable as a native script (a Plutus-script credential has no mechanism-A path)"
            ),
            ProofFailure::NativeScriptUndecodable => write!(
                f,
                "native script witnessed but nested deeper than this implementation decodes ({} CBOR levels), so not evaluated",
                crate::cbor::MAX_DEPTH
            ),
        }
    }
}

/// Mechanism A for `credential` in `tx`.
pub fn mechanism_a(
    credential: &Credential,
    tx: &ChainTx,
    ledger: &dyn LedgerView,
) -> Result<ProofMethod, ProofFailure> {
    match credential {
        Credential::Key(h) => {
            if tx.required_signers.contains(h) {
                Ok(ProofMethod::RequiredSigner)
            } else {
                Err(ProofFailure::KeyNotInRequiredSigners)
            }
        }
        Credential::Script(h) => {
            let (script, witnessed) = match tx.native_scripts.iter().find(|w| &w.script_hash == h) {
                Some(w) => (w.script.clone(), true),
                None => match ledger.native_script(h) {
                    Some(s) => (s, false),
                    None if tx
                        .native_scripts_undecodable
                        .iter()
                        .any(|u| &u.script_hash == h) =>
                    {
                        return Err(ProofFailure::NativeScriptUndecodable)
                    }
                    None => return Err(ProofFailure::ScriptNotResolved),
                },
            };
            let signers: BTreeSet<Hash28> = tx.required_signers.iter().copied().collect();
            if script.evaluate(&signers, tx.validity_start, tx.validity_end) {
                Ok(ProofMethod::NativeScript { witnessed })
            } else {
                Err(ProofFailure::NativeScriptNotSatisfied)
            }
        }
    }
}

/// Mechanism B: the first linked action voted on by a qualifying `voting_procedures` entry.
pub fn vote_binding(
    role: Role,
    credential: &Credential,
    tx: &ChainTx,
    linked_actions: &[GovActionId],
) -> Option<GovActionId> {
    tx.votes
        .iter()
        .find(|v| {
            v.credential().as_ref() == Some(credential)
                && v.role() == Some(role)
                && linked_actions.contains(&v.gov_action_id)
        })
        .map(|v| v.gov_action_id)
}

/// Proves a response credential by mechanism B (if the survey has accepted linked actions) or
/// mechanism A.
pub fn prove_response_credential(
    role: Role,
    credential: &Credential,
    tx: &ChainTx,
    linked_actions: &[GovActionId],
    ledger: &dyn LedgerView,
) -> Result<ProofMethod, ProofFailure> {
    if let Some(action) = vote_binding(role, credential, tx, linked_actions) {
        return Ok(ProofMethod::VoteBinding { action });
    }
    mechanism_a(credential, tx, ledger)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{NativeScript, NativeScriptWitness, StaticLedger, Vote, VoteRecord};
    use crate::model::Hash;

    fn kh(b: u8) -> Hash28 {
        Hash([b; 28])
    }

    fn tx() -> ChainTx {
        ChainTx::new(Hash([0xaa; 32]), 100, 10, 0, 5)
    }

    #[test]
    fn mechanism_a_key() {
        let mut t = tx();
        let l = StaticLedger::default();
        assert_eq!(
            mechanism_a(&Credential::Key(kh(1)), &t, &l),
            Err(ProofFailure::KeyNotInRequiredSigners)
        );
        t.required_signers.push(kh(1));
        assert_eq!(
            mechanism_a(&Credential::Key(kh(1)), &t, &l),
            Ok(ProofMethod::RequiredSigner)
        );
    }

    #[test]
    fn mechanism_a_native_script() {
        let script = NativeScript::AtLeast {
            required: 2,
            scripts: vec![
                NativeScript::Sig { key_hash: kh(1) },
                NativeScript::Sig { key_hash: kh(2) },
                NativeScript::Sig { key_hash: kh(3) },
            ],
        };
        let cred = Credential::Script(script.hash());
        let mut t = tx();
        t.required_signers = vec![kh(1), kh(3)];
        // Not resolvable: neither witnessed nor known to the ledger view (also the Plutus case).
        assert_eq!(
            mechanism_a(&cred, &t, &StaticLedger::default()),
            Err(ProofFailure::ScriptNotResolved)
        );
        // Resolved by hash.
        let l = StaticLedger::default().with_native_script(script.clone());
        assert_eq!(
            mechanism_a(&cred, &t, &l),
            Ok(ProofMethod::NativeScript { witnessed: false })
        );
        // Witnessed.
        t.native_scripts.push(NativeScriptWitness {
            script_hash: script.hash(),
            script,
        });
        assert_eq!(
            mechanism_a(&cred, &t, &StaticLedger::default()),
            Ok(ProofMethod::NativeScript { witnessed: true })
        );
        // Not enough signers.
        t.required_signers = vec![kh(1)];
        assert_eq!(
            mechanism_a(&cred, &t, &StaticLedger::default()),
            Err(ProofFailure::NativeScriptNotSatisfied)
        );
    }

    /// A witnessed script nested beyond the decoder's limit is reported as such, not as
    /// unresolved (which would suggest a Plutus script).
    #[test]
    fn mechanism_a_undecodable_native_script() {
        // all[all[…all[sig 01…]…]], nested deeper than MAX_DEPTH.
        let depth = crate::cbor::MAX_DEPTH + 10;
        let cbor = hex::decode(format!(
            "{}8200581c{}",
            "820181".repeat(depth),
            "01".repeat(28)
        ))
        .unwrap();
        let hash = crate::chain::native_script_hash(&cbor);
        let mut t = tx();
        t.required_signers = vec![kh(1)];
        assert!(!t.add_native_script_cbor(hash, &cbor));
        assert_eq!(
            mechanism_a(&Credential::Script(hash), &t, &StaticLedger::default()),
            Err(ProofFailure::NativeScriptUndecodable)
        );
        // Within the limit the same shape decodes and is evaluated.
        let cbor = hex::decode(format!(
            "{}8200581c{}",
            "820181".repeat(100),
            "01".repeat(28)
        ))
        .unwrap();
        let hash = crate::chain::native_script_hash(&cbor);
        assert!(t.add_native_script_cbor(hash, &cbor));
        assert_eq!(
            mechanism_a(&Credential::Script(hash), &t, &StaticLedger::default()),
            Ok(ProofMethod::NativeScript { witnessed: true })
        );
    }

    #[test]
    fn mechanism_b_checks_credential_kind_action_and_role() {
        let action = GovActionId {
            tx_id: Hash([0xaa; 32]),
            index: 0,
        };
        let other = GovActionId {
            tx_id: Hash([0xbb; 32]),
            index: 0,
        };
        let drep = Credential::Key(kh(0x11));
        let mut t = tx();
        t.votes.push(VoteRecord {
            voter_tag: 2,
            credential_hash: kh(0x11),
            gov_action_id: action,
            vote: Vote::Yes,
        });
        let l = StaticLedger::default();
        assert_eq!(
            prove_response_credential(Role::DRep, &drep, &t, &[action], &l),
            Ok(ProofMethod::VoteBinding { action })
        );
        // Not linked: falls back to A, which fails (no required signers).
        assert_eq!(
            prove_response_credential(Role::DRep, &drep, &t, &[other], &l),
            Err(ProofFailure::KeyNotInRequiredSigners)
        );
        assert_eq!(
            prove_response_credential(Role::DRep, &drep, &t, &[], &l),
            Err(ProofFailure::KeyNotInRequiredSigners)
        );
        // Role mismatch: a DRep vote cannot prove an SPO claim.
        assert!(vote_binding(Role::Spo, &drep, &t, &[action]).is_none());
        // Kind mismatch: a script credential with the same hash is not the key voter.
        assert!(vote_binding(Role::DRep, &Credential::Script(kh(0x11)), &t, &[action]).is_none());
        // Keyholder and Stakeholder can never bind.
        assert!(vote_binding(Role::Keyholder, &drep, &t, &[action]).is_none());
        // A non-binding vote does not invalidate: A still proves.
        t.required_signers.push(kh(0x11));
        assert_eq!(
            prove_response_credential(Role::Spo, &drep, &t, &[action], &l),
            Ok(ProofMethod::RequiredSigner)
        );
    }
}
