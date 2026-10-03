//! Reading Ogmios (v6/v7 JSON schema) transactions: what the tally takes from chain-sync.
//!
//! Which source is reliable for what is established in `devnet/VERIFIED.md`: Ogmios gives the
//! block order, validity (`spends == "collaterals"` marks a phase-2-invalid transaction),
//! `requiredExtraSignatories`, withdrawals, redeemers, votes, proposals, certificates and outputs;
//! its metadata rendering is lossy (byte strings dropped), so label-17 bytes come from Yaci
//! Store and are checked against the auxiliary-data hash Ogmios reports
//! ([`aux_data_hash_of_metadata`]).
//!
//! Withdrawal redeemers point into the withdrawals map by index, in the ledger's order of
//! reward accounts ([`reward_account_order_key`]); [`withdraw_redeemers`] resolves them.

use anyhow::{anyhow, bail, Context, Result};
use cip179::{GovActionId, Hash28, Hash32, Vote, VoteRecord};
use serde_json::Value;

/// The transaction id.
pub fn tx_id(tx: &Value) -> Result<Hash32> {
    let id = tx.get("id").and_then(Value::as_str).ok_or_else(|| anyhow!("Ogmios transaction without id"))?;
    Hash32::from_hex(id).map_err(|e| anyhow!("transaction id {id}: {e}"))
}

/// `is_valid` from Ogmios v6/v7 `spends`: `"inputs"` for a valid transaction, `"collaterals"`
/// for a phase-2-invalid one. Anything else (a missing field, or another schema such as Ogmios
/// v5's `inputSource`) is an error, never "valid": the attestations of a transaction whose
/// scripts failed must not count (SPEC §8 rule 1).
pub fn is_valid(tx: &Value) -> Result<bool> {
    match tx.get("spends").and_then(Value::as_str) {
        Some("inputs") => Ok(true),
        Some("collaterals") => Ok(false),
        other => bail!("cannot tell whether the transaction is valid: \"spends\" is {other:?}, expected \"inputs\" or \"collaterals\""),
    }
}

/// `requiredExtraSignatories` (body field 14).
pub fn required_signers(tx: &Value) -> Result<Vec<Hash28>> {
    match tx.get("requiredExtraSignatories") {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(xs)) => xs
            .iter()
            .map(|x| x.as_str().ok_or_else(|| anyhow!("signer is not a string")).and_then(|s| Hash28::from_hex(s).map_err(|e| anyhow!(e))))
            .collect(),
        Some(other) => bail!("requiredExtraSignatories: unexpected {other}"),
    }
}

/// The metadata labels present (Ogmios renders values lossily; only the labels are used).
pub fn metadata_labels(tx: &Value) -> Vec<u64> {
    tx.get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object)
        .map(|m| m.keys().filter_map(|k| k.parse().ok()).collect())
        .unwrap_or_default()
}

/// The auxiliary-data hash Ogmios reports (`metadata.hash`).
pub fn metadata_hash(tx: &Value) -> Option<[u8; 32]> {
    let h = tx.get("metadata")?.get("hash")?.as_str()?;
    hex::decode(h).ok()?.try_into().ok()
}

/// The auxiliary-data hash of Conway auxiliary data that holds exactly the metadata map
/// `metadata_cbor` (the CBOR of `{label: value, …}`), as cardano-cli writes it:
/// `259({0: metadata})`. Comparing it with [`metadata_hash`] shows that an indexer's metadata
/// bytes are the transaction's own.
pub fn aux_data_hash_of_metadata(metadata_cbor: &[u8]) -> [u8; 32] {
    let mut aux = vec![0xd9, 0x01, 0x03, 0xa1, 0x00];
    aux.extend_from_slice(metadata_cbor);
    pop_core::encoding::blake2b_256(&[&aux])
}

/// The auxiliary-data hashes of the three shapes that hold exactly the metadata map
/// `metadata_cbor` and nothing else: Alonzo and later `259({0: m})` (cardano-cli), Shelley `m`,
/// and Allegra/Mary `[m, []]`.
pub fn aux_data_hashes_of_metadata(metadata_cbor: &[u8]) -> [[u8; 32]; 3] {
    let mut allegra = vec![0x82];
    allegra.extend_from_slice(metadata_cbor);
    allegra.push(0x80);
    [
        aux_data_hash_of_metadata(metadata_cbor),
        pop_core::encoding::blake2b_256(&[metadata_cbor]),
        pop_core::encoding::blake2b_256(&[&allegra]),
    ]
}

/// A CBOR head (major type `major`, argument `n`), shortest form.
fn cbor_head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => vec![m | 25, (n >> 8) as u8, n as u8],
        0x1_0000..=0xffff_ffff => {
            let mut h = vec![m | 26];
            h.extend_from_slice(&(n as u32).to_be_bytes());
            h
        }
        _ => {
            let mut h = vec![m | 27];
            h.extend_from_slice(&n.to_be_bytes());
            h
        }
    }
}

/// The metadata map of a transaction from an indexer's per-label entries `(label, bytes)`, each
/// either the label's value or a metadata map that holds the label (Yaci Store returns the whole
/// `{17: …}` map for a one-label transaction): `{l₁: v₁, …}` with ascending labels and a
/// definite length, the encoding of cardano-api's `TxMetadata` map. A label given twice is an
/// error.
pub fn metadata_map_cbor(entries: &[(u64, Vec<u8>)]) -> Result<Vec<u8>> {
    let mut values: Vec<(u64, &[u8])> = Vec::with_capacity(entries.len());
    for (label, bytes) in entries {
        let value = match cip179::metadata_label_cbor(bytes, *label) {
            Ok(Some(v)) => v,
            _ => bytes.as_slice(),
        };
        values.push((*label, value));
    }
    values.sort_by_key(|(l, _)| *l);
    if values.windows(2).any(|w| w[0].0 == w[1].0) {
        bail!("metadata label listed twice");
    }
    let mut m = cbor_head(5, values.len() as u64);
    for (label, value) in values {
        m.extend(cbor_head(0, label));
        m.extend_from_slice(value);
    }
    Ok(m)
}

/// Whether an indexer's per-label metadata `entries` are exactly a transaction's own: one of
/// the shapes of [`aux_data_hashes_of_metadata`] holding [`metadata_map_cbor`] hashes to the
/// auxiliary-data hash the transaction's body commits to (`aux_hash`, from Ogmios). `false` for
/// auxiliary data that also holds scripts, or bytes that differ from the transaction's.
pub fn metadata_matches_aux_hash(entries: &[(u64, Vec<u8>)], aux_hash: &[u8; 32]) -> bool {
    metadata_map_cbor(entries).is_ok_and(|m| aux_data_hashes_of_metadata(&m).contains(aux_hash))
}

/// Validity interval `(invalidBefore, invalidAfter)` = (`invalid_before`, `invalid_hereafter`).
pub fn validity(tx: &Value) -> (Option<u64>, Option<u64>) {
    let v = tx.get("validityInterval");
    (v.and_then(|v| v.get("invalidBefore")).and_then(Value::as_u64), v.and_then(|v| v.get("invalidAfter")).and_then(Value::as_u64))
}

/// Lovelace of an Ogmios value (`{"ada": {"lovelace": n}, …}`).
pub fn lovelace(value: &Value) -> u64 {
    value.get("ada").and_then(|a| a.get("lovelace")).and_then(Value::as_u64).unwrap_or(0)
}

/// Withdrawals: (reward account bech32, lovelace).
pub fn withdrawals(tx: &Value) -> Vec<(String, u64)> {
    tx.get("withdrawals").and_then(Value::as_object).map(|m| m.iter().map(|(k, v)| (k.clone(), lovelace(v))).collect()).unwrap_or_default()
}

/// A redeemer: purpose, index and the Plutus data CBOR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redeemer {
    /// `spend`, `mint`, `publish`, `withdraw`, `vote` or `propose`.
    pub purpose: String,
    /// Index into the purpose's sorted collection.
    pub index: u64,
    /// The redeemer's Plutus data, CBOR.
    pub data: Vec<u8>,
}

/// Redeemers, from the v6 list form (`[{"validator": {"purpose", "index"}, "redeemer": hex}]`) or
/// the v5 map form (`{"withdrawal:0": {"redeemer": hex}}`).
pub fn redeemers(tx: &Value) -> Result<Vec<Redeemer>> {
    let data = |v: &Value| -> Result<Vec<u8>> {
        let h = v.as_str().ok_or_else(|| anyhow!("redeemer data is not a hex string"))?;
        hex::decode(h).context("redeemer data is not hex")
    };
    match tx.get("redeemers") {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(xs)) => xs
            .iter()
            .map(|r| {
                let v = r.get("validator").ok_or_else(|| anyhow!("redeemer without validator"))?;
                Ok(Redeemer {
                    purpose: v.get("purpose").and_then(Value::as_str).ok_or_else(|| anyhow!("redeemer without purpose"))?.to_string(),
                    index: v.get("index").and_then(Value::as_u64).ok_or_else(|| anyhow!("redeemer without index"))?,
                    data: data(r.get("redeemer").ok_or_else(|| anyhow!("redeemer without data"))?)?,
                })
            })
            .collect(),
        Some(Value::Object(m)) => m
            .iter()
            .map(|(k, r)| {
                let (purpose, index) = k.split_once(':').ok_or_else(|| anyhow!("redeemer key {k}"))?;
                let purpose = if purpose == "withdrawal" { "withdraw" } else { purpose };
                Ok(Redeemer {
                    purpose: purpose.into(),
                    index: index.parse().context("redeemer index")?,
                    data: data(r.get("redeemer").unwrap_or(r))?,
                })
            })
            .collect(),
        Some(other) => bail!("redeemers: unexpected {other}"),
    }
}

/// The 29 bytes of a bech32 reward account (`stake…`): header, credential hash.
pub fn reward_account_bytes(bech: &str) -> Result<Vec<u8>> {
    let (hrp, data) = bech32::decode(bech).map_err(|e| anyhow!("reward account {bech}: {e}"))?;
    if !hrp.as_str().starts_with("stake") || data.len() != 29 || data[0] & 0xe0 != 0xe0 {
        bail!("{bech} is not a reward account");
    }
    Ok(data)
}

/// The ledger's order of reward accounts in the withdrawals map (`RewardAccount` = network,
/// then credential; `Credential` lists `ScriptHashObj` before `KeyHashObj`; hashes by bytes).
/// Checked against cardano-ledger master (2026-09): `AccountAddress {aaNetworkId, aaId}` and
/// `Credential = ScriptHashObj | KeyHashObj` derive `Ord`, `Network = Testnet | Mainnet`, and a
/// withdraw redeemer's index is the position in `Map.keys` of the withdrawals map
/// (`getWithdrawingScriptsNeeded`, `Indexable k (Map k v)`); the devnet's node embeds an earlier
/// ledger release. Header bits 7–4 are `1110` (key) / `1111` (script), bits 3–0 the network id.
pub fn reward_account_order_key(raw: &[u8]) -> (u8, u8, Vec<u8>) {
    let header = raw.first().copied().unwrap_or(0);
    let is_key = if header & 0x10 == 0 { 1 } else { 0 };
    (header & 0x0f, is_key, raw.get(1..).unwrap_or_default().to_vec())
}

/// Script hash of a script reward account, `None` for a key account.
pub fn script_of_reward_account(raw: &[u8]) -> Option<Hash28> {
    (raw.len() == 29 && raw[0] & 0xf0 == 0xf0).then(|| Hash28::from_slice(&raw[1..]).expect("28 bytes"))
}

/// The withdraw-purpose redeemers with the reward account (bytes) each one belongs to.
pub fn withdraw_redeemers(tx: &Value) -> Result<Vec<(Vec<u8>, Redeemer)>> {
    let mut accounts: Vec<Vec<u8>> = withdrawals(tx).iter().map(|(b, _)| reward_account_bytes(b)).collect::<Result<_>>()?;
    accounts.sort_by_key(|a| reward_account_order_key(a));
    redeemers(tx)?
        .into_iter()
        .filter(|r| r.purpose == "withdraw")
        .map(|r| {
            let acct = accounts
                .get(r.index as usize)
                .ok_or_else(|| anyhow!("withdraw redeemer index {} beyond {} withdrawals", r.index, accounts.len()))?;
            Ok((acct.clone(), r))
        })
        .collect()
}

/// Votes (Conway `voting_procedures`), flattened. SPO votes are skipped unless Ogmios gives the
/// pool id as a hex hash.
pub fn votes(tx: &Value) -> Result<Vec<VoteRecord>> {
    let Some(list) = tx.get("votes").and_then(Value::as_array) else { return Ok(vec![]) };
    let mut out = Vec::new();
    for v in list {
        let issuer = v.get("issuer").ok_or_else(|| anyhow!("vote without issuer"))?;
        let role = issuer.get("role").and_then(Value::as_str).unwrap_or("");
        let script = issuer.get("from").and_then(Value::as_str) == Some("script");
        let voter_tag = match (role, script) {
            ("constitutionalCommittee", false) => 0,
            ("constitutionalCommittee", true) => 1,
            ("delegateRepresentative", false) => 2,
            ("delegateRepresentative", true) => 3,
            ("stakePoolOperator", _) => 4,
            _ => bail!("unknown vote issuer role {role:?}"),
        };
        let Some(Ok(credential_hash)) = issuer.get("id").and_then(Value::as_str).map(Hash28::from_hex) else { continue };
        let p = v.get("proposal").ok_or_else(|| anyhow!("vote without proposal"))?;
        let tx_id = p
            .get("transaction")
            .and_then(|t| t.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("vote proposal without transaction id"))?;
        let index = p.get("index").and_then(Value::as_u64).ok_or_else(|| anyhow!("vote proposal without index"))?;
        let vote = match v.get("vote").and_then(Value::as_str) {
            Some("yes") => Vote::Yes,
            Some("no") => Vote::No,
            Some("abstain") => Vote::Abstain,
            other => bail!("unknown vote {other:?}"),
        };
        out.push(VoteRecord {
            voter_tag,
            credential_hash,
            gov_action_id: GovActionId {
                tx_id: Hash32::from_hex(tx_id).map_err(|e| anyhow!(e))?,
                index: u16::try_from(index).context("proposal index")?,
            },
            vote,
        });
    }
    Ok(out)
}

/// A governance proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// Index in the transaction's proposal list (`gov_action_index`).
    pub index: u16,
    /// Action type (`information`, `protocolParametersUpdate`, …).
    pub action: String,
    /// Anchor URL and hash.
    pub anchor: Option<(String, [u8; 32])>,
    /// Deposit return account.
    pub return_account: Option<String>,
    /// Deposit, lovelace.
    pub deposit: u64,
}

/// Proposals (Ogmios names the anchor `metadata`).
pub fn proposals(tx: &Value) -> Result<Vec<Proposal>> {
    let Some(list) = tx.get("proposals").and_then(Value::as_array) else { return Ok(vec![]) };
    list.iter()
        .enumerate()
        .map(|(i, p)| {
            let anchor = p.get("metadata").or_else(|| p.get("anchor")).and_then(|a| {
                let url = a.get("url")?.as_str()?.to_string();
                let hash: [u8; 32] = hex::decode(a.get("hash")?.as_str()?).ok()?.try_into().ok()?;
                Some((url, hash))
            });
            Ok(Proposal {
                index: u16::try_from(i).context("proposal index")?,
                action: p.get("action").and_then(|a| a.get("type")).and_then(Value::as_str).unwrap_or("unknown").to_string(),
                anchor,
                return_account: p.get("returnAccount").and_then(Value::as_str).map(str::to_string),
                deposit: p.get("deposit").map(lovelace).unwrap_or(0),
            })
        })
        .collect()
}

/// A DRep (de)registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrepCert {
    /// `delegateRepresentativeRegistration`.
    Register(cip179::Credential),
    /// `delegateRepresentativeRetirement`.
    Retire(cip179::Credential),
}

/// DRep registration and retirement certificates.
pub fn drep_certs(tx: &Value) -> Result<Vec<DrepCert>> {
    let Some(list) = tx.get("certificates").and_then(Value::as_array) else { return Ok(vec![]) };
    let mut out = Vec::new();
    for c in list {
        let kind = c.get("type").and_then(Value::as_str).unwrap_or("");
        if kind != "delegateRepresentativeRegistration" && kind != "delegateRepresentativeRetirement" {
            continue;
        }
        let d = c.get("delegateRepresentative").ok_or_else(|| anyhow!("{kind} without delegateRepresentative"))?;
        let id = d.get("id").and_then(Value::as_str).ok_or_else(|| anyhow!("{kind} without id"))?;
        let h = Hash28::from_hex(id).map_err(|e| anyhow!("{kind}: {e}"))?;
        let cred = if d.get("from").and_then(Value::as_str) == Some("script") {
            cip179::Credential::Script(h)
        } else {
            cip179::Credential::Key(h)
        };
        out.push(if kind == "delegateRepresentativeRegistration" { DrepCert::Register(cred) } else { DrepCert::Retire(cred) });
    }
    Ok(out)
}

/// An output carrying tokens of a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyOutput {
    /// Output index.
    pub index: u32,
    /// Asset name and quantity.
    pub asset: (Vec<u8>, i128),
    /// Inline datum CBOR, if any.
    pub inline_datum: Option<Vec<u8>>,
    /// Address.
    pub address: String,
}

/// The outputs holding tokens of `policy` (one entry per asset name).
pub fn outputs_with_policy(tx: &Value, policy: &Hash28) -> Result<Vec<PolicyOutput>> {
    let Some(outs) = tx.get("outputs").and_then(Value::as_array) else { return Ok(vec![]) };
    let key = policy.to_hex();
    let mut found = Vec::new();
    for (i, o) in outs.iter().enumerate() {
        let Some(assets) = o.get("value").and_then(|v| v.get(&key)).and_then(Value::as_object) else { continue };
        let inline_datum = o.get("datum").and_then(Value::as_str).map(hex::decode).transpose().context("inline datum hex")?;
        for (name, q) in assets {
            let qty = q.as_i64().map(i128::from).or_else(|| q.as_u64().map(i128::from)).ok_or_else(|| anyhow!("token quantity"))?;
            found.push(PolicyOutput {
                index: u32::try_from(i).context("output index")?,
                asset: (hex::decode(name).context("asset name hex")?, qty),
                inline_datum: inline_datum.clone(),
                address: o.get("address").and_then(Value::as_str).unwrap_or("").to_string(),
            });
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip179::Hash;
    use serde_json::json;

    /// Bech32 of a reward account (test helper).
    fn stake(header: u8, h: u8) -> String {
        let mut b = vec![header];
        b.extend_from_slice(&[h; 28]);
        bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("stake_test").unwrap(), &b).unwrap()
    }

    /// The bootstrap transactions of a fresh devnet (blocks 1–3, Ogmios v7.0.0, 2026-10-03),
    /// trimmed to the fields read here.
    #[test]
    fn bootstrap_certificates_proposals_and_votes() {
        let reg = json!({"id": "dbe37f39e68d9d8ae934510649922e2a2847797e5e4804a8136f348577c46d0e", "spends": "inputs",
            "certificates": [
                {"type": "stakeCredentialRegistration", "from": "verificationKey", "credential": "a0f1aa7dca95017c11e7e373aebcf0c4568cf47ec12b94f8eb5bba8b"},
                {"type": "delegateRepresentativeRegistration", "delegateRepresentative": {"type": "registered", "from": "verificationKey", "id": "a0f1aa7dca95017c11e7e373aebcf0c4568cf47ec12b94f8eb5bba8b"}, "deposit": {"ada": {"lovelace": 2000000}}},
                {"type": "stakeDelegation", "from": "verificationKey", "credential": "a0f1aa7dca95017c11e7e373aebcf0c4568cf47ec12b94f8eb5bba8b",
                 "delegateRepresentative": {"type": "registered", "from": "verificationKey", "id": "a0f1aa7dca95017c11e7e373aebcf0c4568cf47ec12b94f8eb5bba8b"}}]});
        let drep = Hash28::from_hex("a0f1aa7dca95017c11e7e373aebcf0c4568cf47ec12b94f8eb5bba8b").unwrap();
        assert_eq!(drep_certs(&reg).unwrap(), vec![DrepCert::Register(cip179::Credential::Key(drep))]);
        assert!(is_valid(&reg).unwrap());
        let prop = json!({"id": "cc2232b450e358989a13da26229815607cc264e8ffcce7e1999f51fae67fe311", "spends": "inputs",
            "proposals": [{"deposit": {"ada": {"lovelace": 100000000}}, "returnAccount": "stake_test1uzs0r2nae22szlq3ul3h8t4u7rz9dr850mqjh98caddm4zcyfu29p",
                "metadata": {"url": "https://devkit.yaci.xyz/plutus-costmodel-update.json", "hash": "0000000000000000000000000000000000000000000000000000000000000000"},
                "action": {"type": "protocolParametersUpdate"}}]});
        let p = proposals(&prop).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].action, "protocolParametersUpdate");
        assert_eq!(p[0].deposit, 100_000_000);
        assert_eq!(p[0].anchor.as_ref().unwrap().0, "https://devkit.yaci.xyz/plutus-costmodel-update.json");
        let vote = json!({"id": "a289b1faaa6f2f57e155b33d6c641dabb32caddff772e6cf306f877de00065f7", "spends": "inputs",
            "votes": [{"proposal": {"transaction": {"id": "cc2232b450e358989a13da26229815607cc264e8ffcce7e1999f51fae67fe311"}, "index": 0},
                "issuer": {"role": "delegateRepresentative", "from": "verificationKey", "id": "a0f1aa7dca95017c11e7e373aebcf0c4568cf47ec12b94f8eb5bba8b"}, "vote": "yes"}]});
        let v = votes(&vote).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].voter_tag, 2);
        assert_eq!(v[0].credential_hash, drep);
        assert_eq!(v[0].vote, Vote::Yes);
        assert_eq!(v[0].gov_action_id.index, 0);
    }

    #[test]
    fn withdraw_redeemers_follow_the_ledger_order() {
        // two script accounts and one key account; the withdrawals object is in another order
        let (s1, s2, k) = (stake(0xf0, 0x22), stake(0xf0, 0x11), stake(0xe0, 0x00));
        let tx = json!({"id": "00".repeat(32), "spends": "inputs",
            "withdrawals": {k.clone(): {"ada": {"lovelace": 5}}, s1.clone(): {"ada": {"lovelace": 0}}, s2.clone(): {"ada": {"lovelace": 7}}},
            "redeemers": [{"validator": {"purpose": "withdraw", "index": 1}, "redeemer": "80", "executionUnits": {"memory": 1, "cpu": 2}},
                          {"validator": {"purpose": "withdraw", "index": 0}, "redeemer": "d87980"},
                          {"validator": {"purpose": "spend", "index": 0}, "redeemer": "00"}]});
        let w = withdraw_redeemers(&tx).unwrap();
        assert_eq!(w.len(), 2);
        // scripts first, by hash: 0x11… (index 0), 0x22… (index 1); the key account is last
        assert_eq!(script_of_reward_account(&w[0].0), Some(Hash([0x22; 28])));
        assert_eq!(w[0].1.data, vec![0x80]);
        assert_eq!(script_of_reward_account(&w[1].0), Some(Hash([0x11; 28])));
        assert_eq!(script_of_reward_account(&reward_account_bytes(&k).unwrap()), None);
        let mut sorted = [reward_account_bytes(&k).unwrap(), reward_account_bytes(&s1).unwrap(), reward_account_bytes(&s2).unwrap()];
        sorted.sort_by_key(|r| reward_account_order_key(r));
        assert_eq!(sorted[2][0], 0xe0, "key credentials sort after script credentials");
        // the v5 map form
        let v5 = json!({"withdrawals": {s2.clone(): {"ada": {"lovelace": 0}}}, "redeemers": {"withdrawal:0": {"redeemer": "80"}}});
        assert_eq!(withdraw_redeemers(&v5).unwrap().len(), 1);
        let bad = json!({"withdrawals": {}, "redeemers": [{"validator": {"purpose": "withdraw", "index": 0}, "redeemer": "80"}]});
        assert!(withdraw_redeemers(&bad).is_err());
    }

    #[test]
    fn validity_signers_metadata_and_outputs() {
        let policy = Hash([0x7e; 28]);
        let tx = json!({"id": "11".repeat(32), "spends": "collaterals",
            "requiredExtraSignatories": ["dc".repeat(28)],
            "validityInterval": {"invalidBefore": 10, "invalidAfter": 20},
            "metadata": {"hash": "ab".repeat(32), "labels": {"17": {"json": [1, []]}, "674": {"json": {}}}},
            "outputs": [{"address": "addr_test1x", "value": {"ada": {"lovelace": 2}, policy.to_hex(): {"9f".repeat(32): 1}}, "datum": "d87980"},
                        {"address": "addr_test1y", "value": {"ada": {"lovelace": 3}}}]});
        assert!(!is_valid(&tx).unwrap());
        // fail closed on anything but the two Ogmios v6/v7 values
        assert!(is_valid(&json!({"id": "11".repeat(32)})).is_err(), "missing");
        assert!(is_valid(&json!({"inputSource": "inputs"})).is_err(), "the Ogmios v5 field");
        assert!(is_valid(&json!({"spends": "everything"})).is_err());
        assert_eq!(required_signers(&tx).unwrap(), vec![Hash([0xdc; 28])]);
        assert_eq!(validity(&tx), (Some(10), Some(20)));
        let mut labels = metadata_labels(&tx);
        labels.sort();
        assert_eq!(labels, vec![17, 674]);
        assert_eq!(metadata_hash(&tx), Some([0xab; 32]));
        let outs = outputs_with_policy(&tx, &policy).unwrap();
        assert_eq!(outs.len(), 1);
        assert_eq!(outs[0].asset, (vec![0x9f; 32], 1));
        assert_eq!(outs[0].inline_datum, Some(vec![0xd8, 0x79, 0x80]));
        // the aux-data hash of {17: 0} as 259({0: {17: 0}})
        let meta = [0xa1, 0x11, 0x00];
        assert_eq!(aux_data_hash_of_metadata(&meta), pop_core::encoding::blake2b_256(&[&[0xd9, 0x01, 0x03, 0xa1, 0x00, 0xa1, 0x11, 0x00]]));
    }

    /// The indexer's bytes are accepted only if the reconstructed auxiliary data hashes to the
    /// body's hash, in any of the three shapes, also for several labels in any order and for
    /// entries that are bare values; anything else fails closed.
    #[test]
    fn indexer_metadata_is_checked_against_the_auxiliary_data_hash() {
        let h = pop_core::encoding::blake2b_256;
        // {17: [1, []], 674: {"msg": ["hi"]}} as cardano-cli encodes it (labels ascending)
        let v17 = vec![0x82, 0x01, 0x80];
        let v674 = hex::decode("a1636d736781626869").unwrap(); // {"msg": ["hi"]}
        let mut m = vec![0xa2, 0x11];
        m.extend_from_slice(&v17);
        m.extend_from_slice(&[0x19, 0x02, 0xa2]);
        m.extend_from_slice(&v674);
        let mut conway = vec![0xd9, 0x01, 0x03, 0xa1, 0x00];
        conway.extend_from_slice(&m);
        let mut allegra = vec![0x82];
        allegra.extend_from_slice(&m);
        allegra.push(0x80);
        let one17 = [&[0xa1u8, 0x11][..], &v17].concat();
        let one674 = [&[0xa1u8, 0x19, 0x02, 0xa2][..], &v674].concat();
        // per-label maps (Yaci Store's form), bare values, any order
        for entries in [vec![(17, one17.clone()), (674, one674.clone())], vec![(674, v674.clone()), (17, v17.clone())]] {
            assert_eq!(metadata_map_cbor(&entries).unwrap(), m);
            for aux in [&conway, &m, &allegra] {
                assert!(metadata_matches_aux_hash(&entries, &h(&[aux])), "shape {}", hex::encode(aux));
            }
        }
        // only label 17 of a two-label transaction, other bytes, or auxiliary data with scripts
        assert!(!metadata_matches_aux_hash(&[(17, one17.clone())], &h(&[&conway])));
        assert!(!metadata_matches_aux_hash(&[(17, vec![0x82, 0x02, 0x80]), (674, v674.clone())], &h(&[&conway])));
        let mut with_scripts = vec![0xd9, 0x01, 0x03, 0xa2, 0x00];
        with_scripts.extend_from_slice(&m);
        with_scripts.extend_from_slice(&[0x01, 0x80]);
        assert!(!metadata_matches_aux_hash(&[(17, one17.clone()), (674, one674)], &h(&[&with_scripts])));
        assert!(metadata_map_cbor(&[(17, one17.clone()), (17, one17)]).is_err(), "a label twice");
        // the one-label case of every pop transaction: Yaci's {17: v} is exactly what was hashed
        let single = [&[0xa1u8, 0x11][..], &v17].concat();
        assert!(metadata_matches_aux_hash(&[(17, single.clone())], &aux_data_hash_of_metadata(&single)));
    }
}
