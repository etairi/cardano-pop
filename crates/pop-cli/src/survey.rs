//! `pop survey create` / `pop survey show`: CIP-179 v5 definitions, with the personhood policy
//! (key 9, SPEC §7) taken from the deployment and the issuers' registry entries.

use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use cip179::{Credential, Hash28, Hash32, IssuerRef, Metadatum, Payload, PayloadItems, PersonhoodPolicy, SurveyDefinition, SurveyRef};
use serde_json::{json, Value};

use crate::cardano::{self, args, Cli};
use crate::ctx::Ctx;
use crate::deployment::Deployment;
use crate::spec::SurveySpec;
use crate::wallet::Wallet;

/// Parses `<txid>#<index>` (or a bare `<txid>`, index 0).
pub fn parse_survey_ref(s: &str) -> Result<SurveyRef> {
    let (tx, ix) = s.split_once('#').unwrap_or((s, "0"));
    Ok(SurveyRef {
        tx_id: Hash32::from_hex(tx.trim()).map_err(|e| anyhow!("survey tx id: {e}"))?,
        index: ix.trim().parse().map_err(|_| anyhow!("survey index {ix:?} is not in 0..65535"))?,
    })
}

/// A short file-name tag of a survey: `<first 16 hex digits of the tx id>-<index>`.
pub fn tag(s: &SurveyRef) -> String {
    format!("{}-{}", &s.tx_id.to_hex()[..16], s.index)
}

/// The label-17 value of a metadata blob as indexers return it: either the whole metadata map
/// `{17: …}` or the label's value itself (a CIP-179 payload is an array, never a map).
pub fn label17_value(bytes: &[u8]) -> Result<Vec<u8>> {
    if let Ok(Some(v)) = cip179::metadata_label_cbor(bytes, cip179::CIP179_LABEL) {
        return Ok(v.to_vec());
    }
    match Metadatum::from_cbor(bytes) {
        Ok(Metadatum::List(_)) => Ok(bytes.to_vec()),
        Ok(other) => bail!("label-17 metadata is a {}, not a CIP-179 payload", other.kind_name()),
        Err(e) => bail!("label-17 metadata does not decode: {e}"),
    }
}

/// The label-17 payload of a transaction, from Yaci Store.
pub fn fetch_label17(ctx: &Ctx, tx_id: &Hash32) -> Result<Option<Vec<u8>>> {
    let entries = crate::yaci::Store::new(ctx).metadata_cbor(&tx_id.to_hex())?;
    entries.into_iter().find(|(l, _)| l == "17").map(|(_, b)| label17_value(&b)).transpose()
}

/// A survey definition read from the chain.
#[derive(Clone, Debug)]
pub struct ChainSurvey {
    /// Its definition.
    pub definition: SurveyDefinition,
    /// The defining transaction's slot and block height (Yaci Store).
    pub slot: Option<u64>,
    /// Block height.
    pub block: Option<u64>,
}

/// Reads and decodes the definition of `survey` (Yaci Store's byte-exact metadata).
pub fn fetch_definition(ctx: &Ctx, survey: &SurveyRef) -> Result<ChainSurvey> {
    let store = crate::yaci::Store::new(ctx);
    let tx = store
        .tx(&survey.tx_id.to_hex())?
        .ok_or_else(|| anyhow!("survey transaction {} is not on chain (or not indexed yet)", survey.tx_id))?;
    let raw = fetch_label17(ctx, &survey.tx_id)?.ok_or_else(|| anyhow!("transaction {} carries no label-17 metadata", survey.tx_id))?;
    let m = Metadatum::from_cbor(&raw).map_err(|e| anyhow!("label 17 of {}: {e}", survey.tx_id))?;
    let defs = match cip179::decode_payload_items(&m).map_err(|e| anyhow!("label 17 of {}: {e}", survey.tx_id))? {
        PayloadItems::Definitions(d) => d,
        _ => bail!("transaction {} carries no survey definitions", survey.tx_id),
    };
    let def = defs
        .into_iter()
        .nth(survey.index as usize)
        .ok_or_else(|| anyhow!("transaction {} has no definition at index {}", survey.tx_id, survey.index))?
        .map_err(|e| anyhow!("definition {survey} is malformed: {e}"))?;
    Ok(ChainSurvey { definition: def, slot: tx.get("slot").and_then(Value::as_u64), block: tx.get("block_height").and_then(Value::as_u64) })
}

/// Refuses a survey whose `end_epoch` has passed (CIP-179: responses after it are invalid), so
/// that nothing is proved or paid for in vain.
pub fn ensure_open(ctx: &Ctx, survey: &SurveyRef, def: &SurveyDefinition) -> Result<()> {
    let epoch = Cli::new(ctx).tip()?.epoch;
    ensure!(
        epoch <= def.end_epoch,
        "survey {survey} closed after epoch {} (the current epoch is {epoch}): a response would not count",
        def.end_epoch
    );
    Ok(())
}

/// The `issuer_ref`s of key 9 from the spec's issuer list, each checked on chain: the entry
/// exists under the deployment's registry, its datum passes the trust check, and (unless
/// `allow_unauthorized`) `info` holds the issuer's authorization (SPEC §8 rule 5: creators
/// SHOULD list only authorized entries).
pub fn issuer_refs(ctx: &Ctx, dep: &Deployment, names: &[String], allow_unauthorized: bool) -> Result<Vec<IssuerRef>> {
    ensure!(!names.is_empty(), "personhood.issuers must list at least one issuer");
    let chain = dep.on_chain(ctx)?;
    let mut refs = Vec::new();
    for n in names {
        let r = if n.contains('.') {
            crate::registry::parse_issuer_ref(n)?
        } else {
            let rec = crate::issuer::registry_record(ctx, n)?;
            ensure!(rec.system_start == chain.system_start, "issuer {n} was registered on another chain; register it again");
            IssuerRef { registry_policy: rec.registry_policy, asset_name: rec.asset_name }
        };
        ensure!(
            r.registry_policy == dep.registry_policy,
            "issuer {n}: registry policy {} is not the deployment's {}",
            r.registry_policy,
            dep.registry_policy
        );
        let e = crate::registry::find_entry(ctx, dep, &r.asset_name).with_context(|| format!("issuer {n}"))?;
        e.issuer_public()?;
        if !e.authorized() {
            if allow_unauthorized {
                eprintln!("warning: registry entry {} of {n} carries no valid issuer authorization", r.asset_name);
            } else {
                bail!(
                    "registry entry {} of {n} carries no valid issuer authorization (SPEC §8 rule 5); --allow-unauthorized lists it anyway",
                    r.asset_name
                );
            }
        }
        ensure!(!refs.contains(&r), "issuer {n} is listed twice");
        refs.push(r);
    }
    Ok(refs)
}

/// The arguments of `survey create`.
pub struct CreateArgs<'a> {
    /// Owner wallet.
    pub owner: &'a str,
    /// Spec file.
    pub spec: &'a Path,
    /// Overrides the spec's `end_epoch`.
    pub end_epoch: Option<u64>,
    /// With `end_epoch: auto`: wait for the next epoch if fewer slots remain in this one.
    pub min_epoch_slots: u64,
    /// List entries without a valid authorization.
    pub allow_unauthorized: bool,
}

/// `pop survey create --owner <wallet> --spec <survey.json>`.
pub fn create(ctx: &Ctx, a: &CreateArgs) -> Result<()> {
    let spec = SurveySpec::parse(&std::fs::read_to_string(a.spec).with_context(|| format!("reading {}", a.spec.display()))?)
        .with_context(|| format!("survey spec {}", a.spec.display()))?;
    let owner = Wallet::load(ctx, a.owner)?;
    let owner_kh = Hash28::from_hex(&owner.payment_key_hash).map_err(|e| anyhow!(e))?;
    let cli = Cli::new(ctx);
    let policy = match &spec.personhood {
        None => None,
        Some(p) => {
            let dep = Deployment::load(ctx)?;
            dep.verify_files(ctx)?;
            ensure!(p.sybil_model == cip179::SYBIL_MODEL_JOINT_UNIQUE, "sybil_model {} is not defined (SPEC §7 defines 0)", p.sybil_model);
            Some(PersonhoodPolicy {
                script_hash: dep.pop_attest.hash,
                circuit_id: dep.circuit_id,
                issuers: issuer_refs(ctx, &dep, &p.issuers, a.allow_unauthorized)?,
                sybil_model: p.sybil_model,
            })
        }
    };
    // validate before anything waits or is paid for (end_epoch does not affect the rules checked)
    let problems = cip179::validate_definition(&spec.to_definition(Credential::Key(owner_kh), u64::MAX, policy.clone())?);
    for p in &problems {
        eprintln!("{p}");
    }
    ensure!(!cip179::has_errors(&problems), "the survey definition violates CIP-179 v5");
    let end_epoch = match a.end_epoch.or(spec.explicit_end_epoch()?) {
        Some(e) => e,
        None => {
            // auto: an Info action proposed in this epoch expires after epoch + govActionLifetime
            let mut tip = cli.tip()?;
            if tip.slots_to_epoch_end < a.min_epoch_slots {
                eprintln!(
                    "only {} slots left in epoch {}; waiting for epoch {} so the Info action can be proposed in the same epoch",
                    tip.slots_to_epoch_end,
                    tip.epoch,
                    tip.epoch + 1
                );
                let e = tip.epoch;
                while tip.epoch == e {
                    std::thread::sleep(Duration::from_secs(2));
                    tip = cli.tip()?;
                }
            }
            let pp = cli.protocol_parameters(&cardano::tx_dir(ctx, "survey-params")?.join("protocol-parameters.json"))?;
            let lifetime = pp.get("govActionLifetime").and_then(Value::as_u64).ok_or_else(|| anyhow!("no govActionLifetime"))?;
            tip.epoch + lifetime
        }
    };
    let def = spec.to_definition(Credential::Key(owner_kh), end_epoch, policy)?;
    ensure!(!cip179::has_errors(&cip179::validate_definition(&def)), "the survey definition violates CIP-179 v5");
    let tip = cli.tip()?;
    ensure!(end_epoch > tip.epoch, "end_epoch {end_epoch} must be greater than the current epoch {} (CIP-179)", tip.epoch);
    let dir = cardano::tx_dir(ctx, "survey-files")?;
    let meta = cardano::write_cbor(&dir.join("definition.metadata.cbor"), &Payload::Definitions(vec![def.clone()]).to_metadata_cbor())?;
    let utxos = cli.utxos(&owner.address)?;
    let mut a2 = Vec::new();
    for i in cardano::select_inputs(&utxos, 3_000_000)? {
        a2.extend(args(["--tx-in", &i.txin]));
    }
    a2.extend(args(["--metadata-cbor-file"]));
    a2.push(meta.into_os_string());
    a2.extend(args(["--required-signer-hash", &owner.payment_key_hash, "--change-address", &owner.address]));
    let (id, _) = cardano::build_sign_submit(ctx, "survey", &a2, &[owner.payment_skey()])?;
    let survey = SurveyRef { tx_id: Hash32::from_hex(&id).map_err(|e| anyhow!(e))?, index: 0 };
    // read it back through the indexer the tally uses
    let back = fetch_definition(ctx, &survey)?;
    ensure!(back.definition == def, "the definition read back from Yaci Store differs from the submitted one");
    let rec = json!({"survey_ref": survey.to_string(), "owner": a.owner, "end_epoch": end_epoch, "title": def.title.joined(),
        "personhood": def.personhood_policy().is_some(), "created_at": crate::time::format_iso8601(crate::time::now_ms()), "slot": back.slot, "block": back.block});
    pop_core::files::write_json(&ctx.dir("surveys")?.join(format!("{}.json", tag(&survey))), &rec, false)?;
    println!("survey_ref: {survey}");
    println!("end_epoch: {end_epoch}");
    Ok(())
}

/// `pop survey show <ref>`.
pub fn show(ctx: &Ctx, survey: &SurveyRef) -> Result<()> {
    let s = fetch_definition(ctx, survey)?;
    let d = &s.definition;
    let dep = Deployment::load(ctx).ok();
    let questions: Vec<Value> = d
        .questions
        .iter()
        .enumerate()
        .map(|(i, q)| {
            json!({"index": i, "type": q.kind.type_name(), "prompt": q.prompt.joined(), "required": q.required,
                   "options": q.kind.options().map(|o| (0..o.len()).map(|k| o.label(k).map(str::to_string).unwrap_or_else(|| format!("#{k}"))).collect::<Vec<_>>())})
        })
        .collect();
    let key9 = match (&d.personhood_policy, d.personhood_policy()) {
        (None, _) => Value::Null,
        (Some(_), None) => json!({"malformed": true}),
        (Some(_), Some(p)) => {
            let issuers: Vec<Value> = p
                .issuers
                .iter()
                .map(|r| {
                    let entry = dep.as_ref().filter(|d| d.registry_policy == r.registry_policy).map(|d| crate::registry::find_entry(ctx, d, &r.asset_name));
                    json!({"issuer_ref": r.to_string(), "issuer": crate::issuer::name_of_registry_entry(ctx, &r.asset_name),
                           "on_chain": entry.as_ref().map(|e| e.is_ok()), "authorized": entry.as_ref().and_then(|e| e.as_ref().ok()).map(|e| e.authorized())})
                })
                .collect();
            json!({"script_hash": p.script_hash, "circuit_id": p.circuit_id, "issuers": issuers, "sybil_model": p.sybil_model,
                   "keyholder_eligible": d.effective_personhood_policy().is_some(),
                   "deployment_mismatches": dep.as_ref().map(|dep| dep.accepted().mismatches(p).iter().map(|m| format!("{m:?}")).collect::<Vec<_>>())})
        }
    };
    let out = json!({
        "survey_ref": survey.to_string(), "slot": s.slot, "block": s.block,
        "title": d.title.joined(), "description": d.description.joined(),
        "owner": d.owner.to_string(), "eligible_roles": d.eligible_roles.iter().map(|r| r.name()).collect::<Vec<_>>(),
        "end_epoch": d.end_epoch, "submission_mode": if d.is_sealed() { "sealed" } else { "public" },
        "questions": questions, "personhood_policy": key9,
        "problems": cip179::validate_definition(d).iter().map(|p| p.to_string()).collect::<Vec<_>>(),
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refs_and_label17() {
        let r = parse_survey_ref(&format!("{}#2", "ab".repeat(32))).unwrap();
        assert_eq!(r.index, 2);
        assert_eq!(parse_survey_ref(&"ab".repeat(32)).unwrap().index, 0);
        assert!(parse_survey_ref("ab#0").is_err());
        assert!(parse_survey_ref(&format!("{}#70000", "ab".repeat(32))).is_err());
        assert_eq!(tag(&r), format!("{}-2", "ab".repeat(8)));
        // {17: [1, []]} and the bare value [1, []] give the same label value
        assert_eq!(label17_value(&[0xa1, 0x11, 0x82, 0x01, 0x80]).unwrap(), vec![0x82, 0x01, 0x80]);
        assert_eq!(label17_value(&[0x82, 0x01, 0x80]).unwrap(), vec![0x82, 0x01, 0x80]);
        assert!(label17_value(&[0xa1, 0x12, 0x00]).is_err(), "a map without label 17");
    }
}
