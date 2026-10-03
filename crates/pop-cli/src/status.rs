//! `pop status`: the state directory and the devnet at a glance.

use anyhow::Result;
use serde_json::{json, Value};

use crate::ctx::Ctx;
use crate::deployment::Deployment;

fn names(ctx: &Ctx, sub: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(ctx.state.join(sub))
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| !n.starts_with('.')).collect())
        .unwrap_or_default();
    v.sort();
    v
}

fn read_json(p: &std::path::Path) -> Value {
    std::fs::read(p).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

/// `pop status`.
pub fn status(ctx: &Ctx) -> Result<()> {
    let cli = crate::cardano::Cli::new(ctx);
    let devnet = match cli.tip() {
        Ok(t) => {
            json!({"running": true, "slot": t.slot, "epoch": t.epoch, "block": t.block, "system_start": crate::ogmios::start_time(ctx).ok()})
        }
        Err(e) => json!({"running": false, "error": format!("{e:#}").lines().next().unwrap_or("").to_string()}),
    };
    let deployment = match Deployment::load(ctx) {
        Err(_) => json!({"built": false}),
        Ok(d) => {
            let on_chain = devnet["running"].as_bool() == Some(true) && d.on_chain(ctx).is_ok();
            json!({"built": true, "registry_policy": d.registry_policy, "pop_attest": d.pop_attest.hash, "circuit_id": d.circuit_id,
                   "deployed_on_running_chain": on_chain, "chain": d.chain})
        }
    };
    let issuers: Vec<Value> = names(ctx, "issuers")
        .into_iter()
        .map(|n| {
            let d = ctx.state.join("issuers").join(&n);
            let pav = read_json(&d.join("pav.json"));
            json!({"name": n, "registry": read_json(&d.join("registry.json")), "credentials_issued": pav.get("records").and_then(Value::as_object).map(|m| m.len())})
        })
        .collect();
    let holders: Vec<Value> = names(ctx, "holders")
        .into_iter()
        .map(|n| {
            let d = ctx.state.join("holders").join(&n);
            let creds: Vec<String> = std::fs::read_dir(d.join("credentials"))
                .map(|rd| {
                    rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().trim_end_matches(".json").to_string()).collect()
                })
                .unwrap_or_default();
            json!({"name": n, "credentials": creds, "packages": crate::vote::packages_of(ctx, &n)})
        })
        .collect();
    let surveys: Vec<Value> = names(ctx, "surveys").iter().map(|n| read_json(&ctx.state.join("surveys").join(n))).collect();
    let actions: Vec<Value> = names(ctx, "gov").iter().map(|n| read_json(&ctx.state.join("gov").join(n))).collect();
    let out = json!({"state": ctx.state, "devnet": devnet, "deployment": deployment, "wallets": names(ctx, "wallets"), "issuers": issuers, "holders": holders, "surveys": surveys, "info_actions": actions});
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
