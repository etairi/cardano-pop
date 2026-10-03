//! Ogmios (v6/v7 JSON-RPC): ledger-state queries over HTTP and chain-sync over WebSocket.
//!
//! Chain-sync gives the node's own block order, so the tally's `(slot, tx_index)` and validity
//! come from it rather than from an indexer (`devnet/VERIFIED.md`). [`sync_from_origin`] reads
//! every block from the origin to the tip seen at the start, with requests pipelined.

use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use tungstenite::Message;

use crate::ctx::Ctx;
use crate::http;
use crate::time::ChainTime;

/// A JSON-RPC request over HTTP; returns `result`.
pub fn query(ctx: &Ctx, method: &str, params: Value) -> Result<Value> {
    let body = json!({"jsonrpc": "2.0", "method": method, "params": params, "id": 1});
    let r = http::post_json(&ctx.net.ogmios_http, &body, Duration::from_secs(30))?;
    let v = http::json(&r, method)?;
    if let Some(e) = v.get("error") {
        bail!("Ogmios {method}: {e}");
    }
    v.get("result").cloned().ok_or_else(|| anyhow!("Ogmios {method}: no result in {v}"))
}

/// `queryNetwork/startTime` (the system start, ISO 8601).
pub fn start_time(ctx: &Ctx) -> Result<String> {
    query(ctx, "queryNetwork/startTime", json!({}))?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow!("queryNetwork/startTime: not a string"))
}

/// The slot ↔ time ↔ epoch conversion of the running chain.
pub fn chain_time(ctx: &Ctx) -> Result<ChainTime> {
    let start = start_time(ctx)?;
    let eras = query(ctx, "queryLedgerState/eraSummaries", json!({}))?;
    ChainTime::from_ogmios(&start, &eras)
}

/// A block and the tip at the time it was delivered.
pub struct Synced {
    /// Tip height when the sync started.
    pub tip_height: u64,
    /// Tip slot when the sync started.
    pub tip_slot: u64,
    /// Blocks read.
    pub blocks: u64,
}

/// Reads every block from the origin up to the tip at the time of the call, calling `f` on each
/// (in chain order). Requests are pipelined `window` deep.
pub fn sync_from_origin(ctx: &Ctx, window: usize, mut f: impl FnMut(&Value) -> Result<()>) -> Result<Synced> {
    let (mut ws, _) = tungstenite::connect(&ctx.net.ogmios_ws)
        .with_context(|| format!("connecting to Ogmios at {} (is the devnet running?)", ctx.net.ogmios_ws))?;
    let send = |ws: &mut tungstenite::WebSocket<_>, method: &str, params: Value, id: u64| -> Result<()> {
        let msg = json!({"jsonrpc": "2.0", "method": method, "params": params, "id": id}).to_string();
        ws.send(Message::text(msg)).context("Ogmios: send")
    };
    fn recv<S: std::io::Read + std::io::Write>(ws: &mut tungstenite::WebSocket<S>) -> Result<Value> {
        loop {
            match ws.read().context("Ogmios: receive")? {
                Message::Text(t) => return serde_json::from_str(t.as_str()).context("Ogmios: invalid JSON"),
                Message::Binary(b) => return serde_json::from_slice(&b).context("Ogmios: invalid JSON"),
                Message::Close(_) => bail!("Ogmios closed the connection"),
                _ => continue,
            }
        }
    }
    send(&mut ws, "findIntersection", json!({"points": ["origin"]}), 0)?;
    let inter = recv(&mut ws)?;
    if let Some(e) = inter.get("error") {
        bail!("Ogmios findIntersection: {e}");
    }
    let tip = inter.get("result").and_then(|r| r.get("tip")).ok_or_else(|| anyhow!("findIntersection: no tip in {inter}"))?;
    let tip_height = tip.get("height").and_then(Value::as_u64).unwrap_or(0);
    let tip_slot = tip.get("slot").and_then(Value::as_u64).unwrap_or(0);
    let mut out = Synced { tip_height, tip_slot, blocks: 0 };
    if tip_height == 0 {
        return Ok(out);
    }
    let mut next_id = 1u64;
    for _ in 0..window.max(1) {
        send(&mut ws, "nextBlock", json!({}), next_id)?;
        next_id += 1;
    }
    loop {
        let m = recv(&mut ws)?;
        if let Some(e) = m.get("error") {
            bail!("Ogmios nextBlock: {e}");
        }
        let r = m.get("result").ok_or_else(|| anyhow!("nextBlock: no result"))?;
        // the first answer rolls back to the intersection; a later one is a chain rollback
        if r.get("direction").and_then(Value::as_str) == Some("backward") && out.blocks > 0 {
            bail!("the chain rolled back while it was being read; run the command again");
        }
        if r.get("direction").and_then(Value::as_str) == Some("forward") {
            let block = r.get("block").ok_or_else(|| anyhow!("nextBlock: forward without block"))?;
            f(block)?;
            out.blocks += 1;
            if block.get("height").and_then(Value::as_u64).unwrap_or(0) >= tip_height {
                let _ = ws.close(None);
                return Ok(out);
            }
        }
        send(&mut ws, "nextBlock", json!({}), next_id)?;
        next_id += 1;
    }
}
