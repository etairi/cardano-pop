//! Yaci Store (Blockfrost-like indexer, `$YACI_STORE_URL`): used for byte-exact label-17 metadata
//! (`/txs/{h}/metadata/cbor`), confirmations, and the DRep voting power of the stake-weighted
//! result. Its `invalid` flag and `required_signers` are not reliable on the devnet
//! (`devnet/VERIFIED.md`), so they are never read.

use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;

use crate::ctx::Ctx;
use crate::http;

const TIMEOUT: Duration = Duration::from_secs(30);

/// A Yaci Store client.
pub struct Store {
    base: String,
}

impl Store {
    /// The client for `ctx`'s devnet.
    pub fn new(ctx: &Ctx) -> Store {
        Store { base: ctx.net.store.clone() }
    }

    /// GET a JSON document; `None` on HTTP 404.
    pub fn get(&self, path: &str) -> Result<Option<Value>> {
        let url = format!("{}{path}", self.base);
        let r = http::get(&url, TIMEOUT)?;
        match r.status {
            404 => Ok(None),
            200..=299 => http::json(&r, &url).map(Some),
            s => bail!("Yaci Store GET {path}: HTTP {s} {}", String::from_utf8_lossy(&r.body).chars().take(300).collect::<String>()),
        }
    }

    /// `/txs/{h}` (indexed transaction), `None` if unknown.
    pub fn tx(&self, tx_id: &str) -> Result<Option<Value>> {
        self.get(&format!("/txs/{tx_id}"))
    }

    /// The metadata CBOR of a transaction, per label: `/txs/{h}/metadata/cbor`.
    pub fn metadata_cbor(&self, tx_id: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let Some(v) = self.get(&format!("/txs/{tx_id}/metadata/cbor"))? else { return Ok(vec![]) };
        let list = v.as_array().ok_or_else(|| anyhow!("/txs/{tx_id}/metadata/cbor: expected a list"))?;
        list.iter()
            .map(|e| {
                let label = match e.get("label") {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Number(n)) => n.to_string(),
                    _ => bail!("metadata entry without label"),
                };
                let hex_str = e
                    .get("metadata")
                    .or_else(|| e.get("cbor_metadata"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("metadata entry without CBOR"))?;
                Ok((label, hex::decode(hex_str).context("metadata CBOR hex")?))
            })
            .collect()
    }

    /// Height and slot of the latest indexed block.
    pub fn latest_block(&self) -> Result<(u64, u64)> {
        let v = self.get("/blocks/latest")?.ok_or_else(|| anyhow!("Yaci Store has no block yet"))?;
        let height =
            v.get("height").or_else(|| v.get("number")).and_then(Value::as_u64).ok_or_else(|| anyhow!("/blocks/latest without height"))?;
        Ok((height, v.get("slot").and_then(Value::as_u64).unwrap_or(0)))
    }

    /// Waits until Yaci Store has indexed block `height`.
    pub fn wait_height(&self, height: u64, timeout: Duration) -> Result<()> {
        let t0 = Instant::now();
        loop {
            let (h, _) = self.latest_block()?;
            if h >= height {
                return Ok(());
            }
            if t0.elapsed() > timeout {
                bail!("Yaci Store is at block {h}, behind block {height} after {}s", timeout.as_secs());
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Every item of a paginated list endpoint (`count` at most 100, default 10). Pages are
    /// requested from `page=0` until a short page; items already seen are dropped, so a
    /// server that treats `page=0` like `page=1` (as Yaci Store does for its metadata listing,
    /// `devnet/README.md`) yields no duplicates, and two pages in a row with nothing new end the
    /// loop (a server that ignores `page`).
    pub fn get_all(&self, path: &str) -> Result<Vec<Value>> {
        const COUNT: usize = 100;
        const MAX_PAGES: usize = 10_000;
        let sep = if path.contains('?') { '&' } else { '?' };
        let mut out = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut stale = 0;
        for page in 0..MAX_PAGES {
            let Some(v) = self.get(&format!("{path}{sep}count={COUNT}&page={page}"))? else { return Ok(out) };
            let items = v.as_array().ok_or_else(|| anyhow!("Yaci Store {path}: expected a list"))?;
            let mut new = 0;
            for it in items {
                if seen.insert(it.to_string()) {
                    out.push(it.clone());
                    new += 1;
                }
            }
            if items.len() < COUNT {
                return Ok(out);
            }
            stale = if new == 0 { stale + 1 } else { 0 };
            if stale == 2 {
                return Ok(out);
            }
        }
        bail!("Yaci Store {path}: more than {MAX_PAGES} pages")
    }

    /// `/governance-state/dreps` (all pages): the registered DReps with the voting power Yaci
    /// Store has aggregated.
    pub fn dreps(&self) -> Result<Vec<Value>> {
        self.get_all("/governance-state/dreps")
    }

    /// `/governance/live/dreps/{hash}/stake`: `(amount, epoch)` of a DRep's delegated stake.
    pub fn drep_stake(&self, drep_hash: &str) -> Result<Option<(u64, Option<u64>)>> {
        Ok(self.get(&format!("/governance/live/dreps/{drep_hash}/stake"))?.and_then(|v| {
            let amount = v.get("amount").and_then(|a| a.as_u64().or_else(|| a.as_str().and_then(|s| s.parse().ok())))?;
            Some((amount, v.get("epoch").and_then(Value::as_u64)))
        }))
    }

    /// `/governance/proposals/{tx}/{index}/votes` (all pages).
    pub fn proposal_votes(&self, tx: &str, index: u16) -> Result<Vec<Value>> {
        self.get_all(&format!("/governance/proposals/{tx}/{index}/votes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};

    /// A list endpoint of `n` items `{"i": k}` on 127.0.0.1, paged like `semantics`:
    /// `"zero"` (page 0 is the first page), `"one"` (page 0 and page 1 are both the first), or
    /// `"ignore"` (always the first page). Serves `requests` requests, then stops.
    fn server(n: usize, semantics: &'static str, requests: usize) -> (String, std::thread::JoinHandle<()>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let h = std::thread::spawn(move || {
            for _ in 0..requests {
                let (mut s, _) = l.accept().unwrap();
                let mut line = String::new();
                let mut r = BufReader::new(s.try_clone().unwrap());
                r.read_line(&mut line).unwrap();
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap() == 0 || h == "\r\n" {
                        break;
                    }
                }
                let q = |k: &str| line.split([' ', '?', '&']).find_map(|p| p.strip_prefix(k)).and_then(|v| v.parse::<usize>().ok());
                let (count, page) = (q("count=").unwrap_or(10), q("page=").unwrap_or(0));
                let first = match semantics {
                    "zero" => page * count,
                    "one" => page.saturating_sub(1) * count,
                    _ => 0,
                };
                let items: Vec<Value> = (first..n.min(first + count)).map(|k| serde_json::json!({"i": k})).collect();
                let body = Value::Array(items).to_string();
                write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        (base, h)
    }

    /// Every page is read: 13 DReps were registered on the review chain and the first page of
    /// the default size (10) missed the two that voted.
    #[test]
    fn list_endpoints_are_read_to_the_last_page() {
        for (n, semantics, requests) in [(250, "zero", 3), (250, "one", 4), (100, "zero", 2), (0, "zero", 1), (150, "ignore", 3)] {
            let (base, h) = server(n, semantics, requests);
            let items = Store { base }.get_all("/governance-state/dreps").unwrap();
            h.join().unwrap();
            let expect = if semantics == "ignore" { 100.min(n) } else { n };
            assert_eq!(items.len(), expect, "{n} items, page semantics {semantics}");
            assert!(items.iter().enumerate().all(|(k, v)| v["i"] == k), "in order, no duplicates");
        }
    }
}
