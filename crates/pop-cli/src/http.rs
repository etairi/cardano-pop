//! Plain-HTTP helpers (Yaci Store, Ogmios JSON-RPC, the devnet admin API; all on localhost).

use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;

/// An HTTP response: status and body.
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Body bytes.
    pub body: Vec<u8>,
}

fn agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder().http_status_as_error(false).timeout_global(Some(timeout)).build().into()
}

const MAX_BODY: u64 = 256 * 1024 * 1024;

fn finish(url: &str, r: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Response> {
    let mut r = r.map_err(|e| anyhow!("HTTP request to {url} failed: {e} (is the devnet running? devnet/status.sh)"))?;
    let status = r.status().as_u16();
    let body = r.body_mut().with_config().limit(MAX_BODY).read_to_vec().with_context(|| format!("reading the response of {url}"))?;
    Ok(Response { status, body })
}

/// GET.
pub fn get(url: &str, timeout: Duration) -> Result<Response> {
    finish(url, agent(timeout).get(url).call())
}

/// GET of a URL taken from chain data (an anchor): the body of a 2xx response of at most
/// `max_bytes`, read within `timeout` overall, without following redirects (a redirect could
/// lead anywhere, including services that answer only on localhost).
pub fn get_untrusted(url: &str, timeout: Duration, max_bytes: u64) -> Result<Vec<u8>> {
    let agent: ureq::Agent =
        ureq::Agent::config_builder().http_status_as_error(false).max_redirects(0).timeout_global(Some(timeout)).build().into();
    let mut r = agent.get(url).call().map_err(|e| anyhow!("GET {url} failed: {e}"))?;
    let status = r.status().as_u16();
    if !(200..300).contains(&status) {
        bail!("GET {url}: HTTP {status}");
    }
    r.body_mut().with_config().limit(max_bytes).read_to_vec().with_context(|| format!("reading {url} (at most {max_bytes} bytes)"))
}

/// POST a JSON body.
pub fn post_json(url: &str, body: &Value, timeout: Duration) -> Result<Response> {
    let text = serde_json::to_string(body)?;
    finish(url, agent(timeout).post(url).header("Content-Type", "application/json").send(text.as_bytes()))
}

/// Parses a JSON body.
pub fn json(r: &Response, what: &str) -> Result<Value> {
    serde_json::from_slice(&r.body).with_context(|| {
        format!("{what}: response is not JSON: {}", String::from_utf8_lossy(&r.body).chars().take(300).collect::<String>())
    })
}
