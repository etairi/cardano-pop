//! The CIP-108 governance-action anchor that links an Info action to a CIP-179 survey.
//!
//! CIP-179 v5 "Governance Action Linkage": the anchor is a CIP-108 JSON-LD document whose `body`
//! carries `cip179 = {specVersion, kind: "survey-link", surveyTxId, surveyIndex}`, and whose
//! `@context` extends the CIP-108 context with the `CIP179` namespace at the root and the `cip179`
//! term inside the `body` context, so that the link survives canonicalisation ("CIP-179 @context
//! terms").
//!
//! The CIP-108 part of the context is copied from `CIP-0108/cip-0108.common.jsonld` of
//! cardano-foundation/CIPs (last changed in commit 65e163da, 2024-04-19; fetched 2026-10-03),
//! with `"@language": "en-us"` as in that CIP's examples. The anchor hash is BLAKE2b-256 of the
//! exact file bytes (CIP-100), which is what `cardano-cli hash anchor-data --file-binary` prints.

use std::path::Path;

use anyhow::{bail, Result};
use serde_json::{json, Value};

/// CIP-179 namespace (CIP-179 "CIP-179 @context terms").
pub const CIP179_NAMESPACE: &str = "https://github.com/cardano-foundation/CIPs/blob/master/CIP-0179/README.md#";

/// The Conway ledger limit on an anchor URL (`url = text .size (0..128)`).
pub const MAX_ANCHOR_URL_LEN: usize = 128;

/// CIP-108 limit on `body.title`.
pub const MAX_TITLE_CHARS: usize = 80;

/// CIP-108 limit on `body.abstract`.
pub const MAX_ABSTRACT_CHARS: usize = 2500;

/// The human-readable part of the anchor (CIP-108 `body` fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorText {
    /// `title` (at most 80 characters).
    pub title: String,
    /// `abstract` (at most 2500 characters).
    pub abstract_: String,
    /// `motivation`.
    pub motivation: String,
    /// `rationale`.
    pub rationale: String,
}

/// The JSON-LD `@context`: CIP-108's common context plus the CIP-179 terms.
pub fn context() -> Value {
    json!({
        "@language": "en-us",
        "CIP100": "https://github.com/cardano-foundation/CIPs/blob/master/CIP-0100/README.md#",
        "CIP108": "https://github.com/cardano-foundation/CIPs/blob/master/CIP-0108/README.md#",
        "CIP179": CIP179_NAMESPACE,
        "hashAlgorithm": "CIP100:hashAlgorithm",
        "body": {
            "@id": "CIP108:body",
            "@context": {
                "references": {
                    "@id": "CIP108:references",
                    "@container": "@set",
                    "@context": {
                        "GovernanceMetadata": "CIP100:GovernanceMetadataReference",
                        "Other": "CIP100:OtherReference",
                        "label": "CIP100:reference-label",
                        "uri": "CIP100:reference-uri",
                        "referenceHash": {
                            "@id": "CIP108:referenceHash",
                            "@context": {
                                "hashDigest": "CIP108:hashDigest",
                                "hashAlgorithm": "CIP100:hashAlgorithm"
                            }
                        }
                    }
                },
                "title": "CIP108:title",
                "abstract": "CIP108:abstract",
                "motivation": "CIP108:motivation",
                "rationale": "CIP108:rationale",
                "cip179": {
                    "@id": "CIP179:link",
                    "@context": {
                        "specVersion": "CIP179:specVersion",
                        "kind": "CIP179:kind",
                        "surveyTxId": "CIP179:surveyTxId",
                        "surveyIndex": "CIP179:surveyIndex"
                    }
                }
            }
        },
        "authors": {
            "@id": "CIP100:authors",
            "@container": "@set",
            "@context": {
                "did": "@id",
                "name": "http://xmlns.com/foaf/0.1/name",
                "witness": {
                    "@id": "CIP100:witness",
                    "@context": {
                        "witnessAlgorithm": "CIP100:witnessAlgorithm",
                        "publicKey": "CIP100:publicKey",
                        "signature": "CIP100:signature"
                    }
                }
            }
        }
    })
}

/// The anchor document of an Info action linking `survey`. `authors` is empty: the document is
/// not witnessed (CIP-100 allows an empty author list; the ledger only stores the hash).
pub fn info_action_anchor(survey: &cip179::SurveyRef, text: &AnchorText) -> Result<Value> {
    if text.title.chars().count() > MAX_TITLE_CHARS {
        bail!("CIP-108 limits the title to {MAX_TITLE_CHARS} characters");
    }
    if text.abstract_.chars().count() > MAX_ABSTRACT_CHARS {
        bail!("CIP-108 limits the abstract to {MAX_ABSTRACT_CHARS} characters");
    }
    Ok(json!({
        "@context": context(),
        "hashAlgorithm": "blake2b-256",
        "body": {
            "title": text.title,
            "abstract": text.abstract_,
            "motivation": text.motivation,
            "rationale": text.rationale,
            "cip179": {
                "specVersion": cip179::SPEC_VERSION,
                "kind": cip179::linkage::SURVEY_LINK_KIND,
                "surveyTxId": survey.tx_id.to_hex(),
                "surveyIndex": survey.index
            }
        },
        "authors": []
    }))
}

/// The file bytes of an anchor document (pretty JSON with a trailing newline). The anchor hash
/// is computed over exactly these bytes.
pub fn anchor_bytes(doc: &Value) -> Vec<u8> {
    let mut b = serde_json::to_vec_pretty(doc).expect("JSON values serialise");
    b.push(b'\n');
    b
}

/// BLAKE2b-256 of the anchor bytes (CIP-100 `hashAlgorithm`).
pub fn anchor_hash(bytes: &[u8]) -> [u8; 32] {
    pop_core::encoding::blake2b_256(&[bytes])
}

/// The ledger's anchor URL length limit.
pub fn check_url_len(url: &str) -> Result<()> {
    if url.len() > MAX_ANCHOR_URL_LEN {
        bail!(
            "anchor URL is {} bytes; the ledger allows at most {MAX_ANCHOR_URL_LEN} (use a shorter --state path or --anchor-url-base)",
            url.len()
        );
    }
    Ok(())
}

/// The largest anchor document read, from the local store or over the network (CIP-108 anchors
/// are a few kilobytes).
pub const MAX_ANCHOR_BYTES: u64 = 1 << 20;

/// The document in `dir` whose BLAKE2b-256 is `hash`, if any. Anchors are content-addressed (the
/// ledger stores the hash), so a local copy that hashes correctly is the anchor whatever its URL.
/// Only regular files of at most [`MAX_ANCHOR_BYTES`] are read.
pub fn cached(dir: &Path, hash: &[u8; 32]) -> Option<Vec<u8>> {
    let rd = std::fs::read_dir(dir).ok()?;
    rd.filter_map(|e| e.ok())
        .filter(|e| e.metadata().is_ok_and(|m| m.is_file() && m.len() <= MAX_ANCHOR_BYTES))
        .filter_map(|e| std::fs::read(e.path()).ok())
        .find(|b| anchor_hash(b) == *hash)
}

/// The default port of the anchor server (`POP_ANCHOR_PORT` overrides it).
pub const DEFAULT_PORT: u16 = 41179;

/// A minimal HTTP/1.1 server for the anchor files of one directory, on 127.0.0.1.
///
/// `cardano-cli conway transaction build` (11.0) downloads a proposal's anchor and refuses the
/// transaction if it does not hash to the anchor hash; it accepts only HTTP(S) and IPFS URLs, so
/// `gov info-action` serves the anchor while it builds. `GET /<file>` serves `<dir>/<file>` for
/// file names of `[A-Za-z0-9._-]`; everything else is 404.
pub struct Server {
    port: u16,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    /// Serves `dir` on `127.0.0.1:port` (0: any free port) in a background thread until dropped.
    pub fn start(dir: &Path, port: u16) -> Result<Server> {
        let listener = std::net::TcpListener::bind(("127.0.0.1", port))
            .map_err(|e| anyhow::anyhow!("anchor server on 127.0.0.1:{port}: {e} (set POP_ANCHOR_PORT or use --anchor-url-base)"))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (dir, flag) = (dir.to_path_buf(), stop.clone());
        let handle = std::thread::spawn(move || {
            while !flag.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = serve_one(stream, &dir);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(std::time::Duration::from_millis(20)),
                    Err(_) => break,
                }
            }
        });
        Ok(Server { port, stop, handle: Some(handle) })
    }

    /// The port.
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Answers one request.
fn serve_one(mut stream: std::net::TcpStream, dir: &Path) -> std::io::Result<()> {
    use std::io::{BufRead, BufReader, Write};
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request = String::new();
    reader.read_line(&mut request)?;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h)? == 0 || h == "\r\n" || h == "\n" {
            break;
        }
    }
    let mut parts = request.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let name = target.strip_prefix('/').unwrap_or("");
    let ok_name = !name.is_empty() && !name.starts_with('.') && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c));
    let body = if (method == "GET" || method == "HEAD") && ok_name { std::fs::read(dir.join(name)).ok() } else { None };
    match body {
        Some(b) => {
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/ld+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                b.len()
            )?;
            if method == "GET" {
                stream.write_all(&b)?;
            }
        }
        None => write!(stream, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?,
    }
    stream.flush()
}

/// Downloads an anchor document from the `http://` URL of a governance action. Anyone who can
/// submit a proposal chooses that URL, so: only `http://` (no TLS here, and a `file://` URL from
/// chain data is never dereferenced: it would make the reader open local files, possibly a FIFO
/// or a device), at most [`MAX_ANCHOR_BYTES`], within `timeout`, no redirects
/// ([`crate::http::get_untrusted`]). Documents of other schemes belong in the local
/// content-addressed store ([`cached`]).
pub fn fetch(url: &str, timeout: std::time::Duration) -> Result<Vec<u8>> {
    if url.starts_with("http://") {
        return crate::http::get_untrusted(url, timeout, MAX_ANCHOR_BYTES);
    }
    let scheme = url.split_once(':').map(|(s, _)| s).unwrap_or(url);
    bail!("{scheme}: URLs are not fetched (only http://; put the document in the local anchor store)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip179::linkage::{anchor_context_maps_cip179_terms, SurveyLink};

    #[test]
    fn server_serves_the_directory_and_cache_finds_by_hash() {
        let dir = std::env::temp_dir().join(format!("pop-cli-anchor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("info-1.jsonld"), b"{}\n").unwrap();
        let server = Server::start(&dir, 0).unwrap();
        let base = format!("http://127.0.0.1:{}", server.port());
        let t = std::time::Duration::from_secs(5);
        assert_eq!(fetch(&format!("{base}/info-1.jsonld"), t).unwrap(), b"{}\n");
        assert!(fetch(&format!("{base}/missing.jsonld"), t).is_err());
        assert!(fetch(&format!("{base}/../etc/passwd"), t).is_err());
        // a document beyond the size cap is refused, served or stored
        let big = vec![b' '; MAX_ANCHOR_BYTES as usize + 1];
        std::fs::write(dir.join("big.jsonld"), &big).unwrap();
        assert!(fetch(&format!("{base}/big.jsonld"), t).is_err());
        drop(server);
        assert!(cached(&dir, &anchor_hash(&big)).is_none());
        // URLs from chain data never reach the file system (or TLS, which this tool lacks)
        let local = dir.join("info-1.jsonld");
        for url in [format!("file://{}", local.display()), "file:///etc/hosts".into(), "https://example.com/a.jsonld".into()] {
            let e = fetch(&url, t).unwrap_err().to_string();
            assert!(e.contains("are not fetched"), "{url}: {e}");
        }
        let h = anchor_hash(b"{}\n");
        assert_eq!(cached(&dir, &h).unwrap(), b"{}\n");
        assert!(cached(&dir, &[0; 32]).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn survey() -> cip179::SurveyRef {
        cip179::SurveyRef { tx_id: cip179::Hash32::from_hex(&"ab".repeat(32)).unwrap(), index: 3 }
    }

    fn text() -> AnchorText {
        AnchorText { title: "Info: survey".into(), abstract_: "a".into(), motivation: "m".into(), rationale: "r".into() }
    }

    #[test]
    fn anchor_links_the_survey_and_maps_the_cip179_terms() {
        let doc = info_action_anchor(&survey(), &text()).unwrap();
        // what a CIP-179 reader extracts (cip179 crate, independent of this module)
        let link = SurveyLink::from_cip108_anchor(&doc).unwrap();
        assert_eq!(link.survey, survey());
        assert!(link.warnings.is_empty());
        assert!(anchor_context_maps_cip179_terms(&doc));
        // the CIP-108 context: namespaces and every body term of cip-0108.common.jsonld
        let ctx = &doc["@context"];
        assert_eq!(ctx["CIP108"], "https://github.com/cardano-foundation/CIPs/blob/master/CIP-0108/README.md#");
        for term in ["title", "abstract", "motivation", "rationale", "references"] {
            assert!(ctx["body"]["@context"].get(term).is_some(), "{term}");
        }
        assert_eq!(ctx["body"]["@context"]["cip179"]["@id"], "CIP179:link");
        assert_eq!(doc["hashAlgorithm"], "blake2b-256");
        assert_eq!(doc["body"]["cip179"]["surveyIndex"], 3);
        // the bytes parse back to the same document
        let bytes = anchor_bytes(&doc);
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), doc);
        assert_eq!(*bytes.last().unwrap(), b'\n');
    }

    #[test]
    fn hash_is_blake2b_256_of_the_bytes() {
        // RFC 7693 / BLAKE2 reference value of the empty input, 32-byte digest
        assert_eq!(hex::encode(anchor_hash(b"")), "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8");
        // "{}\n", cross-checked with `cardano-cli hash anchor-data --file-binary` (11.0.0.0)
        assert_eq!(hex::encode(anchor_hash(b"{}\n")), "235f39119e6330a32dca23b58e651fcc477c1918f75a100093eee91cf3e9f345");
    }

    #[test]
    fn limits() {
        let mut t = text();
        t.title = "x".repeat(81);
        assert!(info_action_anchor(&survey(), &t).is_err());
        assert!(check_url_len(&"u".repeat(128)).is_ok());
        assert!(check_url_len(&"u".repeat(129)).is_err());
    }
}
