//! Configuration: where the state, the deployment and the devnet are.
//!
//! Every endpoint comes from the variables `devnet/env.sh` exports (`CARDANO_CLI`,
//! `CARDANO_NODE_SOCKET_PATH`, `TESTNET_MAGIC`, `OGMIOS_URL`, `OGMIOS_WS_URL`, `YACI_STORE_URL`,
//! `ADMIN_URL`) and falls back to the devnet's defaults, so `pop` also works without sourcing
//! it. Paths default to this repository (found at build time; `POP_REPO` overrides it).

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

/// The devnet endpoints and tools.
#[derive(Clone, Debug)]
pub struct Net {
    /// `cardano-cli` (devnet/.home/cardano-node/bin/cardano-cli, 11.0.0.0).
    pub cardano_cli: PathBuf,
    /// Node socket.
    pub socket: PathBuf,
    /// Testnet magic.
    pub magic: u32,
    /// Ogmios HTTP JSON-RPC.
    pub ogmios_http: String,
    /// Ogmios WebSocket.
    pub ogmios_ws: String,
    /// Yaci Store API base (`…/api/v1`).
    pub store: String,
    /// yaci-cli admin API.
    pub admin: String,
    /// `aiken` binary.
    pub aiken: PathBuf,
}

/// Paths and endpoints.
#[derive(Clone, Debug)]
pub struct Ctx {
    /// Repository root.
    pub repo: PathBuf,
    /// State directory.
    pub state: PathBuf,
    /// `deployment.json`.
    pub deployment: PathBuf,
    /// Endpoints.
    pub net: Net,
}

fn env_or(name: &str, default: impl Into<String>) -> String {
    std::env::var(name).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.into())
}

impl Ctx {
    /// The configuration from the command line (`--state`, `--deployment`) and the environment.
    pub fn new(state: Option<PathBuf>, deployment: Option<PathBuf>) -> Result<Ctx> {
        let repo = match std::env::var_os("POP_REPO") {
            Some(r) => PathBuf::from(r),
            None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
        };
        let repo = repo.canonicalize().with_context(|| format!("repository root {}", repo.display()))?;
        let state = absolute(&state.unwrap_or_else(|| repo.join("demo/state")))?;
        let deployment = absolute(&deployment.unwrap_or_else(|| repo.join("deploy/deployment.json")))?;
        let devnet = repo.join("devnet");
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
        let magic: u32 = env_or("TESTNET_MAGIC", "42").parse().context("TESTNET_MAGIC")?;
        let net = Net {
            cardano_cli: PathBuf::from(env_or("CARDANO_CLI", devnet.join(".home/cardano-node/bin/cardano-cli").to_string_lossy())),
            socket: PathBuf::from(env_or("CARDANO_NODE_SOCKET_PATH", "/tmp/pop-ydk/local-clusters/default/node/node.sock")),
            magic,
            ogmios_http: env_or("OGMIOS_URL", "http://localhost:1337"),
            ogmios_ws: env_or("OGMIOS_WS_URL", "ws://localhost:1337"),
            store: env_or("YACI_STORE_URL", "http://localhost:8080/api/v1").trim_end_matches('/').to_string(),
            admin: env_or("ADMIN_URL", "http://localhost:10000").trim_end_matches('/').to_string(),
            aiken: PathBuf::from(env_or("AIKEN", home.join(".aiken/bin/aiken").to_string_lossy())),
        };
        Ok(Ctx { repo, state, deployment, net })
    }

    /// Creates the state directory if missing, with a `.gitignore` that keeps its contents (secret
    /// keys among them) out of version control.
    pub fn ensure_state(&self) -> Result<()> {
        std::fs::create_dir_all(&self.state).with_context(|| format!("creating {}", self.state.display()))?;
        let ignore = self.state.join(".gitignore");
        if !ignore.exists() {
            std::fs::write(&ignore, "# pop state: secret keys, credentials, transactions. Never commit.\n*\n")?;
        }
        Ok(())
    }

    /// `<state>/<sub>`, created if missing.
    pub fn dir(&self, sub: &str) -> Result<PathBuf> {
        self.ensure_state()?;
        let d = self.state.join(sub);
        std::fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
        Ok(d)
    }

    /// The Groth16 key directory (`artifacts/keys`); its `attest.vk` is the trusted verifying key
    /// of the accepted deployment (SPEC §8, [`crate::deployment::TrustRoot`]).
    pub fn keys_dir(&self) -> PathBuf {
        self.repo.join("artifacts/keys")
    }

    /// The published blueprint `onchain/plutus.json` (`aiken build` of the sources in `onchain/`,
    /// not audited): the `pop_attest` template and the `issuer_registry` script the tally trusts.
    pub fn published_blueprint(&self) -> PathBuf {
        self.repo.join("onchain/plutus.json")
    }

    /// The directory of `deployment.json`.
    pub fn deploy_dir(&self) -> PathBuf {
        self.deployment.parent().map(Path::to_path_buf).unwrap_or_else(|| self.repo.join("deploy"))
    }
}

/// An absolute version of `p` (relative to the current directory), without requiring it to
/// exist.
pub fn absolute(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    Ok(std::env::current_dir()?.join(p))
}

/// Names of wallets, issuers and holders: `[A-Za-z0-9][A-Za-z0-9_-]{0,63}` (they become
/// directory names).
pub fn check_name(kind: &str, name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
    if !ok {
        bail!("invalid {kind} name {name:?}: use letters, digits, '-' and '_' (at most 64, starting with a letter or digit)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["alice", "gov-id", "drep_1", "A9"] {
            check_name("wallet", ok).unwrap();
        }
        for bad in ["", "-x", "../x", "a b", "a/b", &"x".repeat(65)] {
            assert!(check_name("wallet", bad).is_err(), "{bad}");
        }
    }
}
