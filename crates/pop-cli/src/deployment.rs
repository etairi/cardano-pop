//! `pop setup`, `pop onchain build` and `pop deploy`: the Groth16 keys, the parameterised scripts
//! (`deploy/deployment.json`) and their deployment on the running chain.
//!
//! `onchain build` compiles a copy of `onchain/` (sources plus Aiken's package cache) inside the
//! deploy directory, so the build never writes into the on-chain project, and records a hash of
//! the sources it used. It then applies the `pop_attest` parameters in order (SPEC §6.2:
//! `registry_policy` = the hash of `issuer_registry`, then the verifying key), converts both
//! scripts to cardano-cli envelopes, and cross-checks every hash and address it reports with
//! `cardano-cli` and with its own computation (script hash = BLAKE2b-224(0x03 ‖ script);
//! CIP-19 headers 0x70 / 0xF0 for a testnet script address / reward account).
//!
//! `deploy` publishes both scripts as reference scripts at an always-failing address (nobody
//! can spend them) and registers `pop_attest`'s reward account with a Conway registration
//! certificate, which runs the script's `publish` handler (SPEC §6.2: it accepts only
//! `RegisterCredential`). The UTxO references are recorded in `deployment.json` together with
//! the chain's system start, so they are never used on another chain.
//!
//! **Trust.** `deployment.json` is a record, not a trust root: anyone can hand a tally a record
//! that names another verifier next to the genuine verifying key. SPEC §8 configures the tally
//! with `(VK, pop_attest template, R)`; here those are [`TrustRoot`]: the verifying key
//! `artifacts/keys/attest.vk` and the published blueprint `onchain/plutus.json`, which holds the
//! unapplied `pop_attest` and `issuer_registry` (the `aiken build` of the sources in `onchain/`,
//! which the tally trusts; they have not been audited), both from the repository (`POP_REPO`).
//! [`Deployment::verify_files`] re-derives `R`, the parameters and the applied verifier from
//! them ([`crate::uplc`]) and requires the record and the script files to match; `onchain build`
//! refuses to record scripts that differ from the published blueprint.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, ensure, Context, Result};
use cip179::{AcceptedDeployment, Hash, Hash28, Hash32};
use pop_core::groth16;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::cardano::{self, args, Cli};
use crate::ctx::Ctx;
use crate::wallet::Wallet;

/// [`Deployment::version`].
pub const DEPLOYMENT_VERSION: u32 = 1;

/// The always-failing Plutus V3 script `(program 1.1.0 (lam ctx (error)))` (cardano-cli text
/// envelope `cborHex`); its address holds the reference scripts. Hash verified with cardano-cli
/// in `devnet/verify/e2e.py`.
pub const ALWAYS_FAIL_CBOR_HEX: &str = "46450101002601";
/// Hash of [`ALWAYS_FAIL_CBOR_HEX`].
pub const ALWAYS_FAIL_HASH: &str = "ebb18a12777410738fdeaa77ec0fd582685d677b6b34de9a6e3b6d7e";

/// `deploy/deployment.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deployment {
    /// [`DEPLOYMENT_VERSION`].
    pub version: u32,
    /// When `onchain build` ran.
    pub built_at: String,
    /// `aiken --version`.
    pub aiken_version: String,
    /// The on-chain sources compiled.
    pub sources: Sources,
    /// `circuit_id` of the verifying key (SPEC §2.3, CIP-179 key 9).
    pub circuit_id: Hash32,
    /// The verifying key file (`attest.vk`).
    pub vk_path: PathBuf,
    /// `R`: policy id (= script hash) of `issuer_registry`.
    pub registry_policy: Hash28,
    /// `issuer_registry` (unparameterised).
    pub issuer_registry: RegistryScript,
    /// `pop_attest` applied to `(R, VK)`.
    pub pop_attest: AttestScript,
    /// The applied blueprint.
    pub plutus_json: PathBuf,
    /// Network magic the addresses are for.
    pub network_magic: u32,
    /// Where the scripts are deployed, if they are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<ChainDeployment>,
}

/// Provenance of the compiled sources.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sources {
    /// The on-chain project that was copied.
    pub onchain_dir: PathBuf,
    /// BLAKE2b-256 over `aiken.toml`, `aiken.lock`, `lib/**`, `validators/**` (sorted relative
    /// paths, each as `path ‖ 0x00 ‖ LE8(len) ‖ content`).
    pub blake2b_256: Hash32,
    /// Number of files hashed.
    pub files: usize,
}

/// The registry script.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryScript {
    /// cardano-cli envelope.
    pub script_file: PathBuf,
    /// Script hash (= `registry_policy`).
    pub hash: Hash28,
    /// Script address (testnet, enterprise).
    pub address: String,
    /// Script size in bytes.
    pub size: usize,
}

/// The attestation verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestScript {
    /// cardano-cli envelope.
    pub script_file: PathBuf,
    /// Script hash of the applied script (CIP-179 key 9 `script_hash`).
    pub hash: Hash28,
    /// Hash of the template before parameter application.
    pub template_hash: Hash28,
    /// Reward account (testnet).
    pub reward_address: String,
    /// Script size in bytes.
    pub size: usize,
    /// The two parameters as CBOR hex, in application order.
    pub params_cbor: [String; 2],
}

/// The deployment on one chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainDeployment {
    /// System start of that chain (Ogmios `queryNetwork/startTime`).
    pub system_start: String,
    /// When `deploy` ran.
    pub deployed_at: String,
    /// The wallet that paid.
    pub funder: String,
    /// The always-failing address holding the reference scripts.
    pub reference_address: String,
    /// The reference-script transaction.
    pub reference_tx: String,
    /// `txid#ix` of the `pop_attest` reference script.
    pub pop_attest_ref: String,
    /// `txid#ix` of the `issuer_registry` reference script.
    pub issuer_registry_ref: String,
    /// The stake registration of `pop_attest`'s reward account (`None`: registered before).
    pub stake_registration_tx: Option<String>,
    /// Its deposit.
    pub stake_deposit: u64,
}

impl Deployment {
    /// Loads `ctx.deployment`.
    pub fn load(ctx: &Ctx) -> Result<Deployment> {
        let text = std::fs::read_to_string(&ctx.deployment)
            .with_context(|| format!("{} (run `pop onchain build` first)", ctx.deployment.display()))?;
        let d: Deployment = serde_json::from_str(&text).with_context(|| format!("parsing {}", ctx.deployment.display()))?;
        ensure!(d.version == DEPLOYMENT_VERSION, "unsupported deployment version {}", d.version);
        Ok(d)
    }

    /// Writes `ctx.deployment` atomically.
    pub fn save(&self, ctx: &Ctx) -> Result<()> {
        pop_core::files::write_json(&ctx.deployment, self, false)?;
        Ok(())
    }

    /// The accepted deployment of SPEC §8 for the tally.
    pub fn accepted(&self) -> AcceptedDeployment {
        AcceptedDeployment {
            verifier_script_hash: self.pop_attest.hash,
            circuit_id: self.circuit_id,
            registry_policy: self.registry_policy,
        }
    }

    /// The chain section, checked against the running chain's system start.
    pub fn on_chain(&self, ctx: &Ctx) -> Result<&ChainDeployment> {
        let c =
            self.chain.as_ref().ok_or_else(|| anyhow!("the scripts are not deployed on this chain yet (pop deploy --funder <wallet>)"))?;
        let start = crate::ogmios::start_time(ctx)?;
        ensure!(
            c.system_start == start,
            "deployment.json records a deployment on the chain started {}, but the running chain started {start}: run `pop deploy` again",
            c.system_start
        );
        Ok(c)
    }

    /// Checks this record and its files against the trusted inputs of SPEC §8 ([`TrustRoot::load`]):
    /// see [`Deployment::verify_against`].
    pub fn verify_files(&self, ctx: &Ctx) -> Result<()> {
        let root = TrustRoot::load(ctx)?;
        self.verify_against(&root).with_context(|| {
            format!(
                "{} is not the deployment of the trusted verifying key {} and the published blueprint {}",
                ctx.deployment.display(),
                root.vk_source.display(),
                root.blueprint_source.display()
            )
        })
    }

    /// The accepted-deployment check of SPEC §8 against `root`: `R` is the hash of the
    /// published `issuer_registry` and the registry script file is that script; `circuit_id` is
    /// the trusted key's, and the key at `vk_path` is that key; the `pop_attest` parameters are
    /// `(R, VK)`; and the recorded verifier hash and script file are the published template
    /// applied to them (re-derived with [`crate::uplc::apply_data_params`], never read from the
    /// record). Only then may [`Deployment::accepted`] be used.
    pub fn verify_against(&self, root: &TrustRoot) -> Result<()> {
        let r = root.registry_policy();
        ensure!(self.registry_policy == r, "the registry policy is {}, the published issuer_registry's hash is {r}", self.registry_policy);
        ensure!(self.issuer_registry.hash == r, "issuer_registry.hash {} is not the registry policy {r}", self.issuer_registry.hash);
        ensure!(
            envelope_script_bytes(&self.issuer_registry.script_file)? == root.registry_code,
            "{} is not the published issuer_registry",
            self.issuer_registry.script_file.display()
        );
        let id = Hash(groth16::circuit_id(&root.vk));
        ensure!(self.circuit_id == id, "circuit_id {} is not the trusted verifying key's {id}", self.circuit_id);
        let vk = groth16::read_verifying_key(&self.vk_path).with_context(|| format!("verifying key {}", self.vk_path.display()))?;
        ensure!(Hash(groth16::circuit_id(&vk)) == id, "{} is not the trusted verifying key", self.vk_path.display());
        ensure!(
            self.pop_attest.template_hash == root.template_hash(),
            "pop_attest.template_hash {} is not the published template's {}",
            self.pop_attest.template_hash,
            root.template_hash()
        );
        let (applied, params) = root.verifier()?;
        ensure!(self.pop_attest.params_cbor == params, "the recorded pop_attest parameters are not (R, VK)");
        let hash = plutus_v3_hash(&applied);
        ensure!(
            self.pop_attest.hash == hash,
            "pop_attest.hash {} is not the published template applied to (R, VK), {hash}",
            self.pop_attest.hash
        );
        ensure!(
            envelope_script_bytes(&self.pop_attest.script_file)? == applied,
            "{} is not the published template applied to (R, VK)",
            self.pop_attest.script_file.display()
        );
        Ok(())
    }
}

/// The trusted inputs of the accepted deployment, SPEC §8 `(VK, pop_attest template, R)`.
pub struct TrustRoot {
    /// The verifying key from the trusted setup.
    pub vk: groth16::VerifyingKey,
    /// Where it was read.
    pub vk_source: PathBuf,
    /// The published `issuer_registry` script (CBOR byte string, as a blueprint's `compiledCode`).
    pub registry_code: Vec<u8>,
    /// The published `pop_attest` before parameter application (same form).
    pub template_code: Vec<u8>,
    /// Where both were read.
    pub blueprint_source: PathBuf,
}

/// The `pop_attest` validator in a blueprint (the handlers share one program).
pub const POP_ATTEST_TITLE: &str = "pop_attest.pop_attest.withdraw";
/// The `issuer_registry` validator in a blueprint.
pub const ISSUER_REGISTRY_TITLE: &str = "issuer_registry.issuer_registry.mint";

impl TrustRoot {
    /// `artifacts/keys/attest.vk` and `onchain/plutus.json` of the repository.
    pub fn load(ctx: &Ctx) -> Result<TrustRoot> {
        let vk_source = ctx.keys_dir().join("attest.vk");
        let vk = groth16::read_verifying_key(&vk_source).with_context(|| format!("the trusted verifying key {}", vk_source.display()))?;
        let blueprint_source = ctx.published_blueprint();
        let bp: Value = serde_json::from_slice(
            &std::fs::read(&blueprint_source).with_context(|| format!("the published blueprint {}", blueprint_source.display()))?,
        )
        .with_context(|| format!("parsing {}", blueprint_source.display()))?;
        Ok(TrustRoot {
            vk,
            vk_source,
            registry_code: blueprint_code(&bp, ISSUER_REGISTRY_TITLE)?,
            template_code: blueprint_code(&bp, POP_ATTEST_TITLE)?,
            blueprint_source,
        })
    }

    /// `R`.
    pub fn registry_policy(&self) -> Hash28 {
        plutus_v3_hash(&self.registry_code)
    }

    /// The hash of the unapplied `pop_attest`.
    pub fn template_hash(&self) -> Hash28 {
        plutus_v3_hash(&self.template_code)
    }

    /// The accepted verifier: the template applied to `(R, VK)` (SPEC §6.2 order), and the two
    /// parameters as CBOR hex.
    pub fn verifier(&self) -> Result<(Vec<u8>, [String; 2])> {
        let params = pop_core::plutus::pop_attest_params_cbor_hex(&self.registry_policy().0, &self.vk);
        let cbor = params.iter().map(hex::decode).collect::<std::result::Result<Vec<_>, _>>()?;
        Ok((crate::uplc::apply_data_params(&self.template_code, &cbor)?, params))
    }
}

/// Plutus V3 script hash of a script's serialised bytes (one CBOR byte-string layer around the
/// flat program, as in a blueprint's `compiledCode`): BLAKE2b-224(0x03 ‖ bytes).
pub fn plutus_v3_hash(script: &[u8]) -> Hash28 {
    Hash(pop_core::encoding::blake2b_224(&[&[0x03], script]))
}

/// The script bytes inside a cardano-cli text envelope (whose `cborHex` adds one more CBOR
/// byte-string layer).
pub fn envelope_script_bytes(path: &Path) -> Result<Vec<u8>> {
    let v: Value = serde_json::from_slice(&std::fs::read(path).with_context(|| format!("reading {}", path.display()))?)?;
    let cbor = hex::decode(v.get("cborHex").and_then(Value::as_str).ok_or_else(|| anyhow!("{}: no cborHex", path.display()))?)?;
    match crate::txcbor::decode(&cbor)? {
        crate::txcbor::Item::Bytes(b) => Ok(b),
        _ => bail!("{}: cborHex is not a CBOR byte string", path.display()),
    }
}

/// [`plutus_v3_hash`] of an envelope.
pub fn script_hash_of_envelope(path: &Path) -> Result<Hash28> {
    Ok(plutus_v3_hash(&envelope_script_bytes(path)?))
}

/// CIP-19 bech32 of `header ‖ hash` (testnet `addr_test` / `stake_test`).
pub fn bech32_address(hrp: &str, header: u8, hash: &[u8]) -> Result<String> {
    let mut data = vec![header];
    data.extend_from_slice(hash);
    Ok(bech32::encode::<bech32::Bech32>(bech32::Hrp::parse(hrp)?, &data)?)
}

// ------------------------------------------------------------------------------------- setup

/// `pop setup`: keeps existing keys (the verifying key must stay stable), otherwise runs a
/// Groth16 setup with OS randomness. Prints the circuit_id.
pub fn setup(ctx: &Ctx, check_pk: bool) -> Result<()> {
    let dir = ctx.keys_dir();
    let (pk_path, vk_path) = (dir.join("attest.pk"), dir.join("attest.vk"));
    let vk = if pk_path.exists() && vk_path.exists() {
        let vk = groth16::read_verifying_key(&vk_path)?;
        eprintln!("keeping the existing Groth16 keys in {}", dir.display());
        if check_pk {
            let t = std::time::Instant::now();
            let pk = groth16::read_proving_key(&pk_path)?;
            ensure!(pk.vk == vk, "attest.pk and attest.vk do not belong together");
            eprintln!("attest.pk matches attest.vk (loaded in {:.1}s)", t.elapsed().as_secs_f64());
        }
        vk
    } else if pk_path.exists() || vk_path.exists() {
        bail!("only one of attest.pk / attest.vk exists in {}; refusing to overwrite it", dir.display());
    } else {
        std::fs::create_dir_all(&dir)?;
        eprintln!("running the Groth16 setup with OsRng (toxic waste is discarded)…");
        let t = std::time::Instant::now();
        let (pk, vk) = groth16::setup(&mut rand::rngs::OsRng)?;
        eprintln!("setup took {:.1}s", t.elapsed().as_secs_f64());
        groth16::write_proving_key(&pk_path, &pk)?;
        groth16::write_verifying_key(&vk_path, &vk)?;
        vk
    };
    let vk_json = dir.join("vk.json");
    if !vk_json.exists() {
        write_vk_json(&dir, &vk)?;
    }
    println!("circuit_id: {}", hex::encode(groth16::circuit_id(&vk)));
    Ok(())
}

/// `vk.json` / `vk.plutus.json` as `gen-vectors` writes them.
fn write_vk_json(dir: &Path, vk: &groth16::VerifyingKey) -> Result<()> {
    use pop_core::ToPlutusData;
    let (alpha, beta, gamma, delta, ic) = groth16::vk_to_parts(vk);
    let pvk = pop_core::PlutusVerifyingKey::from_vk(vk);
    let v = json!({
        "description": "Groth16/BLS12-381 verifying key of the pop-core attestation circuit (SPEC §5); points ZCash-compressed",
        "num_public_inputs": ic.len() - 1,
        "alpha": hex::encode(alpha), "beta": hex::encode(beta), "gamma": hex::encode(gamma), "delta": hex::encode(delta),
        "ic": ic.iter().map(hex::encode).collect::<Vec<_>>(),
        "circuit_id": hex::encode(groth16::circuit_id(vk)),
        "plutus_data_cbor": pvk.to_cbor_hex(),
    });
    pop_core::files::write_json(&dir.join("vk.json"), &v, false)?;
    std::fs::write(dir.join("vk.plutus.json"), pvk.to_json_detailed() + "\n")?;
    Ok(())
}

// ------------------------------------------------------------------------------ onchain build

fn aiken(ctx: &Ctx, cwd: &Path, a: &[&str]) -> Result<String> {
    let out = std::process::Command::new(&ctx.net.aiken)
        .args(a)
        .current_dir(cwd)
        .output()
        .with_context(|| format!("running {} (set AIKEN)", ctx.net.aiken.display()))?;
    if !out.status.success() {
        bail!("aiken {} failed:\n{}{}", a.join(" "), String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Copies `src` to `dst` recursively (regular files and directories only).
fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for e in std::fs::read_dir(src).with_context(|| format!("reading {}", src.display()))? {
        let e = e?;
        let ty = e.file_type()?;
        let to = dst.join(e.file_name());
        if ty.is_dir() {
            copy_tree(&e.path(), &to)?;
        } else if ty.is_file() {
            std::fs::copy(e.path(), &to).with_context(|| format!("copying {}", e.path().display()))?;
        }
    }
    Ok(())
}

fn collect_files(root: &Path, rel: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let dir = root.join(rel);
    if dir.is_file() {
        out.push(rel.to_path_buf());
        return Ok(());
    }
    for e in std::fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
        let e = e?;
        let r = rel.join(e.file_name());
        if e.file_type()?.is_dir() {
            collect_files(root, &r, out)?;
        } else {
            out.push(r);
        }
    }
    Ok(())
}

/// [`Sources::blake2b_256`] of an on-chain project.
pub fn sources_hash(root: &Path) -> Result<(Hash32, usize)> {
    let mut files = Vec::new();
    for top in ["aiken.toml", "aiken.lock", "lib", "validators"] {
        collect_files(root, Path::new(top), &mut files)?;
    }
    files.sort();
    let mut buf = Vec::new();
    for f in &files {
        let content = std::fs::read(root.join(f))?;
        buf.extend_from_slice(f.to_string_lossy().as_bytes());
        buf.push(0);
        buf.extend_from_slice(&(content.len() as u64).to_le_bytes());
        buf.extend_from_slice(&content);
    }
    Ok((Hash(pop_core::encoding::blake2b_256(&[&buf])), files.len()))
}

fn blueprint_code(bp: &Value, title: &str) -> Result<Vec<u8>> {
    let v = bp
        .get("validators")
        .and_then(Value::as_array)
        .and_then(|vs| vs.iter().find(|v| v.get("title").and_then(Value::as_str) == Some(title)))
        .ok_or_else(|| anyhow!("blueprint has no validator {title}"))?;
    Ok(hex::decode(v.get("compiledCode").and_then(Value::as_str).ok_or_else(|| anyhow!("{title}: no compiledCode"))?)?)
}

/// `pop onchain build`.
pub fn onchain_build(ctx: &Ctx, onchain: Option<PathBuf>, vk_path: Option<PathBuf>) -> Result<()> {
    let onchain = onchain.unwrap_or_else(|| ctx.repo.join("onchain")).canonicalize().context("on-chain project")?;
    let vk_path = vk_path.unwrap_or_else(|| ctx.keys_dir().join("attest.vk")).canonicalize().context("verifying key (run `pop setup`)")?;
    let deploy = ctx.deploy_dir();
    let work = deploy.join("aiken");
    if work.exists() {
        std::fs::remove_dir_all(&work).with_context(|| format!("removing the previous build in {}", work.display()))?;
    }
    std::fs::create_dir_all(&work)?;
    // sources (and the package cache, so the build needs no network)
    for f in ["aiken.toml", "aiken.lock"] {
        std::fs::copy(onchain.join(f), work.join(f)).with_context(|| format!("copying {f}"))?;
    }
    for d in ["lib", "validators"] {
        copy_tree(&onchain.join(d), &work.join(d))?;
    }
    if onchain.join("build/packages").is_dir() {
        copy_tree(&onchain.join("build/packages"), &work.join("build/packages"))?;
    }
    let (src_hash, src_files) = sources_hash(&onchain)?;
    let (copy_hash, _) = sources_hash(&work)?;
    ensure!(src_hash == copy_hash, "the on-chain sources changed while they were copied; run again");
    let version = aiken(ctx, &work, &["--version"])?.trim().to_string();
    eprintln!("compiling {} ({src_files} files, sources blake2b-256 {src_hash}) with {version}", onchain.display());
    aiken(ctx, &work, &["build"])?;
    let bp: Value = serde_json::from_slice(&std::fs::read(work.join("plutus.json"))?)?;
    let registry_code = blueprint_code(&bp, ISSUER_REGISTRY_TITLE)?;
    let template_code = blueprint_code(&bp, POP_ATTEST_TITLE)?;
    // the tally accepts only the published scripts (TrustRoot), so refuse to record others
    let published = ctx.published_blueprint();
    let pbp: Value =
        serde_json::from_slice(&std::fs::read(&published).with_context(|| format!("the published blueprint {}", published.display()))?)?;
    ensure!(
        blueprint_code(&pbp, ISSUER_REGISTRY_TITLE)? == registry_code && blueprint_code(&pbp, POP_ATTEST_TITLE)? == template_code,
        "the scripts compiled from {} differ from the published blueprint {}: publish them first (`aiken build` in the on-chain project)",
        onchain.display(),
        published.display()
    );
    let registry_policy =
        Hash28::from_hex(aiken(ctx, &work, &["blueprint", "policy", "-m", "issuer_registry", "-v", "issuer_registry"])?.trim())
            .map_err(|e| anyhow!(e))?;
    ensure!(plutus_v3_hash(&registry_code) == registry_policy, "aiken's registry policy differs from BLAKE2b-224(0x03 ‖ script)");
    // parameters, in order: registry_policy, then the verifying key (SPEC §6.2)
    let vk = groth16::read_verifying_key(&vk_path)?;
    let circuit_id = Hash(groth16::circuit_id(&vk));
    let params = pop_core::plutus::pop_attest_params_cbor_hex(&registry_policy.0, &vk);
    std::fs::create_dir_all(work.join("applied"))?;
    aiken(ctx, &work, &["blueprint", "apply", "-m", "pop_attest", "-v", "pop_attest", "-o", "applied/step1.json", &params[0]])?;
    aiken(
        ctx,
        &work,
        &[
            "blueprint",
            "apply",
            "-i",
            "applied/step1.json",
            "-m",
            "pop_attest",
            "-v",
            "pop_attest",
            "-o",
            "applied/plutus.json",
            &params[1],
        ],
    )?;
    std::fs::remove_file(work.join("applied/step1.json"))?;
    let applied: Value = serde_json::from_slice(&std::fs::read(work.join("applied/plutus.json"))?)?;
    let attest_code = blueprint_code(&applied, "pop_attest.pop_attest.withdraw")?;
    let attest_hash = Hash28::from_hex(
        aiken(ctx, &work, &["blueprint", "hash", "-i", "applied/plutus.json", "-m", "pop_attest", "-v", "pop_attest"])?.trim(),
    )
    .map_err(|e| anyhow!(e))?;
    ensure!(plutus_v3_hash(&attest_code) == attest_hash, "aiken's pop_attest hash differs from BLAKE2b-224(0x03 ‖ script)");
    // the derivation the tally repeats (crate::uplc) must give aiken's program byte for byte
    let param_cbor = params.iter().map(hex::decode).collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(
        crate::uplc::apply_data_params(&template_code, &param_cbor)? == attest_code,
        "aiken blueprint apply and pop's own parameter application disagree"
    );
    // cardano-cli envelopes
    let attest_file = deploy.join("pop_attest.plutus");
    let registry_file = deploy.join("issuer_registry.plutus");
    std::fs::write(&attest_file, aiken(ctx, &work, &["blueprint", "convert", "-m", "pop_attest", "-v", "pop_attest", "applied"])?)?;
    std::fs::write(&registry_file, aiken(ctx, &work, &["blueprint", "convert", "-m", "issuer_registry", "-v", "issuer_registry", "."])?)?;
    ensure!(script_hash_of_envelope(&attest_file)? == attest_hash, "the converted pop_attest envelope has another hash");
    ensure!(script_hash_of_envelope(&registry_file)? == registry_policy, "the converted issuer_registry envelope has another hash");
    // addresses, computed and cross-checked with cardano-cli
    let magic = ctx.net.magic;
    let registry_address = bech32_address("addr_test", 0x70, &registry_policy.0)?;
    let reward_address = bech32_address("stake_test", 0xf0, &attest_hash.0)?;
    let cli = Cli::new(ctx);
    let cli_hash = cli.run(args(["hash", "script", "--script-file"]).into_iter().chain([attest_file.clone().into_os_string()]))?;
    ensure!(cli_hash.trim() == attest_hash.to_hex(), "cardano-cli hashes pop_attest to {}", cli_hash.trim());
    let cli_addr = cli.run(args(["conway", "address", "build", "--payment-script-file"]).into_iter().chain([
        registry_file.clone().into_os_string(),
        "--testnet-magic".into(),
        magic.to_string().into(),
    ]))?;
    ensure!(cli_addr.trim() == registry_address, "cardano-cli gives the registry address {}", cli_addr.trim());
    let cli_reward = cli.run(args(["conway", "stake-address", "build", "--stake-script-file"]).into_iter().chain([
        attest_file.clone().into_os_string(),
        "--testnet-magic".into(),
        magic.to_string().into(),
    ]))?;
    ensure!(cli_reward.trim() == reward_address, "cardano-cli gives the reward address {}", cli_reward.trim());
    let ignore = deploy.join(".gitignore");
    if !ignore.exists() {
        std::fs::write(&ignore, "# the build copy of onchain/ (its sources hash is in deployment.json)\naiken/\n")?;
    }
    let previous = Deployment::load(ctx).ok();
    let mut d = Deployment {
        version: DEPLOYMENT_VERSION,
        built_at: crate::time::format_iso8601(crate::time::now_ms()),
        aiken_version: version,
        sources: Sources { onchain_dir: onchain, blake2b_256: src_hash, files: src_files },
        circuit_id,
        vk_path,
        registry_policy,
        issuer_registry: RegistryScript {
            script_file: registry_file,
            hash: registry_policy,
            address: registry_address,
            size: registry_code.len(),
        },
        pop_attest: AttestScript {
            script_file: attest_file,
            hash: attest_hash,
            template_hash: plutus_v3_hash(&template_code),
            reward_address,
            size: attest_code.len(),
            params_cbor: params,
        },
        plutus_json: work.join("applied/plutus.json"),
        network_magic: magic,
        chain: None,
    };
    // keep the chain section only for identical scripts
    if let Some(p) = previous.filter(|p| p.pop_attest.hash == d.pop_attest.hash && p.registry_policy == d.registry_policy) {
        d.chain = p.chain;
    }
    d.save(ctx)?;
    if let Err(e) = d.verify_files(ctx) {
        eprintln!("warning: tallies will not accept this deployment: {e:#}");
    }
    std::fs::remove_dir_all(work.join("build/packages")).ok();
    println!("deployment: {}", ctx.deployment.display());
    println!("registry_policy: {}", d.registry_policy);
    println!("registry_address: {}", d.issuer_registry.address);
    println!("pop_attest_hash: {}", d.pop_attest.hash);
    println!("pop_attest_reward_address: {}", d.pop_attest.reward_address);
    println!("circuit_id: {}", d.circuit_id);
    Ok(())
}

// ------------------------------------------------------------------------------------- deploy

/// The always-failing script envelope in the deploy directory, and its address.
fn always_fail(ctx: &Ctx) -> Result<(PathBuf, String)> {
    let path = ctx.deploy_dir().join("always_fail.plutus");
    let env = json!({"type": "PlutusScriptV3", "description": "(program 1.1.0 (lam ctx (error))): holds reference scripts, never spendable", "cborHex": ALWAYS_FAIL_CBOR_HEX});
    pop_core::files::write_json(&path, &env, false)?;
    ensure!(script_hash_of_envelope(&path)?.to_hex() == ALWAYS_FAIL_HASH, "always-fail script hash");
    Ok((path, bech32_address("addr_test", 0x70, &Hash28::from_hex(ALWAYS_FAIL_HASH).map_err(|e| anyhow!(e))?.0)?))
}

/// `pop deploy --funder <wallet>`.
pub fn deploy(ctx: &Ctx, funder: &str, force: bool) -> Result<()> {
    let mut d = Deployment::load(ctx)?;
    d.verify_files(ctx)?;
    let cli = Cli::new(ctx);
    let start = crate::ogmios::start_time(ctx)?;
    if let Some(c) = &d.chain {
        if c.system_start == start
            && !force
            && cli.utxo(&c.pop_attest_ref)?.is_some()
            && cli.utxo(&c.issuer_registry_ref)?.is_some()
            && cli.stake_address_info(&d.pop_attest.reward_address)?.is_some()
        {
            eprintln!("already deployed on this chain (use --force to deploy again)");
            print_chain(c);
            return Ok(());
        }
    }
    let w = Wallet::load(ctx, funder)?;
    let tx = cardano::tx_dir(ctx, "deploy-params")?;
    let pp_file = tx.join("protocol-parameters.json");
    let pp = cli.protocol_parameters(&pp_file)?;
    let (fail_script, fail_addr) = always_fail(ctx)?;
    let _ = fail_script;
    // 1. reference scripts
    let min_for = |script: &Path| -> Result<u64> {
        cli.min_utxo(&pp_file, &format!("{fail_addr}+0"), &[OsString::from("--tx-out-reference-script-file"), script.into()])
    };
    let attest_min = min_for(&d.pop_attest.script_file)?;
    let registry_min = min_for(&d.issuer_registry.script_file)?;
    let utxos = cli.utxos(&w.address)?;
    let inputs = cardano::select_inputs(&utxos, attest_min + registry_min + 5_000_000)?;
    let mut a: Vec<OsString> = Vec::new();
    for i in &inputs {
        a.extend(args(["--tx-in", &i.txin]));
    }
    a.extend(args(["--tx-out".to_string(), format!("{fail_addr}+{attest_min}"), "--tx-out-reference-script-file".into()]));
    a.push(d.pop_attest.script_file.clone().into());
    a.extend(args(["--tx-out".to_string(), format!("{fail_addr}+{registry_min}"), "--tx-out-reference-script-file".into()]));
    a.push(d.issuer_registry.script_file.clone().into());
    a.extend(args(["--change-address", &w.address]));
    eprintln!("publishing the reference scripts at {fail_addr} ({attest_min} + {registry_min} lovelace)");
    let (ref_tx, _) = cardano::build_sign_submit(ctx, "deploy-refs", &a, &[w.payment_skey()])?;
    let (attest_ref, registry_ref) = (format!("{ref_tx}#0"), format!("{ref_tx}#1"));
    // 2. the verifier's reward account (Conway registration certificate; runs `publish`)
    let deposit =
        pp.get("stakeAddressDeposit").and_then(Value::as_u64).ok_or_else(|| anyhow!("protocol parameters without stakeAddressDeposit"))?;
    let registration = if cli.stake_address_info(&d.pop_attest.reward_address)?.is_some() {
        eprintln!("{} is already registered", d.pop_attest.reward_address);
        None
    } else {
        let dir = cardano::tx_dir(ctx, "deploy-stake-cert")?;
        let cert = dir.join("pop_attest.reg.cert");
        cli.run(
            args(["conway", "stake-address", "registration-certificate", "--stake-script-file"])
                .into_iter()
                .chain([d.pop_attest.script_file.clone().into_os_string()])
                .chain(args(["--key-reg-deposit-amt".to_string(), deposit.to_string(), "--out-file".into()]))
                .chain([cert.clone().into_os_string()]),
        )?;
        // the publish redeemer is ignored by the script (any Data); use Constr 0 []
        let redeemer = cardano::write_cbor(&dir.join("publish-redeemer.cbor"), &pop_core::PlutusData::constr(0, vec![]).to_cbor())?;
        let utxos = cli.utxos(&w.address)?;
        let inputs = cardano::select_inputs(&utxos, deposit + 5_000_000)?;
        let coll = cardano::select_collateral(&utxos)?;
        let mut a: Vec<OsString> = Vec::new();
        for i in &inputs {
            a.extend(args(["--tx-in", &i.txin]));
        }
        a.extend(args(["--tx-in-collateral", &coll.txin, "--certificate-file"]));
        a.push(cert.into());
        a.extend(args([
            "--certificate-tx-in-reference",
            &attest_ref,
            "--certificate-plutus-script-v3",
            "--certificate-reference-tx-in-redeemer-cbor-file",
        ]));
        a.push(redeemer.into());
        a.extend(args(["--change-address", &w.address]));
        eprintln!(
            "registering the reward account {} (deposit {deposit} lovelace; runs pop_attest's publish handler)",
            d.pop_attest.reward_address
        );
        let (id, _) = cardano::build_sign_submit(ctx, "deploy-stake", &a, &[w.payment_skey()])?;
        ensure!(cli.stake_address_info(&d.pop_attest.reward_address)?.is_some(), "the reward account is still not registered");
        Some(id)
    };
    let c = ChainDeployment {
        system_start: start,
        deployed_at: crate::time::format_iso8601(crate::time::now_ms()),
        funder: funder.to_string(),
        reference_address: fail_addr,
        reference_tx: ref_tx,
        pop_attest_ref: attest_ref,
        issuer_registry_ref: registry_ref,
        stake_registration_tx: registration,
        stake_deposit: deposit,
    };
    print_chain(&c);
    d.chain = Some(c);
    d.save(ctx)?;
    Ok(())
}

fn print_chain(c: &ChainDeployment) {
    println!("pop_attest_ref: {}", c.pop_attest_ref);
    println!("issuer_registry_ref: {}", c.issuer_registry_ref);
    if let Some(t) = &c.stake_registration_tx {
        println!("stake_registration_tx: {t}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_addresses() {
        // always-fail: cborHex 46 450101002601 → script bytes 450101002601
        let dir = std::env::temp_dir().join(format!("pop-cli-deploy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("af.plutus");
        std::fs::write(&p, json!({"type": "PlutusScriptV3", "description": "", "cborHex": ALWAYS_FAIL_CBOR_HEX}).to_string()).unwrap();
        assert_eq!(envelope_script_bytes(&p).unwrap(), hex::decode("450101002601").unwrap());
        assert_eq!(script_hash_of_envelope(&p).unwrap().to_hex(), ALWAYS_FAIL_HASH);
        std::fs::remove_dir_all(&dir).unwrap();
        // CIP-19: the devnet bootstrap reward account (stake_test1uzs0…, header 0xe0) round-trips
        let raw = crate::chaindata::reward_account_bytes("stake_test1uzs0r2nae22szlq3ul3h8t4u7rz9dr850mqjh98caddm4zcyfu29p").unwrap();
        assert_eq!(raw[0], 0xe0);
        assert_eq!(
            bech32_address("stake_test", raw[0], &raw[1..]).unwrap(),
            "stake_test1uzs0r2nae22szlq3ul3h8t4u7rz9dr850mqjh98caddm4zcyfu29p"
        );
        assert_eq!(hex::encode(&raw[1..]), "a0f1aa7dca95017c11e7e373aebcf0c4568cf47ec12b94f8eb5bba8b");
    }

    /// ZCash-compressed generators of BLS12-381 G1 and G2.
    const G1: &str = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";
    const G2: &str = "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8";

    /// A verifying key of the circuit's shape (9 IC points) made of generators; `variant`
    /// negates `delta`, so the two keys have different circuit ids.
    fn test_vk(variant: bool) -> groth16::VerifyingKey {
        let (g1, g2) = (hex::decode(G1).unwrap(), hex::decode(G2).unwrap());
        let mut vk = groth16::vk_from_parts(&g1, &g2, &g2, &g2, &vec![g1.clone(); 9]).unwrap();
        if variant {
            vk.delta_g2 = -vk.delta_g2;
        }
        vk
    }

    fn envelope(dir: &Path, name: &str, script: &[u8]) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(
            &p,
            json!({"type": "PlutusScriptV3", "description": "", "cborHex": hex::encode(crate::uplc::cbor_bytes(script))}).to_string(),
        )
        .unwrap();
        p
    }

    /// SPEC §8: the record is accepted only if it is the published template applied to the
    /// trusted `(R, VK)`; a record naming another verifier (an always-succeeding script, a
    /// verifier with another key) next to the genuine key and registry is refused.
    #[test]
    fn the_accepted_deployment_is_re_derived_from_the_trust_root() {
        let dir = std::env::temp_dir().join(format!("pop-cli-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // the template of the uplc fixture takes (ByteArray, Data), the shape of (R, VK)
        let f: Value = serde_json::from_str(include_str!("../testdata/uplc-apply-fixture.json")).unwrap();
        let template = hex::decode(f["template"].as_str().unwrap()).unwrap();
        let registry = hex::decode("450101002601").unwrap();
        let root = TrustRoot {
            vk: test_vk(false),
            vk_source: dir.join("attest.vk"),
            registry_code: registry.clone(),
            template_code: template.clone(),
            blueprint_source: dir.join("plutus.json"),
        };
        groth16::write_verifying_key(&root.vk_source, &root.vk).unwrap();
        let (applied, params) = root.verifier().unwrap();
        let r = root.registry_policy();
        assert_eq!(r.to_hex(), ALWAYS_FAIL_HASH);
        let honest = Deployment {
            version: DEPLOYMENT_VERSION,
            built_at: String::new(),
            aiken_version: String::new(),
            sources: Sources { onchain_dir: PathBuf::new(), blake2b_256: Hash([0; 32]), files: 0 },
            circuit_id: Hash(groth16::circuit_id(&root.vk)),
            vk_path: root.vk_source.clone(),
            registry_policy: r,
            issuer_registry: RegistryScript {
                script_file: envelope(&dir, "registry.plutus", &registry),
                hash: r,
                address: String::new(),
                size: 0,
            },
            pop_attest: AttestScript {
                script_file: envelope(&dir, "attest.plutus", &applied),
                hash: plutus_v3_hash(&applied),
                template_hash: plutus_v3_hash(&template),
                reward_address: String::new(),
                size: applied.len(),
                params_cbor: params.clone(),
            },
            plutus_json: PathBuf::new(),
            network_magic: 42,
            chain: None,
        };
        honest.verify_against(&root).unwrap();
        let err = |d: &Deployment| format!("{:#}", d.verify_against(&root).unwrap_err());
        // an always-succeeding verifier with a matching hash and script file
        // (program 1.1.0 (lam x (con unit ()))): 0010 0100 1 0011 0, filler 01
        let always_ok = crate::uplc::cbor_bytes(&[1, 1, 0, 0x24, 0x99]);
        assert_eq!(crate::uplc::apply_data_params(&always_ok, &[]).unwrap(), always_ok);
        let mut d = honest.clone();
        d.pop_attest.script_file = envelope(&dir, "rogue.plutus", &always_ok);
        d.pop_attest.hash = plutus_v3_hash(&always_ok);
        assert!(err(&d).contains("not the published template applied"), "{}", err(&d));
        // the same with only the file swapped (hash left honest)
        let mut d = honest.clone();
        d.pop_attest.script_file = envelope(&dir, "rogue2.plutus", &always_ok);
        assert!(err(&d).contains("is not the published template applied"));
        // the genuine template applied to another key, recorded with that key's circuit id
        let other = TrustRoot { vk: test_vk(true), ..root_clone(&root) };
        let (applied2, params2) = other.verifier().unwrap();
        let mut d = honest.clone();
        d.circuit_id = Hash(groth16::circuit_id(&other.vk));
        d.pop_attest.hash = plutus_v3_hash(&applied2);
        d.pop_attest.params_cbor = params2;
        d.pop_attest.script_file = envelope(&dir, "other-key.plutus", &applied2);
        assert!(err(&d).contains("is not the trusted verifying key's"));
        // another registry
        let mut d = honest.clone();
        d.registry_policy = Hash([7; 28]);
        assert!(err(&d).contains("published issuer_registry's hash"));
        // a stale parameter record
        let mut d = honest.clone();
        d.pop_attest.params_cbor[0] = "581c".to_string() + &"00".repeat(28);
        assert!(err(&d).contains("parameters are not (R, VK)"));
        // the key file at vk_path is another key
        let mut d = honest.clone();
        d.vk_path = dir.join("other.vk");
        groth16::write_verifying_key(&d.vk_path, &other.vk).unwrap();
        assert!(err(&d).contains("is not the trusted verifying key"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn root_clone(r: &TrustRoot) -> TrustRoot {
        TrustRoot {
            vk: r.vk.clone(),
            vk_source: r.vk_source.clone(),
            registry_code: r.registry_code.clone(),
            template_code: r.template_code.clone(),
            blueprint_source: r.blueprint_source.clone(),
        }
    }
}
