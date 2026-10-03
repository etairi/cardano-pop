//! `gen-vectors`: test vectors for the on-chain verifier and the other components.
//!
//! ```text
//! cargo run --release -p pop-core --bin gen-vectors -- [--artifacts DIR] [--fresh] [--no-aiken-check] [--keep-tmp]
//! ```
//!
//! 1. Loads the Groth16 keys from `<artifacts>/keys/attest.{pk,vk}`, or runs the setup with
//!    `OsRng` and writes them (plus `vk.json`).
//! 2. Loads (or, with `--fresh` or when absent, creates with `OsRng`) a sample issuer, holder and
//!    credential under `<artifacts>/vectors/sample/` (with the PAV state and the issuance
//!    request). The issuer is drawn until its `H(ipk)` hint has at least two skips. A sample
//!    from before SPEC v1.1 (other `H(ipk)`) no longer verifies: use `--fresh`.
//! 3. Registers the sample issuer ([`Registration`]: datum with the issuer's authorization as
//!    `info`, `Register { seed, prf_hint }`) and attests for a fixed sample `survey_ref` (chosen
//!    so that its `H(ctx)` hint has skips), `kh` and `today` = 2026-10-02; verifies everything
//!    natively.
//! 4. Writes `<artifacts>/vectors/attestation.json`, `redeemer.json` / `issuer_datum.json` /
//!    `register_redeemer.json` (cardano-cli detailed schema) and the Aiken constants module
//!    `vectors_generated.ak`, including negative variants (wrong today, wrong voter,
//!    nullifier + q, the copycat base −H(ipk) at registration) and extra hash-to-curve hint
//!    cases.
//! 5. Unless `--no-aiken-check`: copies the module into a scratch Aiken project under
//!    `<artifacts>/tmp/`, runs `aiken fmt --check` on it and `aiken check` with an independent
//!    builtins-only implementation of the hint verification (`H(ctx)` and `H(ipk)`), the
//!    statement digest, the asset name, `circuit_id`, the Groth16 equation and the CBOR of the
//!    records; then deletes the scratch project (unless `--keep-tmp`).
//!
//! All randomness is `OsRng`: the vectors change on every run (except the keys and the sample
//! credential when they are reused), but are always mutually consistent.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, ensure, Context, Result};
use num_bigint::BigUint;
use pop_core::attestation::{create_attestation, public_inputs_from_chain, verify_attestation, AttestationRequest};
use pop_core::consts::{q, DAY_MS, Q_DEC, T_ASSET, T_CTX, T_H2C, T_IPK, T_STMT};
use pop_core::credential::{issuer_prf_base_input, Credential};
use pop_core::encoding::{blake2b_224, blake2b_256, fq_to_be32, fq_to_dec, fq_to_le32};
use pop_core::files::JsonFile;
use pop_core::groth16::{
    circuit_id, prepare, read_proving_key, read_verifying_key, setup, verify, vk_to_parts, write_proving_key, write_verifying_key,
    ProvingKey, VerifyingKey,
};
use pop_core::h2c::{hash_to_curve_b256_with_hint, verify_hint, H2CHint};
use pop_core::issuance::{issue, HolderSecrets, IssuePolicy, IssueRequest, IssuerPublic, IssuerSecret, MockPav, RequestedAttributes};
use pop_core::plutus::{redeemer_to_plutus, Attestation, IssuerDatum, OutputReference, PlutusVerifyingKey, ToPlutusData};
use pop_core::registry::{check_register_datum, Registration};
use pop_core::statement::{ctx_bytes, day_bounds_ms, days_from_civil, statement, Date, SurveyRef};
use rand::rngs::OsRng;
use serde_json::json;

struct Args {
    artifacts: PathBuf,
    fresh: bool,
    aiken_check: bool,
    keep_tmp: bool,
}

fn parse_args() -> Result<Args> {
    let default = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../artifacts");
    let mut args = Args { artifacts: default, fresh: false, aiken_check: true, keep_tmp: false };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--artifacts" => args.artifacts = PathBuf::from(it.next().context("--artifacts needs a value")?),
            "--fresh" => args.fresh = true,
            "--no-aiken-check" => args.aiken_check = false,
            "--keep-tmp" => args.keep_tmp = true,
            "-h" | "--help" => {
                println!("usage: gen-vectors [--artifacts DIR] [--fresh] [--no-aiken-check] [--keep-tmp]");
                std::process::exit(0);
            }
            other => bail!("unknown argument {other}"),
        }
    }
    std::fs::create_dir_all(&args.artifacts)?;
    args.artifacts = args.artifacts.canonicalize()?;
    Ok(args)
}

// ---------------------------------------------------------------------------------------------
// Keys and sample data
// ---------------------------------------------------------------------------------------------

fn load_or_setup_keys(dir: &Path) -> Result<(ProvingKey, VerifyingKey)> {
    std::fs::create_dir_all(dir)?;
    let (pk_path, vk_path) = (dir.join("attest.pk"), dir.join("attest.vk"));
    let (pk, vk) = if pk_path.exists() && vk_path.exists() {
        let t = std::time::Instant::now();
        let pk = read_proving_key(&pk_path)?;
        let vk = read_verifying_key(&vk_path)?;
        ensure!(pk.vk == vk, "attest.pk and attest.vk do not belong together");
        eprintln!("loaded Groth16 keys from {} ({:.2?})", dir.display(), t.elapsed());
        (pk, vk)
    } else {
        let t = std::time::Instant::now();
        let (pk, vk) = setup(&mut OsRng)?;
        eprintln!("Groth16 setup with OsRng: {:.2?}; writing {}", t.elapsed(), dir.display());
        write_proving_key(&pk_path, &pk)?;
        write_verifying_key(&vk_path, &vk)?;
        (pk, vk)
    };
    // vk.json: everything the other components need about the key
    let (alpha, beta, gamma, delta, ic) = vk_to_parts(&vk);
    let pvk = PlutusVerifyingKey::from_vk(&vk);
    let vk_json = json!({
        "description": "Groth16/BLS12-381 verifying key of the pop-core attestation circuit (SPEC §5); points ZCash-compressed",
        "num_public_inputs": ic.len() - 1,
        "alpha": hex::encode(alpha),
        "beta": hex::encode(beta),
        "gamma": hex::encode(gamma),
        "delta": hex::encode(delta),
        "ic": ic.iter().map(hex::encode).collect::<Vec<_>>(),
        "circuit_id": hex::encode(circuit_id(&vk)),
        "plutus_data_cbor": pvk.to_plutus_data().to_cbor_hex(),
    });
    std::fs::write(dir.join("vk.json"), serde_json::to_string_pretty(&vk_json)? + "\n")?;
    std::fs::write(dir.join("vk.plutus.json"), pvk.to_plutus_data().to_json_detailed() + "\n")?;
    Ok((pk, vk))
}

struct Sample {
    issuer: IssuerSecret,
    holder: HolderSecrets,
    credential: Credential,
}

fn write_json<T: serde::Serialize>(p: &Path, v: &T) -> Result<()> {
    std::fs::write(p, serde_json::to_string_pretty(v)? + "\n").with_context(|| format!("writing {}", p.display()))
}

fn load_or_create_sample(dir: &Path, fresh: bool, issued_on: u32) -> Result<Sample> {
    std::fs::create_dir_all(dir)?;
    let files = ["issuer.secret.json", "holder.secret.json", "credential.json"].map(|f| dir.join(f));
    if !fresh && files.iter().all(|f| f.exists()) {
        let s = Sample {
            issuer: IssuerSecret::load(&files[0])?,
            holder: HolderSecrets::load(&files[1])?,
            credential: Credential::load(&files[2])?,
        };
        ensure!(s.credential.issuer_pk == s.issuer.pk, "sample credential is from another issuer");
        s.credential
            .verify_for_holder(&s.holder.pk, &s.holder.prf_key)
            .context("the sample credential does not certify the sample holder under this SPEC's H(ipk); rerun with --fresh")?;
        eprintln!("reusing the sample issuer/holder/credential in {}", dir.display());
        return Ok(s);
    }
    // an issuer whose H(ipk) hint has at least two skips, so that the Register vector exercises
    // the skip proofs (as the sample survey's H(ctx) hint does); about 4 draws on average
    let issuer = loop {
        let issuer = IssuerSecret::generate(&mut OsRng);
        if issuer.public().prf_hint()?.counter >= 2 {
            break issuer;
        }
    };
    let holder = HolderSecrets::generate(&mut OsRng);
    let attrs = RequestedAttributes { name: "Sample Holder".into(), date_of_birth: Date::parse("1990-05-17")?, citizenship: 2 };
    let req = IssueRequest::new(&holder, &issuer.pk, attrs, "sample-id:0001", &mut OsRng);
    // a fresh oracle: the previous sample's state (possibly a SPEC v1 file) is discarded
    let pav_path = dir.join("pav.json");
    if pav_path.exists() {
        std::fs::remove_file(&pav_path)?;
    }
    let mut pav = MockPav::open(&pav_path)?;
    // issue() saves the PAV state before it returns the credential
    let credential = issue(&issuer, &req, &mut pav, IssuePolicy { today: issued_on, validity_days: 365 }, &mut OsRng)?;
    issuer.save(&files[0])?;
    holder.save(&files[1])?;
    credential.save(&files[2])?;
    issuer.public().save(&dir.join("issuer.public.json"))?;
    req.save(&dir.join("issue_request.json"))?;
    eprintln!("created a fresh sample issuer/holder/credential in {}", dir.display());
    Ok(Sample { issuer, holder, credential })
}

/// The first `B256(tag ‖ LE4(i))`, `i = 0, 1, …`, whose survey (index 0) has an `H(ctx)` hint
/// with `counter == want`.
fn survey_with_counter(tag: &[u8], want: u32) -> Result<(SurveyRef, H2CHint)> {
    for i in 0u32..10_000 {
        let tx_id = blake2b_256(&[tag, &i.to_le_bytes()]);
        let s = SurveyRef { tx_id, index: 0 };
        let (_, h) = hash_to_curve_b256_with_hint(&ctx_bytes(&s))?;
        if h.counter == want {
            return Ok((s, h));
        }
    }
    bail!("no survey with counter {want} found")
}

// ---------------------------------------------------------------------------------------------
// Aiken constants module (formatted as `aiken fmt` does: 80 columns, see the probe in the
// measurements doc)
// ---------------------------------------------------------------------------------------------

struct Ak {
    out: String,
}

impl Ak {
    fn new(header: &[&str]) -> Self {
        let mut out = String::new();
        for l in header {
            out.push_str(&format!("//// {l}\n").replace("//// \n", "////\n"));
        }
        Ak { out }
    }

    fn def(&mut self, doc: &str, name: &str, ty: &str, value_lines: Vec<String>, atom: bool) {
        self.out.push('\n');
        for l in doc.lines() {
            self.out.push_str(&format!("/// {l}\n"));
        }
        let head = format!("pub const {name}: {ty} =");
        if atom {
            let v = &value_lines[0];
            if head.len() + 1 + v.len() <= 80 {
                self.out.push_str(&format!("{head} {v}\n"));
            } else {
                self.out.push_str(&format!("{head}\n  {v}\n"));
            }
            return;
        }
        // lists
        let flat = format!("[{}]", value_lines.join(", "));
        if head.len() + 1 + flat.len() <= 80 {
            self.out.push_str(&format!("{head} {flat}\n"));
        } else if 2 + flat.len() <= 80 {
            self.out.push_str(&format!("{head}\n  {flat}\n"));
        } else {
            self.out.push_str(&format!("{head}\n  [\n"));
            for v in &value_lines {
                self.out.push_str(&format!("    {v},\n"));
            }
            self.out.push_str("  ]\n");
        }
    }

    fn bytes(&mut self, doc: &str, name: &str, b: &[u8]) {
        self.def(doc, name, "ByteArray", vec![format!("#\"{}\"", hex::encode(b))], true);
    }

    fn int(&mut self, doc: &str, name: &str, v: impl std::fmt::Display) {
        self.def(doc, name, "Int", vec![v.to_string()], true);
    }

    fn ints<T: std::fmt::Display>(&mut self, doc: &str, name: &str, vs: &[T]) {
        self.def(doc, name, "List<Int>", vs.iter().map(|v| v.to_string()).collect(), false);
    }

    fn bytes_list(&mut self, doc: &str, name: &str, vs: &[Vec<u8>]) {
        self.def(doc, name, "List<ByteArray>", vs.iter().map(|b| format!("#\"{}\"", hex::encode(b))).collect(), false);
    }

    fn hint(&mut self, prefix: &str, h: &H2CHint) {
        self.int("", &format!("{prefix}_counter"), h.counter);
        self.ints("", &format!("{prefix}_skips"), &h.skips);
        for (n, v) in [("x", &h.x), ("x2", &h.x2), ("y2", &h.y2), ("x4", &h.x4), ("y4", &h.y4), ("x8", &h.x8), ("y8", &h.y8)] {
            self.int("", &format!("{prefix}_{n}"), v);
        }
    }
}

fn dec(v: &BigUint) -> String {
    v.to_str_radix(10)
}

fn hint_json(h: &H2CHint) -> serde_json::Value {
    serde_json::to_value(h).expect("serializable")
}

// ---------------------------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------------------------

fn main() -> Result<()> {
    let args = parse_args()?;
    let keys_dir = args.artifacts.join("keys");
    let vec_dir = args.artifacts.join("vectors");
    std::fs::create_dir_all(&vec_dir)?;

    let (pk, vk) = load_or_setup_keys(&keys_dir)?;
    let pvk = prepare(&vk);
    let today = days_from_civil(2026, 10, 2) as u32;
    let sample = load_or_create_sample(&vec_dir.join("sample"), args.fresh, today - 1)?;

    // registry entry of the sample issuer (SPEC §6.1): Register { seed, prf_hint }, the datum with
    // H(ipk) and the issuer's authorization of (asset_name, admin) as info
    let seed = OutputReference { transaction_id: blake2b_256(&[b"pop-core sample registry seed"]), output_index: 0 };
    let admin = blake2b_224(&[b"pop-core sample registry admin"]);
    let registration = Registration::new(&sample.issuer, seed, &admin, &mut OsRng)?;
    registration.check()?;
    let asset_name = registration.asset_name;
    let datum: IssuerDatum = registration.datum.clone();
    let prf_hint: H2CHint = registration.prf_hint().context("Register redeemer")?.clone();
    let register_input = issuer_prf_base_input(&sample.issuer.pk);
    ensure!(register_input == [T_IPK, &fq_to_le32(&sample.issuer.pk.x)[..]].concat());
    ensure!(verify_hint(&register_input, &prf_hint) == Some((datum.prf_base_x.clone(), datum.prf_base_y.clone())));
    let issuer_public: IssuerPublic = datum.issuer_public()?; // the off-chain trust check
    ensure!(issuer_public == sample.issuer.public());
    ensure!(datum.authorization_ok(&asset_name));
    // NEGATIVE: the copycat base −H(ipk) = (q − x, y), refused by Register whatever the hint
    let mut copycat = datum.clone();
    copycat.prf_base_x = (q() - &datum.prf_base_x) % q();
    copycat.info = b"copycat".to_vec();
    ensure!(check_register_datum(&copycat, &prf_hint).is_err());

    // the sample survey: its H(ctx) hint has two skips, to exercise the skip proofs
    let (survey, main_hint) = survey_with_counter(b"pop-core sample survey", 2)?;
    let voter = blake2b_224(&[b"pop-core sample voter key"]);
    let request = AttestationRequest { survey, voter, today, issuer_asset_name: asset_name };
    let t = std::time::Instant::now();
    let (att, public) = create_attestation(&pk, &sample.credential, &sample.holder, &request, &mut OsRng)?;
    eprintln!("attestation proved in {:.2?}", t.elapsed());
    ensure!(att.h2c == main_hint);
    verify_attestation(&pvk, &att, &datum)?;
    let inputs = public.public_inputs();
    ensure!(inputs == public_inputs_from_chain(&att, &datum)?);
    ensure!(verify(&vk, &inputs, &att.proof()?)?);
    let st = statement(&survey, &voter);
    let ctx = ctx_bytes(&survey);
    let (lower_ms, upper_ms) = day_bounds_ms(today);

    // negative variants: same proof, one field changed
    let mut wrong_today = att.clone();
    wrong_today.today += 1;
    let mut wrong_voter = att.clone();
    wrong_voter.voter = blake2b_224(&[b"pop-core another voter key"]);
    let mut null_plus_q = att.clone();
    null_plus_q.nullifier = &att.nullifier + q();
    for (name, bad) in [("wrong_today", &wrong_today), ("wrong_voter", &wrong_voter), ("nullifier_plus_q", &null_plus_q)] {
        ensure!(verify_attestation(&pvk, bad, &datum).is_err(), "negative variant {name} must not verify");
    }
    // the public inputs each variant leads to (nullifier + q: the integer the script would feed to
    // bls12_381_G1_scalarMul if it skipped the range check)
    let inputs_dec = |a: &Attestation| -> Result<Vec<String>> {
        let survey = SurveyRef::new(a.survey_tx_id, a.survey_index)?;
        Ok(vec![
            dec(&datum.ipk_x),
            fq_to_dec(&statement(&survey, &a.voter)),
            dec(&a.nullifier),
            dec(&datum.prf_base_x),
            dec(&datum.prf_base_y),
            dec(&a.h2c.x8),
            dec(&a.h2c.y8),
            a.today.to_string(),
        ])
    };
    let main_inputs_dec: Vec<String> = inputs.iter().map(fq_to_dec).collect();
    ensure!(main_inputs_dec == inputs_dec(&att)?);

    // extra hash-to-curve cases: counters 0..=4
    let mut h2c_cases = Vec::new();
    for want in 0..=4u32 {
        let (s, h) = survey_with_counter(b"pop-core h2c case", want)?;
        h2c_cases.push((s, ctx_bytes(&s), h));
    }

    // ------------------------------------------------------------------ attestation.json
    let redeemer = redeemer_to_plutus(std::slice::from_ref(&att))?;
    let pvk_plutus = PlutusVerifyingKey::from_vk(&vk);
    let (alpha, beta, gamma, delta, ic) = vk_to_parts(&vk);
    let neg = |a: &Attestation, expect: &str| -> Result<serde_json::Value> {
        Ok(json!({
            "expect": expect,
            "attestation": a,
            "attestation_cbor": a.to_plutus_data().to_cbor_hex(),
            "redeemer_cbor": redeemer_to_plutus(std::slice::from_ref(a))?.to_cbor_hex(),
            "public_inputs": inputs_dec(a)?,
        }))
    };
    let doc = json!({
        "spec": "docs/SPEC.md (PoC v1.2)",
        "generator": "cargo run --release -p pop-core --bin gen-vectors",
        "generated_at_unix_s": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs(),
        "q": Q_DEC,
        "vk": {
            "alpha": hex::encode(alpha), "beta": hex::encode(beta), "gamma": hex::encode(gamma), "delta": hex::encode(delta),
            "ic": ic.iter().map(hex::encode).collect::<Vec<_>>(),
            "circuit_id": hex::encode(circuit_id(&vk)),
            "plutus_data_cbor": pvk_plutus.to_plutus_data().to_cbor_hex(),
        },
        "issuer": {
            "public": issuer_public,
            "registry_seed": seed,
            "asset_name": hex::encode(asset_name),
            "datum": {
                "ipk_x": dec(&datum.ipk_x), "ipk_y": dec(&datum.ipk_y),
                "prf_base_x": dec(&datum.prf_base_x), "prf_base_y": dec(&datum.prf_base_y),
                "revocation_root": dec(&datum.revocation_root),
                "admin": hex::encode(&datum.admin), "info": hex::encode(&datum.info),
            },
            "info_is": "the issuer's authorization: zkbk Schnorr signature (s LE32 ‖ e) on T_AUTH ‖ asset_name ‖ admin (SPEC §3.1)",
            "datum_cbor": datum.to_plutus_data().to_cbor_hex(),
            "datum_json_file": "issuer_datum.json",
        },
        "registry_register": {
            "seed": seed,
            "asset_name": hex::encode(asset_name),
            "admin": hex::encode(admin),
            "info": hex::encode(&datum.info),
            "h2c_input": hex::encode(&register_input),
            "h2c_input_is": "T_IPK ‖ LE32(ipk_x)",
            "prf_hint": hint_json(&prf_hint),
            "datum_cbor": datum.to_plutus_data().to_cbor_hex(),
            "mint_redeemer_cbor": registration.redeemer.to_cbor_hex(),
            "mint_redeemer_json_file": "register_redeemer.json",
            "negative": {
                "copycat_minus_h": {
                    "expect": "Register fails: prf_base = −H(ipk) is not what any hint for T_IPK ‖ LE32(ipk_x) verifies to (the other-root hint fails the root-sign check)",
                    "prf_base_x": dec(&copycat.prf_base_x), "prf_base_y": dec(&copycat.prf_base_y),
                    "datum_cbor": copycat.to_plutus_data().to_cbor_hex(),
                },
            },
        },
        "survey": {"tx_id": hex::encode(survey.tx_id), "index": survey.index, "ctx_bytes": hex::encode(&ctx)},
        "h_ctx": {"x": dec(&main_hint.x8), "y": dec(&main_hint.y8)},
        "voter": hex::encode(voter),
        "today": today,
        "validity_interval_ms": {"lower_inclusive": lower_ms, "upper_exclusive": upper_ms, "day_ms": DAY_MS},
        "statement": fq_to_dec(&st),
        "nullifier_be32": hex::encode(fq_to_be32(&public.nullifier)),
        "public_inputs": main_inputs_dec,
        "attestation": att,
        "attestation_cbor": att.to_plutus_data().to_cbor_hex(),
        "redeemer_cbor": redeemer.to_cbor_hex(),
        "redeemer_json_file": "redeemer.json",
        "negative": {
            "wrong_today": neg(&wrong_today, "Groth16 check fails (today is a public input); also the validity interval must contain today+1")?,
            "wrong_voter": neg(&wrong_voter, "Groth16 check fails (the statement binds the voter)")?,
            "nullifier_plus_q": neg(&null_plus_q, "range check 0 <= nullifier < q fails; without it the pairing check would PASS because scalarMul reduces mod q")?,
        },
        "h2c_cases": h2c_cases.iter().map(|(s, c, h)| json!({
            "survey": {"tx_id": hex::encode(s.tx_id), "index": s.index},
            "ctx_bytes": hex::encode(c), "hint": hint_json(h),
        })).collect::<Vec<_>>(),
    });
    write_json(&vec_dir.join("attestation.json"), &doc)?;
    std::fs::write(vec_dir.join("redeemer.json"), redeemer.to_json_detailed() + "\n")?;
    std::fs::write(vec_dir.join("issuer_datum.json"), datum.to_plutus_data().to_json_detailed() + "\n")?;
    std::fs::write(vec_dir.join("register_redeemer.json"), registration.redeemer.to_json_detailed() + "\n")?;

    // ------------------------------------------------------------------ vectors_generated.ak
    let mut ak = Ak::new(&[
        "GENERATED by pop-core gen-vectors (crates/pop-core/src/bin/gen_vectors.rs); do not edit.",
        "",
        "SPEC v1.2. One attestation (SPEC §5-§6) under the Groth16 key of artifacts/keys",
        "(BLS12-381, ZCash-compressed points), the Register vector of its issuer's registry entry",
        "(SPEC §6.1: seed, H(ipk) hint, datum, mint redeemer), the public inputs in SPEC §5.2",
        "order, negative variants and extra hash-to-curve hint cases. Integers are canonical (in",
        "[0, q)) unless stated otherwise.",
    ]);
    ak.int("BLS12-381 scalar field modulus q = Jubjub base field.", "q", Q_DEC);
    ak.bytes("SPEC §2.1 domain tags.", "t_h2c", T_H2C);
    ak.bytes("", "t_ctx", T_CTX);
    ak.bytes("", "t_ipk", T_IPK);
    ak.bytes("", "t_stmt", T_STMT);
    ak.bytes("", "t_asset", T_ASSET);
    // VK
    ak.bytes("Verifying key (pop_attest parameter `vk`).", "vk_alpha", &alpha);
    ak.bytes("", "vk_beta", &beta);
    ak.bytes("", "vk_gamma", &gamma);
    ak.bytes("", "vk_delta", &delta);
    ak.bytes_list("ic_0 .. ic_8 (len = number of public inputs + 1 = 9).", "vk_ic", &ic.iter().map(|p| p.to_vec()).collect::<Vec<_>>());
    ak.bytes("serialise_data(VerifyingKey { alpha, beta, gamma, delta, ic }).", "vk_cbor", &pvk_plutus.to_plutus_data().to_cbor());
    ak.bytes("circuit_id = B256(alpha ‖ beta ‖ gamma ‖ delta ‖ BE2(8) ‖ ic_0 ‖ … ‖ ic_8).", "circuit_id", &circuit_id(&vk));
    // registry entry: the Register vector (SPEC §6.1)
    ak.bytes(
        "Register vector (SPEC §6.1): seed output reference of Register { seed, prf_hint }.",
        "registry_register_seed_tx_id",
        &seed.transaction_id,
    );
    ak.int("", "registry_register_seed_index", seed.output_index);
    ak.bytes("The H(ipk) input T_IPK ‖ LE32(ipk_x) (49 bytes).", "registry_register_input", &register_input);
    ak.hint("registry_register_prf_hint", &prf_hint);
    ak.bytes("serialise_data(prf_hint).", "registry_register_prf_hint_cbor", &prf_hint.to_cbor());
    ak.bytes(
        "serialise_data(RegistryMint.Register { seed, prf_hint }): the mint redeemer.",
        "registry_register_mint_cbor",
        &registration.redeemer.to_cbor(),
    );
    ak.bytes("NFT asset name = B256(T_ASSET ‖ seed.transaction_id ‖ BE2(seed.output_index)).", "registry_register_asset_name", &asset_name);
    ak.bytes("The datum's admin (28 bytes; must sign Register).", "registry_register_admin", &admin);
    ak.bytes(
        "The datum's info: the issuer's authorization, zkbk Schnorr signature (s LE32 ‖ e)\non T_AUTH ‖ asset_name ‖ admin (SPEC §3.1; not checked on-chain).",
        "registry_register_info",
        &datum.info,
    );
    ak.bytes("serialise_data(IssuerDatum { .. }) of the entry (fields: issuer_*).", "registry_register_datum_cbor", &datum.to_cbor());
    ak.int(
        "NEGATIVE: the copycat base −H(ipk) = (q − prf_base_x, prf_base_y); Register must fail.",
        "registry_register_neg_minus_h_prf_base_x",
        dec(&copycat.prf_base_x),
    );
    ak.int("", "registry_register_neg_minus_h_prf_base_y", dec(&copycat.prf_base_y));
    ak.bytes(
        "serialise_data of the copycat datum (that base, info = \"copycat\").",
        "registry_register_neg_minus_h_datum_cbor",
        &copycat.to_cbor(),
    );
    // issuer datum fields (the same entry)
    ak.bytes("Issuer NFT asset name (= registry_register_asset_name).", "issuer_asset_name", &asset_name);
    ak.int("IssuerDatum fields.", "issuer_ipk_x", dec(&datum.ipk_x));
    ak.int("", "issuer_ipk_y", dec(&datum.ipk_y));
    ak.int("", "issuer_prf_base_x", dec(&datum.prf_base_x));
    ak.int("", "issuer_prf_base_y", dec(&datum.prf_base_y));
    ak.int("", "issuer_revocation_root", dec(&datum.revocation_root));
    ak.bytes("", "issuer_admin", &datum.admin);
    ak.bytes("", "issuer_info", &datum.info);
    ak.bytes("serialise_data(IssuerDatum { .. }).", "issuer_datum_cbor", &datum.to_plutus_data().to_cbor());
    // attestation
    ak.bytes("Attestation (redeemer entry) fields.", "att_survey_tx_id", &att.survey_tx_id);
    ak.int("", "att_survey_index", att.survey_index);
    ak.bytes("", "att_issuer", &att.issuer);
    ak.bytes("", "att_voter", &att.voter);
    ak.int("", "att_today", att.today);
    ak.int("", "att_nullifier", dec(&att.nullifier));
    ak.bytes("", "att_proof_a", &att.proof_a);
    ak.bytes("", "att_proof_b", &att.proof_b);
    ak.bytes("", "att_proof_c", &att.proof_c);
    ak.hint("h2c", &att.h2c);
    ak.bytes("serialise_data(Attestation { .. }).", "attestation_cbor", &att.to_plutus_data().to_cbor());
    ak.bytes("serialise_data([Attestation { .. }]) (the withdraw redeemer).", "redeemer_cbor", &redeemer.to_cbor());
    ak.bytes("ctx_bytes = T_CTX ‖ survey_tx_id ‖ BE2(survey_index).", "ctx_bytes", &ctx);
    ak.int("statement = int_le(B256(T_STMT ‖ survey_tx_id ‖ BE2(survey_index) ‖ voter)[0..31]).", "statement", fq_to_dec(&st));
    ak.ints(
        "Public inputs: ipk.x, statement, nullifier, H(ipk).x, H(ipk).y, H(ctx).x, H(ctx).y, today.",
        "public_inputs",
        &main_inputs_dec,
    );
    ak.int("Validity interval: lower bound >= today * D (POSIX ms).", "validity_lower_ms", lower_ms);
    ak.int("Validity interval: upper bound (exclusive) <= (today + 1) * D.", "validity_upper_ms", upper_ms);
    // negative variants
    ak.int("NEGATIVE: today + 1 with the same proof (Groth16 fails).", "neg_wrong_today_today", wrong_today.today);
    ak.ints("", "neg_wrong_today_public_inputs", &inputs_dec(&wrong_today)?);
    ak.bytes("NEGATIVE: another voter with the same proof (Groth16 fails).", "neg_wrong_voter_voter", &wrong_voter.voter);
    ak.ints("", "neg_wrong_voter_public_inputs", &inputs_dec(&wrong_voter)?);
    ak.int(
        "NEGATIVE: nullifier + q (out of range; the pairing check alone would accept it).",
        "neg_nullifier_plus_q_nullifier",
        dec(&null_plus_q.nullifier),
    );
    ak.ints("", "neg_nullifier_plus_q_public_inputs", &inputs_dec(&null_plus_q)?);
    // extra h2c cases
    for (k, (_, c, h)) in h2c_cases.iter().enumerate() {
        ak.bytes(
            &format!("Hash-to-curve case {k}: input (ctx_bytes) and its hint (counter {}).", h.counter),
            &format!("h2c_case{k}_input"),
            c,
        );
        ak.hint(&format!("h2c_case{k}"), h);
        ak.bytes("", &format!("h2c_case{k}_cbor"), &h.to_plutus_data().to_cbor());
    }
    let ak_text = ak.out;
    let ak_path = vec_dir.join("vectors_generated.ak");
    std::fs::write(&ak_path, &ak_text)?;
    eprintln!(
        "wrote {}, {}, {}, {}",
        vec_dir.join("attestation.json").display(),
        ak_path.display(),
        vec_dir.join("redeemer.json").display(),
        vec_dir.join("issuer_datum.json").display()
    );

    if args.aiken_check {
        aiken_check(&args.artifacts, &ak_text, args.keep_tmp)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Aiken cross-check
// ---------------------------------------------------------------------------------------------

const AIKEN_TOML: &str = r#"name = "pop/vectors-check"
version = "0.0.0"
compiler = "v1.1.24"
plutus = "v3"
license = "Apache-2.0"
description = "Scratch project of pop-core gen-vectors (deleted after the run)"

[repository]
user = "pop"
project = "vectors-check"
platform = "github"

[config]
"#;

/// An independent, builtins-only re-implementation of the parts of `pop_attest` that the
/// vectors exercise, written from SPEC §2.2, §2.3, §5.1, §6 (not from the Rust code).
const AIKEN_CHECK: &str = include_str!("vectors_check.ak");

fn aiken_bin() -> PathBuf {
    std::env::var_os("AIKEN").map(PathBuf::from).unwrap_or_else(|| {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
        home.join(".aiken/bin/aiken")
    })
}

fn aiken_check(artifacts: &Path, ak_text: &str, keep: bool) -> Result<()> {
    let aiken = aiken_bin();
    if !aiken.exists() {
        eprintln!("aiken not found at {} (set AIKEN=...): skipping the Aiken check", aiken.display());
        return Ok(());
    }
    let dir = artifacts.join("tmp").join(format!("vectors-check-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("lib"))?;
    std::fs::write(dir.join("aiken.toml"), AIKEN_TOML)?;
    std::fs::write(dir.join("lib/vectors_generated.ak"), ak_text)?;
    std::fs::write(dir.join("lib/vectors_check.ak"), AIKEN_CHECK)?;
    let run = |args: &[&str]| -> Result<(bool, String)> {
        let o = Command::new(&aiken).args(args).current_dir(&dir).output()?;
        Ok((o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))))
    };
    let (fmt_ok, fmt_out) = run(&["fmt", "--check", "lib/vectors_generated.ak"])?;
    let (check_ok, check_out) = run(&["check", "--plain-numbers"])?;
    eprintln!("aiken fmt --check vectors_generated.ak: {}", if fmt_ok { "ok" } else { "FAILED" });
    if !fmt_ok {
        eprintln!("{fmt_out}");
    }
    eprintln!("aiken check (scratch project {}):\n{check_out}", dir.display());
    if keep {
        eprintln!("kept {}", dir.display());
    } else {
        std::fs::remove_dir_all(&dir)?;
        let tmp = artifacts.join("tmp");
        if std::fs::read_dir(&tmp)?.next().is_none() {
            std::fs::remove_dir(&tmp)?;
        }
    }
    ensure!(fmt_ok, "vectors_generated.ak is not aiken-fmt clean");
    ensure!(check_ok, "aiken check of the vectors failed");
    Ok(())
}
