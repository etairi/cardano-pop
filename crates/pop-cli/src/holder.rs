//! Holders (SPEC §3.1): the PRF key `K` and Schnorr key, issuance requests (with `π_PRF` and
//! `π_pk`), and credentials.
//!
//! `<state>/holders/<name>/`: `holder.secret.json` (0600), `requests/<issuer>.json`,
//! `credentials/<issuer>.json`, and per survey `keys/<survey>/` with the fresh payment key `kh`
//! (see `vote`).

use std::path::{Path, PathBuf};

use anyhow::{anyhow, ensure, Context, Result};
use pop_core::issuance::{HolderSecrets, IssueRequest, RequestedAttributes};
use pop_core::statement::Date;
use pop_core::{Credential, JsonFile};

use crate::ctx::{check_name, Ctx};

/// The directory of holder `name`.
pub fn dir(ctx: &Ctx, name: &str) -> Result<PathBuf> {
    check_name("holder", name)?;
    Ok(ctx.state.join("holders").join(name))
}

/// The holder's secrets.
pub fn secrets(ctx: &Ctx, name: &str) -> Result<HolderSecrets> {
    let p = dir(ctx, name)?.join("holder.secret.json");
    HolderSecrets::load(&p).with_context(|| format!("holder {name} (pop holder init {name})"))
}

/// The holder's credential from issuer `issuer` (stored by `holder accept`).
pub fn credential(ctx: &Ctx, name: &str, issuer: &str) -> Result<Credential> {
    check_name("issuer", issuer)?;
    let p = dir(ctx, name)?.join("credentials").join(format!("{issuer}.json"));
    Credential::load(&p).with_context(|| format!("holder {name} has no credential from {issuer} ({}): pop holder accept", p.display()))
}

/// `pop holder init <name>`.
pub fn init(ctx: &Ctx, name: &str) -> Result<()> {
    let d = dir(ctx, name)?;
    ctx.ensure_state()?;
    std::fs::create_dir_all(&d)?;
    let h = HolderSecrets::generate(&mut rand::rngs::OsRng);
    h.save_new(&d.join("holder.secret.json")).with_context(|| format!("holder {name} already exists?"))?;
    println!("holder: {name}");
    println!("holder_pk: {}", hex::encode(pop_core::encoding::jubjub_to_compressed(&h.pk)));
    Ok(())
}

/// The request arguments.
pub struct RequestArgs<'a> {
    /// Issuer name.
    pub issuer: &'a str,
    /// Name attribute (≤ 24 bytes).
    pub full_name: &'a str,
    /// `YYYY-MM-DD`.
    pub dob: &'a str,
    /// Citizenship enum value (< 4).
    pub citizenship: u8,
    /// Real-world identifier (mock evidence).
    pub id: &'a str,
}

/// `pop holder request <name> --issuer …`: `P_U = [K]·H(ipk)`, `π_PRF`, `π_pk` (SPEC §3.1 step 2).
/// The same holder secrets give the same `P_U` again, which the issuer treats as a renewal.
pub fn request(ctx: &Ctx, name: &str, a: &RequestArgs, out: Option<PathBuf>) -> Result<()> {
    let h = secrets(ctx, name)?;
    let issuer = crate::issuer::public(ctx, a.issuer).with_context(|| format!("issuer {}", a.issuer))?;
    // cross-check the key against the issuer's registry entry when it exists on this chain
    if let Ok(rec) = crate::issuer::registry_record(ctx, a.issuer) {
        if let Ok(dep) = crate::deployment::Deployment::load(ctx) {
            match crate::registry::find_entry(ctx, &dep, &rec.asset_name) {
                Ok(e) => ensure!(e.issuer_public()?.pk == issuer.pk, "the issuer key differs from its registry entry {}", rec.asset_name),
                Err(e) => eprintln!("warning: could not check the issuer key against the registry: {e:#}"),
            }
        }
    }
    let attrs = RequestedAttributes { name: a.full_name.to_string(), date_of_birth: Date::parse(a.dob)?, citizenship: a.citizenship };
    let req = IssueRequest::new(&h, &issuer.pk, attrs, a.id, &mut rand::rngs::OsRng);
    req.verify_proofs()?;
    let path = match out {
        Some(p) => p,
        None => {
            let d = dir(ctx, name)?.join("requests");
            std::fs::create_dir_all(&d)?;
            d.join(format!("{}.json", a.issuer))
        }
    };
    req.save(&path)?;
    println!("request: {}", path.display());
    println!("prf_point: {}", hex::encode(pop_core::encoding::jubjub_to_compressed(&req.prf_point)));
    Ok(())
}

/// `pop holder accept <name> --credential <file>`: verifies the credential (issuer signature,
/// and that it certifies this holder's key and PRF key) and stores it under the issuer's name.
pub fn accept(ctx: &Ctx, name: &str, file: &Path) -> Result<()> {
    let h = secrets(ctx, name)?;
    let cred = Credential::load(file)?;
    cred.verify_for_holder(&h.pk, &h.prf_key)?;
    let issuer = crate::issuer::name_of_key(ctx, &cred.issuer_pk)
        .ok_or_else(|| anyhow!("the credential's issuer key is not an issuer of {}", ctx.state.display()))?;
    let d = dir(ctx, name)?.join("credentials");
    std::fs::create_dir_all(&d)?;
    let path = d.join(format!("{issuer}.json"));
    cred.save(&path)?;
    let today = crate::time::day_of_ms(crate::time::now_ms())?;
    let a = &cred.attributes;
    println!("credential: {}", path.display());
    println!("issuer: {issuer}");
    println!("adult_since: {} ({})", a.adult_since, crate::time::format_day(a.adult_since));
    println!("expiry: {} ({})", a.expiry, crate::time::format_day(a.expiry));
    println!("eligible_today: {}", a.adult_since <= today && today <= a.expiry);
    Ok(())
}
