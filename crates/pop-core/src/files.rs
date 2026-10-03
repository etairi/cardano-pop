//! Loading and saving the crate's JSON files.
//!
//! [`JsonFile`] gives every file object `load` (parse, then the checks in the table) and `save`
//! (atomic; secret files private). The issuer's PAV state has its own
//! [`crate::issuance::MockPav::open`] / [`crate::issuance::MockPav::save`], which use the same
//! atomic write, and the Groth16 keys are binary files ([`crate::groth16`]).
//!
//! | object | file (as written by `gen-vectors`) | checked by `load` | private |
//! |---|---|---|---|
//! | [`IssuerSecret`] | `issuer.secret.json` | version, `sk ≠ 0`, `pk = [sk]·G` | yes |
//! | [`IssuerPublic`] | `issuer.public.json` | version, `pk` a non-identity prime-order point, `prf_base = H(ipk)` | no |
//! | [`HolderSecrets`] | `holder.secret.json` | version, `pk = [sk]·G` | yes |
//! | [`IssueRequest`] | `issue_request.json` | version (the proofs are verified by [`crate::issuance::issue`]) | no |
//! | [`Credential`] | `credential.json` | [`Credential::verify`]: version, schema, leaves, root, issuer signature | no |
//! | [`Attestation`] | the proof package a voter hands to a relayer | [`Attestation::validate`] (ranges) | no |
//!
//! Plutus data for `cardano-cli` (datums, redeemers) is written with
//! [`crate::plutus::PlutusData::write_json_file`] / [`crate::plutus::PlutusData::write_cbor_file`].
//!
//! **Atomic writes.** [`write_atomic`] writes a temporary file next to the target, flushes it to
//! disk, renames it over the target and syncs the directory (best effort), so a reader (or a
//! restarted process) sees the old or the new content, never a torn file. The issuer relies on
//! this to persist its PAV state before it delivers a credential (SPEC §3.1).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::credential::Credential;
use crate::issuance::{HolderSecrets, IssueRequest, IssuerPublic, IssuerSecret, ISSUE_REQUEST_VERSION};
use crate::plutus::Attestation;
use crate::{PopError, Result};

/// A JSON file format of this crate: [`JsonFile::load`] parses and checks, [`JsonFile::save`]
/// writes atomically (pretty-printed, with a trailing newline).
pub trait JsonFile: Serialize + DeserializeOwned {
    /// Whether the file holds secret keys: such files are created with mode `0600` on Unix.
    const PRIVATE: bool = false;

    /// The consistency checks [`JsonFile::load`] runs on a parsed file (see the module table).
    fn check_file(&self) -> Result<()>;

    /// Reads, parses and checks the file at `path`. Errors carry the path.
    fn load(path: &Path) -> Result<Self> {
        let value: Self = read_json(path)?;
        value.check_file().map_err(|e| PopError::in_file(path, e))?;
        Ok(value)
    }

    /// Writes the file atomically, replacing an existing one.
    fn save(&self, path: &Path) -> Result<()> {
        write_json(path, self, Self::PRIVATE)
    }

    /// Like [`JsonFile::save`] but never replaces an existing file (fails with
    /// `ErrorKind::AlreadyExists` instead). Use it for new secret keys, so that generating a key
    /// cannot destroy one that is in use.
    fn save_new(&self, path: &Path) -> Result<()> {
        let bytes = to_json_bytes(self)?;
        write_atomic_with(path, &bytes, Self::PRIVATE, false)
    }
}

fn check_version(found: u32, expected: u32, what: &str) -> Result<()> {
    if found != expected {
        return Err(PopError::Encoding(format!("unsupported {what} file version {found} (expected {expected})")));
    }
    Ok(())
}

impl JsonFile for IssuerSecret {
    const PRIVATE: bool = true;
    fn check_file(&self) -> Result<()> {
        check_version(self.version, 1, "issuer secret")?;
        self.check()
    }
}

impl JsonFile for IssuerPublic {
    fn check_file(&self) -> Result<()> {
        check_version(self.version, 1, "issuer public")?;
        self.check()
    }
}

impl JsonFile for HolderSecrets {
    const PRIVATE: bool = true;
    fn check_file(&self) -> Result<()> {
        check_version(self.version, 1, "holder secrets")?;
        self.check()
    }
}

impl JsonFile for IssueRequest {
    fn check_file(&self) -> Result<()> {
        check_version(self.version, ISSUE_REQUEST_VERSION, "issuance request")
    }
}

impl JsonFile for Credential {
    fn check_file(&self) -> Result<()> {
        self.verify()
    }
}

impl JsonFile for Attestation {
    fn check_file(&self) -> Result<()> {
        self.validate()
    }
}

/// Reads and parses a JSON file. Errors carry the path.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path).map_err(|e| PopError::in_file(path, e.into()))?;
    serde_json::from_str(&text).map_err(|e| PopError::in_file(path, e.into()))
}

fn to_json_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Writes `value` as pretty-printed JSON with [`write_atomic`].
pub fn write_json<T: Serialize + ?Sized>(path: &Path, value: &T, private: bool) -> Result<()> {
    write_atomic(path, &to_json_bytes(value)?, private)
}

/// Writes `bytes` to `path` atomically, replacing an existing file: a temporary file in the same
/// directory is written, flushed to disk (`sync_all`) and renamed over `path`; then the directory
/// is synced, best effort (not every platform can sync a directory). With `private` the file is
/// created with mode `0600` on Unix (secret keys). Errors carry the path; the temporary file is
/// removed on failure.
pub fn write_atomic(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
    write_atomic_with(path, bytes, private, true)
}

/// A temporary file name next to `path`, unique within this process.
fn temp_path(path: &Path) -> Result<(PathBuf, PathBuf)> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let name = path
        .file_name()
        .ok_or_else(|| PopError::in_file(path, PopError::Invalid("not a file path".into())))?
        .to_string_lossy()
        .into_owned();
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let tmp = dir.join(format!(".{name}.tmp-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)));
    Ok((dir, tmp))
}

fn write_atomic_with(path: &Path, bytes: &[u8], private: bool, replace: bool) -> Result<()> {
    let (dir, tmp) = temp_path(path)?;
    let written = (|| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if private { 0o600 } else { 0o644 });
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        if replace {
            std::fs::rename(&tmp, path)
        } else {
            // hard_link fails if `path` exists; the temporary name is removed below
            std::fs::hard_link(&tmp, path)?;
            std::fs::remove_file(&tmp)
        }
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(PopError::in_file(path, e.into()));
    }
    if let Ok(d) = File::open(&dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::issuance::IssuerSecret;
    use rand::SeedableRng;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pop-core-files-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn atomic_writes_replace_or_refuse_and_leave_no_temporary_files() {
        let dir = temp_dir("atomic");
        let path = dir.join("x.json");
        write_atomic(&path, b"one", false).unwrap();
        write_atomic(&path, b"two", false).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        // save_new semantics: an existing file is never replaced
        let err = write_atomic_with(&path, b"three", false, false).unwrap_err();
        assert!(err.to_string().contains("x.json"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        write_atomic_with(&dir.join("y.json"), b"new", false, false).unwrap();
        // a missing directory is an error that names the path
        let err = write_atomic(&dir.join("missing/z.json"), b"z", false).unwrap_err();
        assert!(err.to_string().contains("missing/z.json"), "{err}");
        let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, ["x.json", "y.json"], "no temporary files left behind");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn secret_files_are_private_and_checked_on_load() {
        let dir = temp_dir("secret");
        // test-only fixed seed
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([71u8; 32]);
        let issuer = IssuerSecret::generate(&mut rng);
        let path = dir.join("issuer.secret.json");
        issuer.save_new(&path).unwrap();
        assert!(issuer.save_new(&path).is_err(), "save_new never replaces a key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            let public = dir.join("issuer.public.json");
            issuer.public().save(&public).unwrap();
            assert_eq!(std::fs::metadata(&public).unwrap().permissions().mode() & 0o777, 0o644);
        }
        assert_eq!(IssuerSecret::load(&path).unwrap(), issuer);
        assert_eq!(IssuerPublic::load(&dir.join("issuer.public.json")).unwrap(), issuer.public());
        // a file whose key pair does not match is rejected on load, with the path in the error
        let mut bad = issuer.clone();
        bad.pk = IssuerSecret::generate(&mut rng).pk;
        bad.save(&path).unwrap();
        let err = IssuerSecret::load(&path).unwrap_err();
        assert!(err.to_string().contains("issuer.secret.json"), "{err}");
        // an unsupported version too
        let mut v2 = issuer.public();
        v2.version = 2;
        v2.save(&dir.join("v2.json")).unwrap();
        assert!(IssuerPublic::load(&dir.join("v2.json")).is_err());
        // and malformed JSON
        std::fs::write(dir.join("junk.json"), "{").unwrap();
        assert!(IssuerSecret::load(&dir.join("junk.json")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
