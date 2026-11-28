//! Durable probe state in the data directory: the credential and the sequence-number floor.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use yasp_model::ProbeId;

/// `credential.json`: written once at enrollment, mode 0600.
#[derive(Clone, Serialize, Deserialize)]
pub struct Credential {
    /// Center the probe enrolled with.
    pub center: String,
    /// Probe id.
    pub probe_id: ProbeId,
    /// Bearer credential.
    pub credential: String,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("center", &self.center)
            .field("probe_id", &self.probe_id)
            .field("credential", &"<redacted>")
            .finish()
    }
}

fn credential_path(dir: &Path) -> PathBuf {
    dir.join("credential.json")
}

/// Writes `bytes` to `path` atomically (temp file, fsync, rename) with mode 0600.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// Loads the credential, if the probe has enrolled.
///
/// # Errors
/// IO errors other than "not found", or a corrupt file.
pub fn load_credential(dir: &Path) -> anyhow::Result<Option<Credential>> {
    match std::fs::read(credential_path(dir)) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Saves the credential (atomically, mode 0600).
///
/// # Errors
/// IO errors.
pub fn save_credential(dir: &Path, c: &Credential) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    write_private(&credential_path(dir), &serde_json::to_vec_pretty(c)?)?;
    Ok(())
}

/// Hands out strictly increasing sequence numbers that stay increasing across restarts.
///
/// The first number is `max(last persisted + 1, now_ms × 1000)`. The time floor keeps it
/// increasing even if the file is lost (a probe never issues 1000 results in a millisecond).
/// The file protects against the clock stepping backwards between restarts.
#[derive(Debug)]
pub struct SeqGen {
    path: PathBuf,
    next: u64,
}

impl SeqGen {
    /// Loads the floor from `dir`.
    #[must_use]
    pub fn load(dir: &Path, now_ms: i64) -> Self {
        let path = dir.join("seq");
        let stored = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map_or(0, |s| s.saturating_add(1));
        let floor = u64::try_from(now_ms).unwrap_or(0).saturating_mul(1000);
        Self {
            path,
            next: stored.max(floor),
        }
    }

    /// The next sequence number.
    pub fn issue(&mut self) -> u64 {
        let n = self.next;
        self.next += 1;
        n
    }

    /// Persists the last issued number.
    ///
    /// # Errors
    /// IO errors.
    pub fn persist(&self) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        write_private(
            &self.path,
            self.next.saturating_sub(1).to_string().as_bytes(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        std::env::temp_dir().join(format!(
            "yasp-probe-state-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn credential_round_trip_and_permissions() {
        let d = dir();
        assert!(load_credential(&d).unwrap_or(None).is_none());
        let c = Credential {
            center: "https://c".into(),
            probe_id: ProbeId::new(),
            credential: "yasp_prb_x_secret".into(),
        };
        save_credential(&d, &c).unwrap_or_else(|e| panic!("{e}"));
        let back = load_credential(&d)
            .ok()
            .flatten()
            .unwrap_or_else(|| panic!("missing"));
        assert_eq!(
            (back.probe_id, back.credential.as_str()),
            (c.probe_id, "yasp_prb_x_secret")
        );
        assert!(!format!("{back:?}").contains("secret"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(d.join("credential.json"))
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn seqs_keep_increasing_across_restarts() {
        let d = dir();
        let mut a = SeqGen::load(&d, 1_000);
        let first = a.issue();
        assert_eq!(first, 1_000_000);
        let second = a.issue();
        a.persist().unwrap_or_else(|e| panic!("{e}"));
        // restart with the clock stepped back: the file still wins
        let mut b = SeqGen::load(&d, 500);
        assert_eq!(b.issue(), second + 1);
        // file lost, clock moved on: the time floor wins
        let _ = std::fs::remove_dir_all(&d);
        let mut c = SeqGen::load(&d, 2_000);
        assert!(c.issue() > second);
        let _ = std::fs::remove_dir_all(&d);
    }
}
