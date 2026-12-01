//! The theme gallery (theme specification, section 12): the signed index of the themes
//! repository's latest release, installing and updating themes from it, and revocations.
//!
//! yasp contacts GitHub only when an admin opens the gallery or checks for updates, and once
//! a day for revocations when gallery themes are installed. Nothing about the install is sent;
//! only the index, its signature, previews and archives are downloaded. The index must be
//! signed by one of the keys compiled in here (or the one in `YASP_THEME_KEY`); otherwise the
//! gallery shows the error and nothing else.
//!
//! - `YASP_THEME_GALLERY=off` turns it off entirely.
//! - `YASP_THEME_INDEX=<url>` and `YASP_THEME_KEY=<minisign public key>` point it at a mirror.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{LazyLock, OnceLock, RwLock};
use std::time::{Duration, Instant};

use serde::Deserialize;
use yasp_db::DatabaseConnection;
use yasp_db::repo::themes;
use yasp_model::UserId;

use crate::AppState;

/// The themes repository's latest release.
pub const DEFAULT_INDEX: &str =
    "https://github.com/yasp-dev/themes/releases/latest/download/index.json";

/// Public keys that may sign the index: the release key, then the offline backup used to
/// rotate it. Empty until the keys exist, which keeps the gallery off.
const KEYS: &[&str] = &[];

const INDEX_MAX: usize = 1024 * 1024;
const PREVIEW_MAX: usize = 2 * 1024 * 1024;
const FRESH: Duration = Duration::from_secs(10 * 60);

/// Where the gallery comes from and who may sign it.
#[derive(Clone, Debug)]
pub struct Settings {
    pub enabled: bool,
    pub index: String,
    pub keys: Vec<String>,
}

impl Settings {
    /// From `YASP_THEME_GALLERY`, `YASP_THEME_INDEX` and `YASP_THEME_KEY`.
    #[must_use]
    pub fn from_env() -> Self {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let mut keys: Vec<String> = KEYS.iter().map(|k| (*k).to_owned()).collect();
        let index = var("YASP_THEME_INDEX");
        if let Some(k) = var("YASP_THEME_KEY") {
            // a mirror is signed by its own key, not ours
            if index.is_some() {
                keys.clear();
            }
            keys.push(k.trim().to_owned());
        }
        Self {
            enabled: !matches!(
                var("YASP_THEME_GALLERY")
                    .as_deref()
                    .map(str::to_ascii_lowercase)
                    .as_deref(),
                Some("off" | "false" | "0" | "no")
            ) && !keys.is_empty(),
            index: index.unwrap_or_else(|| DEFAULT_INDEX.to_owned()),
            keys,
        }
    }
}

static SETTINGS: OnceLock<Settings> = OnceLock::new();

/// Sets the gallery's settings once, at startup (and in tests); otherwise they're read from
/// the environment on first use.
pub fn configure(s: Settings) {
    let _ = SETTINGS.set(s);
}

pub(crate) fn settings() -> &'static Settings {
    SETTINGS.get_or_init(Settings::from_env)
}

/// `index.json`, format 1.
#[derive(Clone, Debug, Deserialize)]
pub struct Index {
    pub format: u32,
    #[serde(default)]
    pub released: String,
    #[serde(default)]
    pub themes: Vec<Entry>,
    #[serde(default)]
    pub revoked: Vec<Revoked>,
}

/// One theme in the index.
#[derive(Clone, Debug, Deserialize)]
pub struct Entry {
    pub id: String,
    pub version: String,
    pub engine: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub authors: Vec<String>,
    #[serde(default)]
    pub licence: String,
    #[serde(default)]
    pub modes: Vec<String>,
    pub archive: String,
    pub sha256: String,
    pub size: usize,
    pub previews: Previews,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Previews {
    pub light: String,
    pub dark: String,
}

/// A revocation: these versions of a theme must not be used (`security`), or come with a
/// warning (`notice`).
#[derive(Clone, Debug, Deserialize)]
pub struct Revoked {
    pub id: String,
    pub versions: Vec<String>,
    pub reason: String,
    pub severity: String,
}

impl Index {
    /// The revocation covering this version of a theme, if any.
    #[must_use]
    pub fn revocation(&self, id: &str, version: &str) -> Option<&Revoked> {
        self.revoked
            .iter()
            .find(|r| r.id == id && r.versions.iter().any(|v| version_matches(v, version)))
    }
}

/// Compares dotted versions numerically (`1.10.0` > `1.9.2`); a missing part counts as 0.
#[must_use]
pub fn compare(a: &str, b: &str) -> Ordering {
    let parts = |v: &str| -> Vec<u64> {
        v.split(['.', '-', '+'])
            .take(3)
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    };
    let (x, y) = (parts(a), parts(b));
    (0..3)
        .map(|i| x.get(i).unwrap_or(&0).cmp(y.get(i).unwrap_or(&0)))
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// `*`, `1.2.0`, `=1.2.0`, `<1.2.0`, `<=1.2.0`, `>1.2.0` or `>=1.2.0`.
fn version_matches(spec: &str, v: &str) -> bool {
    let spec = spec.trim();
    if spec == "*" {
        return true;
    }
    for (op, want) in [
        ("<=", [Ordering::Less, Ordering::Equal]),
        (">=", [Ordering::Greater, Ordering::Equal]),
        ("<", [Ordering::Less, Ordering::Less]),
        (">", [Ordering::Greater, Ordering::Greater]),
        ("=", [Ordering::Equal, Ordering::Equal]),
    ] {
        if let Some(rest) = spec.strip_prefix(op) {
            return want.contains(&compare(v, rest.trim()));
        }
    }
    compare(v, spec).is_eq()
}

/// Whether this yasp can use a theme for `engine` (`MAJOR.MINOR`): same major version, and a
/// minor version it has.
#[must_use]
pub fn engine_ok(engine: &str) -> bool {
    let mut p = engine.split('.').map(|x| x.parse::<u32>().ok());
    let (Some(Some(major)), minor) = (p.next(), p.next().flatten()) else {
        return false;
    };
    major == yasp_theme::ENGINE.0 && minor.unwrap_or(0) <= yasp_theme::ENGINE.1
}

fn http() -> Result<reqwest::Client, String> {
    crate::install_crypto_provider();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(5))
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("yasp/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())
}

async fn download(url: &str, max: usize) -> Result<Vec<u8>, String> {
    let res = http()?
        .get(url)
        .send()
        .await
        .map_err(|e| format!("couldn't reach {url}: {e}"))?;
    if !res.status().is_success() {
        return Err(format!("{url} answered {}", res.status()));
    }
    if res.content_length().is_some_and(|n| n > max as u64) {
        return Err(format!("{url} is larger than expected"));
    }
    let bytes = res
        .bytes()
        .await
        .map_err(|e| format!("couldn't download {url}: {e}"))?;
    if bytes.len() > max {
        return Err(format!("{url} is larger than expected"));
    }
    Ok(bytes.to_vec())
}

/// Checks `data` against a minisign signature from any of `keys`.
fn verified(data: &[u8], sig: &str, keys: &[String]) -> bool {
    let Ok(sig) = minisign_verify::Signature::decode(sig) else {
        return false;
    };
    keys.iter().any(|k| {
        let line = k
            .lines()
            .rfind(|l| !l.trim().is_empty() && !l.starts_with("untrusted comment"))
            .unwrap_or(k);
        minisign_verify::PublicKey::from_base64(line.trim())
            .is_ok_and(|pk| pk.verify(data, &sig, false).is_ok())
    })
}

/// The release's base URL: where the index's relative file names point.
fn base_of(index: &str) -> &str {
    index.rsplit_once('/').map_or(index, |(b, _)| b)
}

static INDEX: LazyLock<RwLock<Option<(Instant, Index)>>> = LazyLock::new(Default::default);

/// The signed index, from memory when it was read in the last ten minutes (unless `fresh`).
///
/// # Errors
/// The gallery is off, can't be reached, or the signature doesn't check out.
pub async fn index(fresh: bool) -> Result<Index, String> {
    let s = settings();
    if !s.enabled {
        return Err("the theme gallery is turned off on this server".into());
    }
    if !fresh
        && let Some((at, i)) = INDEX.read().ok().and_then(|c| c.clone())
        && at.elapsed() < FRESH
    {
        return Ok(i);
    }
    let data = download(&s.index, INDEX_MAX).await?;
    let sig = download(&format!("{}.minisig", s.index), 4096).await?;
    if !verified(&data, &String::from_utf8_lossy(&sig), &s.keys) {
        return Err(
            "the gallery's index isn't signed by a key this yasp trusts, so it isn't shown".into(),
        );
    }
    let i: Index = serde_json::from_slice(&data)
        .map_err(|e| format!("the gallery's index can't be read: {e}"))?;
    if i.format != 1 {
        return Err(format!(
            "the gallery uses index format {}; update yasp to browse it",
            i.format
        ));
    }
    if let Ok(mut c) = INDEX.write() {
        *c = Some((Instant::now(), i.clone()));
    }
    Ok(i)
}

/// The index as last read, without contacting anyone.
pub(crate) fn cached_index() -> Option<Index> {
    INDEX
        .read()
        .ok()
        .and_then(|c| c.as_ref().map(|(_, i)| i.clone()))
}

/// By `<id>/<file>`: content type and bytes.
type PreviewCache = HashMap<String, (String, Vec<u8>)>;
static PREVIEWS: LazyLock<RwLock<PreviewCache>> = LazyLock::new(Default::default);

/// A theme's preview image (`light` or `dark`), downloaded by the server so the admin's
/// browser never contacts GitHub. Only PNG and WebP are passed on.
pub(crate) async fn preview(id: &str, mode: &str) -> Result<(String, Vec<u8>), String> {
    let i = index(false).await?;
    let e = i
        .themes
        .iter()
        .find(|t| t.id == id)
        .ok_or("no such theme in the gallery")?;
    let file = if mode == "dark" {
        &e.previews.dark
    } else {
        &e.previews.light
    };
    if file.contains('/') || file.contains("..") {
        return Err("bad preview name".into());
    }
    let key = format!("{id}/{file}");
    if let Some(hit) = PREVIEWS.read().ok().and_then(|c| c.get(&key).cloned()) {
        return Ok(hit);
    }
    let bytes = download(
        &format!("{}/{file}", base_of(&settings().index)),
        PREVIEW_MAX,
    )
    .await?;
    let ct = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if bytes.len() > 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "image/webp"
    } else {
        return Err("the preview isn't a PNG or WebP image".into());
    };
    let hit = (ct.to_owned(), bytes);
    if let Ok(mut c) = PREVIEWS.write() {
        if c.len() > 200 {
            c.clear();
        }
        c.insert(key, hit.clone());
    }
    Ok(hit)
}

/// Installs (or updates to) a theme from the gallery: downloads its archive, checks it against
/// the signed index, then validates it like an uploaded one.
pub(crate) async fn install(
    st: &AppState,
    id: &str,
    by: Option<UserId>,
) -> Result<themes::Installed, Vec<String>> {
    let i = index(true).await.map_err(|e| vec![e])?;
    let e = i
        .themes
        .iter()
        .find(|t| t.id == id)
        .ok_or_else(|| vec![format!("{id} isn't in the gallery")])?;
    if yasp_db::repo::pages::THEMES.contains(&id) {
        return Err(vec![format!("{} is built into yasp already", e.name)]);
    }
    if !engine_ok(&e.engine) {
        return Err(vec![format!(
            "{} {} needs a newer yasp (theme engine {}; this yasp has {}.{})",
            e.name,
            e.version,
            e.engine,
            yasp_theme::ENGINE.0,
            yasp_theme::ENGINE.1
        )]);
    }
    if let Some(r) = i
        .revocation(id, &e.version)
        .filter(|r| r.severity == "security")
    {
        return Err(vec![format!(
            "{} {} was withdrawn: {}",
            e.name, e.version, r.reason
        )]);
    }
    if e.archive.contains('/') || e.archive.contains("..") {
        return Err(vec![
            "the index names an archive outside its release".into(),
        ]);
    }
    let max = e.size.min(crate::installed::MAX_ARCHIVE);
    let bytes = download(
        &format!("{}/{}", base_of(&settings().index), e.archive),
        max,
    )
    .await
    .map_err(|e| vec![e])?;
    if !yasp_crypto::token::sha256_hex(&bytes).eq_ignore_ascii_case(&e.sha256) {
        return Err(vec![format!(
            "the downloaded {} doesn't match the signed index, so it wasn't installed",
            e.archive
        )]);
    }
    crate::installed::install(st, &bytes, &e.archive, "gallery", by).await
}

/// What the daily check did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Checked {
    /// Themes revoked for security, and how many pages each moved to the default theme.
    pub revoked: Vec<(String, u64)>,
    /// Themes given a warning.
    pub noticed: Vec<String>,
}

/// The daily revocation check (spec 12.6). Does nothing, and contacts no one, unless a theme
/// from the gallery is installed. A `security` revocation moves the theme's pages to the
/// default theme, stops it being picked, and tells admins through every alert channel; a
/// `notice` only shows them a warning.
///
/// # Errors
/// The index couldn't be fetched or verified, or database errors.
pub async fn check_revocations(db: &DatabaseConnection) -> Result<Checked, String> {
    let installed: Vec<_> = themes::list(db)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|t| t.source == "gallery")
        .collect();
    let mut done = Checked::default();
    if installed.is_empty() || !settings().enabled {
        return Ok(done);
    }
    let i = index(true).await?;
    let now = yasp_db::now_ms();
    for t in installed {
        let r = i.revocation(&t.id, &t.version);
        match r {
            Some(r) if r.severity == "security" => {
                if t.revoked.is_some() {
                    continue;
                }
                let moved = themes::revoke(db, &t.id, &r.reason, now)
                    .await
                    .map_err(|e| e.to_string())?;
                crate::installed::forget(&t.id);
                yasp_db::repo::events::append(
                    db,
                    yasp_db::repo::events::NewEvent {
                        kind: "theme.revoked".into(),
                        payload: serde_json::json!({
                            "theme": t.id, "name": t.name, "version": t.version,
                            "reason": r.reason, "pages_moved": moved,
                        }),
                        incident_id: None,
                        monitor_id: None,
                        notify_subscribers: false,
                    },
                    now,
                )
                .await
                .map_err(|e| e.to_string())?;
                tracing::warn!(theme = %t.id, reason = %r.reason, pages = moved, "theme revoked by the gallery");
                done.revoked.push((t.id.clone(), moved));
            }
            Some(r) => {
                if t.notice.as_deref() != Some(r.reason.as_str()) {
                    themes::set_notice(db, &t.id, Some(&r.reason))
                        .await
                        .map_err(|e| e.to_string())?;
                    done.noticed.push(t.id.clone());
                }
            }
            None if t.notice.is_some() => {
                themes::set_notice(db, &t.id, None)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            None => {}
        }
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_and_match() {
        assert_eq!(compare("1.10.0", "1.9.2"), Ordering::Greater);
        assert_eq!(compare("1.2", "1.2.0"), Ordering::Equal);
        assert!(version_matches("<1.0.3", "1.0.2"));
        assert!(!version_matches("<1.0.3", "1.0.3"));
        assert!(version_matches("<=1.0.3", "1.0.3"));
        assert!(version_matches("*", "9.9.9"));
        assert!(version_matches("1.2.0", "1.2.0"));
        assert!(!version_matches(">=2", "1.9.9"));
    }

    #[test]
    fn engines_this_yasp_can_use() {
        let (major, minor) = yasp_theme::ENGINE;
        assert!(engine_ok(&format!("{major}.{minor}")));
        assert!(engine_ok(&format!("{major}")));
        assert!(!engine_ok(&format!("{major}.{}", minor + 1)));
        assert!(!engine_ok(&format!("{}.0", major + 1)));
        assert!(!engine_ok("x"));
    }

    #[test]
    fn only_a_trusted_key_signs_the_index() {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().expect("test");
        let other = minisign::KeyPair::generate_unencrypted_keypair().expect("test");
        let data = br#"{"format":1,"themes":[]}"#;
        let sig = minisign::sign(None, &kp.sk, &data[..], None, None)
            .expect("test")
            .to_string();
        let ours = kp.pk.to_base64();
        assert!(verified(data, &sig, std::slice::from_ref(&ours)));
        assert!(verified(data, &sig, &[other.pk.to_base64(), ours.clone()]));
        assert!(!verified(data, &sig, &[other.pk.to_base64()]));
        assert!(!verified(b"tampered", &sig, &[ours]));
    }
}
