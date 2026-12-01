//! Themes installed from a file (theme specification, section 12.7): unpacking an upload,
//! validating it with `yasp-theme`, storing the result, and serving it.
//!
//! An installed theme's stylesheet and assets are served from `/themes/<id>/<version>/<file>`,
//! immutable, so a page links to them instead of inlining them. Pages look themes up through a
//! small cache, refreshed from the database at most every minute, so every instance agrees
//! soon after an install.

use std::collections::HashMap;
use std::io::Read;
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use yasp_db::repo::themes::{self, Installed, NewTheme};
use yasp_model::UserId;

use crate::AppState;
use crate::public::ThemeLayout;

/// Largest upload: under the server's 1 MB request limit, with room for the form around it.
pub(crate) const MAX_ARCHIVE: usize = 1000 * 1024;
/// Most an archive may unpack to, and how many files it may hold: a theme is a few files
/// (spec section 7 caps assets at 1 MB).
const MAX_UNPACKED: u64 = 8 * 1024 * 1024;
const MAX_FILES: usize = 64;

/// How an installed theme reaches a page.
#[derive(Clone, Debug)]
pub(crate) struct Look {
    pub(crate) href: String,
    pub(crate) y: ThemeLayout,
}

const TTL: Duration = Duration::from_secs(60);
/// By theme id: when it was read, and the theme (`None`: not installed).
type Cache = HashMap<String, (Instant, Option<Look>)>;
static CACHE: LazyLock<RwLock<Cache>> = LazyLock::new(Default::default);

/// The installed theme `id` as the cache last saw it (`None` when it isn't installed or the
/// cache doesn't know it yet).
pub(crate) fn cached(id: &str) -> Option<Look> {
    CACHE
        .read()
        .ok()
        .and_then(|c| c.get(id).and_then(|(_, l)| l.clone()))
}

/// The installed theme `id`, from the cache when it's fresh.
pub(crate) async fn load(st: &AppState, id: &str) -> Option<Look> {
    if let Some((at, look)) = CACHE.read().ok().and_then(|c| c.get(id).cloned())
        && at.elapsed() < TTL
    {
        return look;
    }
    let look = match themes::get(&st.db, id).await {
        Ok(t) => t.filter(|t| t.revoked.is_none()).map(|t| look_of(&t)),
        Err(e) => {
            tracing::warn!(error = %e, theme = id, "couldn't load an installed theme");
            return cached(id);
        }
    };
    if let Ok(mut c) = CACHE.write() {
        c.insert(id.to_owned(), (Instant::now(), look.clone()));
    }
    look
}

/// Drops `id` from this instance's cache, after an install or removal here.
pub(crate) fn forget(id: &str) {
    if let Ok(mut c) = CACHE.write() {
        c.remove(id);
    }
}

fn look_of(t: &Installed) -> Look {
    Look {
        href: format!("/themes/{}/{}/{}", t.id, t.version, t.css_file),
        y: layout_from_json(&t.layout),
    }
}

/// A stored `[layout]`, with each value matched against the ones the engine knows.
fn layout_from_json(v: &serde_json::Value) -> ThemeLayout {
    let d = ThemeLayout::DEFAULT;
    let pick = |key: &str, allowed: &[&'static str], default: &'static str| -> &'static str {
        v.get(key)
            .and_then(|x| x.as_str())
            .and_then(|s| allowed.iter().find(|a| **a == s).copied())
            .unwrap_or(default)
    };
    let mut sections = d.sections;
    if let Some(list) = v.get("sections").and_then(|s| s.as_array()) {
        let named: Vec<&'static str> = list
            .iter()
            .filter_map(|x| x.as_str())
            .filter_map(|s| d.sections.iter().find(|a| **a == s).copied())
            .collect();
        // all four, each once; anything else keeps the default order
        if named.len() == 4 && d.sections.iter().all(|s| named.contains(s)) {
            sections.copy_from_slice(&named);
        }
    }
    ThemeLayout {
        width: pick("width", &["narrow", "default", "wide"], d.width),
        header: pick("header", &["bar", "centered", "minimal"], d.header),
        banner: pick("banner", &["block", "card", "strip"], d.banner),
        components: pick("components", &["rows", "grid", "compact"], d.components),
        legend: pick("legend", &["top", "bottom"], d.legend),
        footer: pick("footer", &["row", "centered", "stacked"], d.footer),
        sections,
    }
}

fn layout_json(l: &yasp_theme::Layout) -> serde_json::Value {
    serde_json::json!({
        "width": l.width.map(|v| v.as_str()),
        "header": l.header.map(|v| v.as_str()),
        "banner": l.banner.map(|v| v.as_str()),
        "components": l.components.map(|v| v.as_str()),
        "legend": l.legend.map(|v| v.as_str()),
        "footer": l.footer.map(|v| v.as_str()),
        "sections": l.sections.as_ref().map(|s| s.iter().map(|x| x.as_str()).collect::<Vec<_>>()),
    })
}

/// Unpacks a zipped theme folder. The theme's id is the folder's name when everything is in
/// one folder, else `fallback` (the file's name). Paths that climb out, links, and hidden or
/// macOS metadata files are dropped or refused; the validator then refuses anything a theme
/// may not contain.
pub(crate) fn unpack(bytes: &[u8], fallback: &str) -> Result<yasp_theme::Source, String> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|_| "that isn't a zip file".to_owned())?;
    if zip.len() > MAX_FILES * 4 {
        return Err(format!("a theme has at most {MAX_FILES} files"));
    }
    let mut files = Vec::new();
    let mut total = 0u64;
    for i in 0..zip.len() {
        let mut f = zip
            .by_index(i)
            .map_err(|e| format!("the zip file is damaged: {e}"))?;
        if f.is_dir() {
            continue;
        }
        let shown = f.name().map(|n| n.into_owned()).unwrap_or_default();
        if f.is_symlink() {
            return Err(format!("{shown} is a link; a theme has only files"));
        }
        let Some(path) = f.enclosed_name() else {
            return Err(format!("{shown} points outside the theme"));
        };
        let parts: Vec<String> = path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        if parts.iter().any(|p| p.starts_with('.') || p == "__MACOSX") {
            continue;
        }
        let mut data = Vec::new();
        let room = MAX_UNPACKED.saturating_sub(total);
        (&mut f)
            .take(room + 1)
            .read_to_end(&mut data)
            .map_err(|e| format!("couldn't unpack {}: {e}", parts.join("/")))?;
        total += data.len() as u64;
        if total > MAX_UNPACKED {
            return Err(format!(
                "it unpacks to more than {} MB; a theme is much smaller",
                MAX_UNPACKED / 1024 / 1024
            ));
        }
        files.push((parts, data));
    }
    if files.is_empty() {
        return Err("the zip file is empty".into());
    }
    if files.len() > MAX_FILES {
        return Err(format!("a theme has at most {MAX_FILES} files"));
    }
    // one folder holding everything: that folder is the theme
    let top = files[0].0.first().cloned().unwrap_or_default();
    let nested = files.iter().all(|(p, _)| p.len() > 1 && p[0] == top);
    let id = if nested { top } else { fallback.to_owned() };
    let files = files
        .into_iter()
        .map(|(p, d)| {
            let rel = if nested { &p[1..] } else { &p[..] };
            (rel.join("/"), d)
        })
        .collect();
    Ok(yasp_theme::Source { id, files })
}

/// Validates and stores a zipped theme, uploaded (`source` `file`) or from the gallery. `Err`
/// lists every problem, as sentences.
pub(crate) async fn install(
    st: &AppState,
    bytes: &[u8],
    file_name: &str,
    source: &'static str,
    by: Option<UserId>,
) -> Result<Installed, Vec<String>> {
    let stem = file_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .trim_end_matches(".zip")
        .to_ascii_lowercase();
    let src = unpack(bytes, &stem).map_err(|e| vec![e])?;
    let version = src
        .files
        .get("theme.toml")
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|t| t.parse::<toml::Table>().ok())
        .and_then(|t| t.get("version").and_then(|v| v.as_str()).map(str::to_owned))
        .filter(|v| {
            !v.is_empty()
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c))
        })
        .unwrap_or_else(|| "0".into());
    let prefix = format!("/themes/{}/{version}", src.id);
    let built = yasp_theme::build(&src, &prefix)
        .map_err(|p| p.into_iter().map(|p| p.to_string()).collect::<Vec<_>>())?;
    let css_file = format!(
        "theme-{}.css",
        &yasp_crypto::token::sha256_hex(built.css.as_bytes())[..12]
    );
    let mut files: Vec<(String, String, Vec<u8>)> = built
        .files
        .into_iter()
        .map(|f| (f.name, f.content_type.to_owned(), f.bytes))
        .collect();
    files.push((
        css_file.clone(),
        "text/css; charset=utf-8".into(),
        built.css.into_bytes(),
    ));
    let manifest = src
        .files
        .get("theme.toml")
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let m = built.manifest;
    let t = themes::install(
        &st.db,
        NewTheme {
            id: built.id.clone(),
            version: m.version.clone(),
            name: m.name.clone(),
            description: m.description.clone(),
            source,
            sha256: yasp_crypto::token::sha256_hex(bytes),
            manifest,
            layout: layout_json(&m.layout),
            css_file,
            installed_by: by,
            files,
        },
        yasp_db::now_ms(),
    )
    .await
    .map_err(|e| vec![e.to_string()])?;
    forget(&t.id);
    Ok(t)
}

pub(crate) fn router() -> Router<AppState> {
    Router::new().route("/themes/{id}/{version}/{file}", get(file))
}

/// An installed theme's file. Its URL changes with the theme's version and the file's
/// content, so it's cached for a year.
async fn file(
    State(st): State<AppState>,
    Path((id, version, name)): Path<(String, String, String)>,
) -> Response {
    let found = async {
        let t = themes::get(&st.db, &id).await?;
        match t.filter(|t| t.version == version && t.revoked.is_none()) {
            Some(_) => themes::file(&st.db, &id, &name).await,
            None => Ok(None),
        }
    }
    .await;
    match found {
        Ok(Some((content_type, bytes))) => {
            let mut r = bytes.into_response();
            let h = r.headers_mut();
            if let Ok(v) = HeaderValue::from_str(&content_type) {
                h.insert(header::CONTENT_TYPE, v);
            }
            h.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=31536000, immutable"),
            );
            r
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => crate::auth::internal_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = std::io::Cursor::new(Vec::new());
        let mut z = zip::ZipWriter::new(&mut out);
        for (name, data) in files {
            z.start_file(*name, zip::write::SimpleFileOptions::default())
                .expect("test");
            z.write_all(data).expect("test");
        }
        z.finish().expect("test");
        out.into_inner()
    }

    #[test]
    fn unpacks_a_folder_or_loose_files() {
        let s = unpack(
            &zip_of(&[("aurora/theme.toml", b"x"), ("aurora/theme.css", b"y")]),
            "file",
        )
        .expect("test");
        assert_eq!(s.id, "aurora");
        assert_eq!(
            s.files.keys().collect::<Vec<_>>(),
            ["theme.css", "theme.toml"]
        );
        let s = unpack(
            &zip_of(&[
                ("theme.toml", b"x"),
                ("__MACOSX/._theme.toml", b"z"),
                (".DS_Store", b"z"),
            ]),
            "aurora",
        )
        .expect("test");
        assert_eq!(s.id, "aurora");
        assert_eq!(s.files.len(), 1);
    }

    #[test]
    fn refuses_what_a_theme_cannot_be() {
        assert!(unpack(b"not a zip", "x").is_err());
        assert!(unpack(&zip_of(&[("../evil/theme.toml", b"x")]), "x").is_err());
        let big = vec![0u8; usize::try_from(MAX_UNPACKED).expect("test") + 1];
        let e = unpack(&zip_of(&[("theme.toml", &big)]), "x").expect_err("test");
        assert!(e.contains("unpacks to more than"), "{e}");
    }

    #[test]
    fn layout_values_are_matched_against_the_engine() {
        let l = layout_from_json(&serde_json::json!({
            "width": "wide", "banner": "nonsense",
            "sections": ["recent", "components", "maintenance", "metrics"],
        }));
        assert_eq!(l.width, "wide");
        assert_eq!(l.banner, ThemeLayout::DEFAULT.banner);
        assert_eq!(l.sections[0], "recent");
        let l = layout_from_json(&serde_json::json!({ "sections": ["recent", "recent"] }));
        assert_eq!(l.sections, ThemeLayout::DEFAULT.sections);
    }
}
