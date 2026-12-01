//! Static copies of status pages in S3-compatible storage, so a page stays readable while yasp
//! itself is down. The leader renders each page by requesting yasp's own public routes (so
//! the copy is exactly what visitors see), then uploads what changed: the page, history,
//! incident pages, feeds, the Statuspage JSON API, badges, and the scripts, fonts and images
//! they use. Links that need a live server (sign-up, a day's details, sign-in) point back to
//! yasp.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, header};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use yasp_crypto::Keyring;
use yasp_db::DatabaseConnection;
use yasp_db::repo::incidents;
use yasp_db::repo::pages::{self, Page};
use yasp_db::repo::static_copy::{self, LastRun, Target};

use crate::s3::{self, Bucket};

/// How often the leader looks for work; a page is republished at most this often unless a
/// publish was asked for.
const TICK: Duration = Duration::from_secs(15);
const EVERY_MS: i64 = 60_000;
const MAX_BODY: usize = 16 * 1024 * 1024;

/// Fixed paths every copy has, relative to the page's root.
const PATHS: &[&str] = &[
    "/",
    "/history",
    "/feed.atom",
    "/feed.rss",
    "/badge.svg",
    "/embed",
    "/embed.js",
    "/api/v2/summary.json",
    "/api/v2/status.json",
    "/api/v2/components.json",
    "/api/v2/incidents.json",
    "/api/v2/incidents/unresolved.json",
    "/api/v2/scheduled-maintenances.json",
    "/api/v2/scheduled-maintenances/upcoming.json",
    "/api/v2/scheduled-maintenances/active.json",
];

/// One rendered file.
struct File {
    key: String,
    body: Vec<u8>,
    content_type: String,
}

/// Publishes static copies while this instance is the leader.
pub async fn run(
    db: DatabaseConnection,
    keyring: Keyring,
    app: Router,
    http: reqwest::Client,
    base_url: String,
    mut leader: watch::Receiver<bool>,
    shutdown: CancellationToken,
) {
    // what each object held at its last upload, so unchanged files aren't sent again
    let mut uploaded: HashMap<String, [u8; 32]> = HashMap::new();
    let mut tick = tokio::time::interval(TICK);
    loop {
        tokio::select! {
            () = shutdown.cancelled() => return,
            _ = tick.tick() => {}
            _ = leader.changed() => continue,
        }
        if !*leader.borrow() {
            continue;
        }
        let now = yasp_db::now_ms();
        let targets = match static_copy::all(&db).await {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "reading static copy settings failed");
                continue;
            }
        };
        for (pid, t) in targets.into_iter().filter(|(_, t)| t.enabled) {
            let due = t.requested || t.last.as_ref().is_none_or(|l| now - l.at >= EVERY_MS);
            let Ok(page_id) = pid.parse() else { continue };
            if !due {
                continue;
            }
            let Ok(Some(page)) = pages::get(&db, page_id).await else {
                continue;
            };
            let run = publish(
                &db,
                &keyring,
                &app,
                &http,
                &base_url,
                &page,
                &t,
                &mut uploaded,
            )
            .await;
            if let Some(err) = &run.error {
                tracing::warn!(page = %page.id, error = %err, "static copy failed");
            } else if run.uploaded > 0 {
                tracing::info!(page = %page.id, uploaded = run.uploaded, files = run.files, "static copy published");
            }
            if let Err(e) = static_copy::record(&db, &keyring, page.id, run, now).await {
                tracing::warn!(error = %e, "recording a static copy failed");
            }
        }
    }
}

/// Renders and uploads one page's copy.
#[allow(clippy::too_many_arguments)]
async fn publish(
    db: &DatabaseConnection,
    keyring: &Keyring,
    app: &Router,
    http: &reqwest::Client,
    base_url: &str,
    page: &Page,
    t: &Target,
    uploaded: &mut HashMap<String, [u8; 32]>,
) -> LastRun {
    let fail = |error: String| LastRun {
        at: yasp_db::now_ms(),
        uploaded: 0,
        files: 0,
        error: Some(error),
    };
    if page.private {
        return fail("private pages aren't published".into());
    }
    let secret = match static_copy::secret(db, keyring, t).await {
        Ok(Some(s)) => s,
        Ok(None) => return fail("the secret access key is missing".into()),
        Err(e) => return fail(e.to_string()),
    };
    let bucket = Bucket {
        endpoint: t.endpoint.clone(),
        region: t.region.clone(),
        bucket: t.bucket.clone(),
        path_style: t.path_style,
        access_key: t.access_key.clone(),
        secret_key: secret,
    };
    let files = match render(db, app, base_url, page).await {
        Ok(f) => f,
        Err(e) => return fail(e),
    };
    let mut sent = 0u32;
    let total = u32::try_from(files.len()).unwrap_or(u32::MAX);
    for f in files {
        let key = if t.prefix.trim_matches('/').is_empty() {
            f.key.clone()
        } else {
            format!("{}/{}", t.prefix.trim_matches('/'), f.key)
        };
        let memo = format!("{}:{}/{key}", page.id, t.bucket);
        let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&f.body).into();
        if uploaded.get(&memo) == Some(&digest) && !t.requested {
            continue;
        }
        let cache = if f.key.starts_with("static/") || f.key.starts_with("assets/") {
            "public, max-age=86400"
        } else {
            "public, max-age=30"
        };
        if let Err(e) = s3::put(http, &bucket, &key, f.body, &f.content_type, cache).await {
            return LastRun {
                at: yasp_db::now_ms(),
                uploaded: sent,
                files: total,
                error: Some(format!("{key}: {e}")),
            };
        }
        uploaded.insert(memo, digest);
        sent += 1;
    }
    LastRun {
        at: yasp_db::now_ms(),
        uploaded: sent,
        files: total,
        error: None,
    }
}

/// The page's root path on this server (`""` for the main page and custom domains).
fn root_of(page: &Page) -> String {
    if page.is_default || page.custom_domain.is_some() {
        String::new()
    } else {
        format!("/p/{}", page.slug)
    }
}

/// Requests `path` from yasp itself, as a visitor of `host` would.
async fn fetch(app: &Router, host: &str, path: &str) -> Option<(Vec<u8>, String)> {
    let req = Request::get(path)
        .header(header::HOST, host)
        .header(header::USER_AGENT, "yasp-static-copy")
        .body(Body::empty())
        .ok()?;
    let res = app.clone().oneshot(req).await.ok()?;
    if !res.status().is_success() {
        return None;
    }
    let ct = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_owned();
    let body = axum::body::to_bytes(res.into_body(), MAX_BODY).await.ok()?;
    Some((body.to_vec(), ct))
}

/// Every file of a page's copy.
async fn render(
    db: &DatabaseConnection,
    app: &Router,
    base_url: &str,
    page: &Page,
) -> Result<Vec<File>, String> {
    let host = match &page.custom_domain {
        Some(d) => d.clone(),
        None => url::Url::parse(base_url)
            .ok()
            .and_then(|u| {
                u.host_str().map(|h| match u.port() {
                    Some(p) => format!("{h}:{p}"),
                    None => h.to_owned(),
                })
            })
            .ok_or("the server's base_url has no host")?,
    };
    let root = root_of(page);
    let live = yasp_web::public::page_base(page);
    let mut paths: Vec<String> = PATHS.iter().map(|p| (*p).to_owned()).collect();
    let now = yasp_db::now_ms();
    for i in incidents::between(db, now - 90 * 86_400_000, now)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|i| i.published_at.is_some())
    {
        paths.push(format!("/incidents/{}", i.id));
    }
    let mut files = Vec::new();
    let mut assets: Vec<String> = Vec::new();
    for p in &paths {
        let Some((body, ct)) = fetch(app, &host, &format!("{root}{p}")).await else {
            if p == "/" {
                return Err("the page itself couldn't be rendered".into());
            }
            continue; // e.g. an incident not shown on this page
        };
        let body = if ct.starts_with("text/html") {
            let html = String::from_utf8_lossy(&body).into_owned();
            for a in asset_paths(&html) {
                if !assets.contains(&a) {
                    assets.push(a);
                }
            }
            rewrite(&html, &root, &live).into_bytes()
        } else {
            body
        };
        let key = match p.as_str() {
            "/" => "index.html".to_owned(),
            other => other.trim_start_matches('/').to_owned(),
        };
        files.push(File {
            key,
            body,
            content_type: ct,
        });
    }
    // a worklist: an installed theme's stylesheet names its own fonts and images
    let mut i = 0;
    while i < assets.len() {
        let a = assets[i].clone();
        i += 1;
        if let Some((body, ct)) = fetch(app, &host, &a).await {
            if ct.starts_with("text/css") {
                for more in asset_paths(&String::from_utf8_lossy(&body)) {
                    if !assets.contains(&more) {
                        assets.push(more);
                    }
                }
            }
            files.push(File {
                key: a.trim_start_matches('/').to_owned(),
                body,
                content_type: ct,
            });
        }
    }
    Ok(files)
}

/// Root-relative `/static/…`, `/assets/…` and `/themes/…` (installed themes) paths an HTML
/// page or a stylesheet uses (query strings dropped).
fn asset_paths(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    for marker in ["/static/", "/assets/", "/themes/"] {
        for (i, _) in html.match_indices(marker) {
            let before = html[..i].chars().last();
            if !matches!(before, Some('"' | '(' | '\'' | '=')) {
                continue;
            }
            let rest = &html[i..];
            let end = rest
                .find(|c: char| matches!(c, '"' | '\'' | ')' | '?' | '#') || c.is_whitespace())
                .unwrap_or(rest.len());
            let p = rest[..end].to_owned();
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// Points links that need a live server back at yasp, and (for a page served under `/p/…`)
/// moves the page's own links to the copy's root.
fn rewrite(html: &str, root: &str, live: &str) -> String {
    let live_root = live.trim_end_matches('/');
    let mut s = html.to_owned();
    for dynamic in ["/subscribe", "/s/", "/components/", "/push/"] {
        s = s.replace(
            &format!("\"{root}{dynamic}"),
            &format!("\"{live_root}{dynamic}"),
        );
    }
    let server = live_root
        .strip_suffix(root)
        .filter(|_| !root.is_empty())
        .unwrap_or(live_root);
    s = s.replace("\"/admin/", &format!("\"{server}/admin/"));
    if !root.is_empty() {
        s = s
            .replace(&format!("\"{root}/"), "\"/")
            .replace(&format!("\"{root}\""), "\"/\"");
    }
    s
}

/// A guarded HTTP client for uploads, under the outbound network policy.
///
/// # Errors
/// The client couldn't be built.
pub fn client(policy: yasp_checks::Policy) -> Result<reqwest::Client, String> {
    yasp_checks::guarded_client(Arc::new(policy), Duration::from_secs(30))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_needing_a_server_point_back_to_it() {
        let html = r#"<a href="/p/eu/subscribe">x</a><a href="/p/eu/history">h</a><a href="/p/eu/components/api/2026-11-01">d</a><a href="/admin/login?return_to=%2F">in</a><a href="/p/eu">home</a><img src="/static/yasp-light.svg?v=1">"#;
        let out = rewrite(html, "/p/eu", "https://status.example.com/p/eu");
        assert!(out.contains(r#"href="https://status.example.com/p/eu/subscribe""#));
        assert!(
            out.contains(r#"href="https://status.example.com/p/eu/components/api/2026-11-01""#)
        );
        assert!(out.contains(r#"href="https://status.example.com/admin/login"#));
        assert!(
            out.contains(r#"href="/history""#),
            "the copy's own pages move to its root"
        );
        assert!(out.contains(r#"href="/""#));
        assert_eq!(
            asset_paths(
                r#"<img src="/static/yasp-light.svg?v=1"><style>url(/static/plex-sans-400.woff2?v=1)</style><img src="/assets/abc">"#
            ),
            [
                "/static/yasp-light.svg",
                "/static/plex-sans-400.woff2",
                "/assets/abc"
            ]
        );
    }
}
