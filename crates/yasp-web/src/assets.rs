//! Built-in static files under `/static/`: the yasp logos and status favicons, the fonts, the icon sprite, the dashboard's
//! stylesheet and scripts, and the theme switch. URLs carry `?v=<hash of every file>`, so
//! responses can be cached for a year and still change on upgrade.

use std::sync::LazyLock;

use axum::Router;
use axum::extract::Path;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::AppState;

const FILES: &[(&str, &str, &[u8])] = &[
    (
        "yasp-light.svg",
        "image/svg+xml",
        include_bytes!("../assets/yasp-light.svg"),
    ),
    (
        "yasp-dark.svg",
        "image/svg+xml",
        include_bytes!("../assets/yasp-dark.svg"),
    ),
    ("i.svg", "image/svg+xml", include_bytes!("../assets/i.svg")),
    (
        "favicon-operational.svg",
        "image/svg+xml",
        include_bytes!("../assets/favicon-operational.svg"),
    ),
    (
        "favicon-degraded.svg",
        "image/svg+xml",
        include_bytes!("../assets/favicon-degraded.svg"),
    ),
    (
        "favicon-outage.svg",
        "image/svg+xml",
        include_bytes!("../assets/favicon-outage.svg"),
    ),
    (
        "favicon-maintenance.svg",
        "image/svg+xml",
        include_bytes!("../assets/favicon-maintenance.svg"),
    ),
    // Chakra Petch and IBM Plex (SIL OFL 1.1; licences in assets/fonts), Latin subsets
    (
        "chakra-petch-600.woff2",
        "font/woff2",
        include_bytes!("../assets/fonts/chakra-petch-600.woff2"),
    ),
    (
        "chakra-petch-700.woff2",
        "font/woff2",
        include_bytes!("../assets/fonts/chakra-petch-700.woff2"),
    ),
    (
        "plex-sans-400.woff2",
        "font/woff2",
        include_bytes!("../assets/fonts/plex-sans-400.woff2"),
    ),
    (
        "plex-sans-600.woff2",
        "font/woff2",
        include_bytes!("../assets/fonts/plex-sans-600.woff2"),
    ),
    (
        "plex-mono-500.woff2",
        "font/woff2",
        include_bytes!("../assets/fonts/plex-mono-500.woff2"),
    ),
    (
        "plex-mono-600.woff2",
        "font/woff2",
        include_bytes!("../assets/fonts/plex-mono-600.woff2"),
    ),
    (
        "theme.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/theme.js"),
    ),
    (
        "admin.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../templates/admin/admin.js"),
    ),
    (
        "admin.css",
        "text/css; charset=utf-8",
        include_bytes!("../templates/admin/admin.css"),
    ),
    (
        "public.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/public.js"),
    ),
];

/// Short hash of all built-in files, appended to their URLs as `?v=`.
pub(crate) static VERSION: LazyLock<String> = LazyLock::new(|| {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for (_, _, body) in FILES {
        for b in *body {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("{:08x}", h >> 32)
});

pub(crate) fn router() -> Router<AppState> {
    Router::new().route("/static/{name}", get(file))
}

async fn file(Path(name): Path<String>) -> Response {
    let Some((_, ctype, body)) = FILES.iter().find(|(n, _, _)| *n == name) else {
        return crate::public_not_found();
    };
    let mut res = (StatusCode::OK, *body).into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    if name.ends_with(".svg") {
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("sandbox; default-src 'none'; style-src 'unsafe-inline'"),
        );
    }
    res
}
