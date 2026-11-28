//! Minimal server-rendered pages for auth flows and errors. The real templates (askama)
//! arrive with the public page and dashboard.

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

/// Escapes text for HTML element content and attribute values.
#[must_use]
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// A small HTML page. `title` is escaped; `body_html` must already be safe HTML.
pub(crate) fn page(status: StatusCode, title: &str, body_html: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex\"><title>{t} · yasp</title>\
         <style>body{{font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem;color:#1a1a1a}}\
         @media(prefers-color-scheme:dark){{body{{background:#111;color:#eee}}a{{color:#8ab4ff}}}}\
         button{{font:inherit;padding:.4rem .9rem}}</style>\
         <main><h1>{t}</h1><p>{body_html}</p></main></html>",
        t = esc(title)
    );
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        html,
    )
        .into_response()
}

/// Shown under `/admin` when `[oidc]` isn't configured.
pub(crate) fn dashboard_disabled() -> Response {
    page(
        StatusCode::SERVICE_UNAVAILABLE,
        "Dashboard not configured",
        "Sign-in needs an OpenID Connect provider. Add an <code>[oidc]</code> section to \
         <code>yasp.toml</code> and restart.",
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn escaping() {
        assert_eq!(
            super::esc("<a href=\"x\">'&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;"
        );
    }
}
