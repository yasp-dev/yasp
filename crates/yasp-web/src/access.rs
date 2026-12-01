//! The ways into a private status page besides a dashboard sign-in (see [`crate::private`]):
//!
//! - **Viewers**: listed email addresses or whole `@domains` ask for a one-time link at
//!   `{root}/access` and open it. A GET of the link only shows a button; the button POSTs,
//!   so mail scanners that prefetch links can't use them up.
//! - **A shared password.**
//! - **Allowed networks**: visitors from listed addresses get in without signing in.
//!
//! A successful sign-in sets a cookie for that page, sealed with the keyring: the page id, the
//! email or a fingerprint of the password hash, and an expiry. It is checked against the
//! page's current settings on every request, so removing a viewer or changing the password
//! locks them out at once.

use askama::Template;
use axum::Router;
use axum::extract::{FromRequest, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use yasp_crypto::Purpose;
use yasp_db::repo::email_logins;
use yasp_db::repo::pages::Page;

use crate::AppState;
use crate::admin::FormData;
use crate::filters;
use crate::public::{Layout, layout, load_page};

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/access", get(form))
        .route("/access/email", post(send_link))
        .route("/access/link/{token}", get(link_page).post(use_link))
        .route("/access/password", post(password))
        .route("/access/leave", post(leave))
}

/// How long a page sign-in lasts.
const GRANT_MS: i64 = 30 * 24 * 3_600_000;

/// What the access cookie vouches for.
#[derive(Serialize, Deserialize)]
struct Grant {
    /// Page id.
    p: uuid::Uuid,
    /// Signed in by email link as this address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    e: Option<String>,
    /// Signed in with the password whose hash has this fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pw: Option<String>,
    exp: i64,
}

fn secure() -> bool {
    crate::public::page_base_is_https()
}

fn cookie_name(page: &Page) -> String {
    let short: String = page
        .id
        .uuid()
        .simple()
        .to_string()
        .chars()
        .take(12)
        .collect();
    if secure() {
        format!("__Host-yasp_access_{short}")
    } else {
        format!("yasp_access_{short}")
    }
}

fn set_cookie(name: &str, value: &str, max_age_s: i64) -> HeaderValue {
    let s = if secure() { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_s}{s}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// A fingerprint of the stored password hash: a new password ends old sign-ins.
fn pw_fingerprint(hash: &str) -> String {
    yasp_crypto::token::sha256_hex(hash.as_bytes())
        .chars()
        .take(16)
        .collect()
}

/// Whether the visitor's access cookie still opens `page`.
pub(crate) fn granted(st: &AppState, page: &Page, headers: &HeaderMap) -> bool {
    let Some(raw) = crate::auth::session::read_cookie(headers, &cookie_name(page)) else {
        return false;
    };
    let grant: Option<Grant> = yasp_crypto::Sealed::from_compact(raw)
        .ok()
        .and_then(|s| st.keyring.open(Purpose::Sessions, b"page-access", &s).ok())
        .and_then(|j| serde_json::from_slice(&j).ok());
    let Some(g) = grant else {
        return false;
    };
    if g.p != page.id.uuid() || g.exp <= yasp_db::now_ms() {
        return false;
    }
    let by_email = g.e.as_deref().is_some_and(|e| page.access.admits_email(e));
    let by_password = match (&g.pw, &page.access.password_hash) {
        (Some(fp), Some(h)) => {
            yasp_crypto::token::ct_eq(fp.as_bytes(), pw_fingerprint(h).as_bytes())
        }
        _ => false,
    };
    by_email || by_password
}

fn grant_cookie(
    st: &AppState,
    page: &Page,
    e: Option<String>,
    pw: Option<String>,
) -> Result<HeaderValue, Response> {
    let g = Grant {
        p: page.id.uuid(),
        e,
        pw,
        exp: yasp_db::now_ms() + GRANT_MS,
    };
    let sealed = serde_json::to_vec(&g)
        .map_err(|e| e.to_string())
        .and_then(|j| {
            st.keyring
                .seal(Purpose::Sessions, b"page-access", &j)
                .map_err(|e| e.to_string())
        })
        .map_err(crate::auth::internal_error)?;
    Ok(set_cookie(
        &cookie_name(page),
        &sealed.to_compact(),
        GRANT_MS / 1000,
    ))
}

/// Paths a visitor who isn't in yet may still open.
pub(crate) fn is_open_path(tail: &str) -> bool {
    tail == "/access" || tail.starts_with("/access/")
}

/// Where to send someone back to after signing in: only paths on this page.
fn safe_back(root: &str, back: Option<&str>) -> String {
    let home = format!("{root}/");
    match back {
        Some(b)
            if b.starts_with('/')
                && !b.starts_with("//")
                && !b.contains('\\')
                && !b.chars().any(char::is_control)
                && (root.is_empty() || b == root || b.starts_with(&home))
                && !is_open_path(b.strip_prefix(root).unwrap_or(b)) =>
        {
            b.to_owned()
        }
        _ => home,
    }
}

/// Public form posts must come from this site (a cross-site form could sign a visitor into
/// someone else's access).
fn same_site(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_none_or(|s| s != "cross-site")
}

#[derive(Template)]
#[template(path = "public/access.html")]
struct AccessTpl {
    l: Layout,
    /// `form`, `sent`, `link`, `bad_link`.
    view: &'static str,
    error: Option<&'static str>,
    back: String,
    email: String,
    by_email: bool,
    by_password: bool,
    /// The dashboard sign-in (on the main host only: its cookie lives there).
    sso: Option<String>,
    token: String,
}

fn html(status: StatusCode, t: &AccessTpl) -> Response {
    match t.render() {
        Ok(body) => {
            let mut r = (status, body).into_response();
            let h = r.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            h.insert(
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            );
            h.insert("x-robots-tag", HeaderValue::from_static("noindex"));
            r
        }
        Err(e) => crate::auth::internal_error(e),
    }
}

fn host_of(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(|h| h.split(':').next().unwrap_or(h).to_ascii_lowercase())
}

async fn tpl(
    st: &AppState,
    page: &Page,
    headers: &HeaderMap,
    view: &'static str,
    back: String,
) -> AccessTpl {
    let on_custom_domain = page.custom_domain.is_some() && page.custom_domain == host_of(headers);
    let sso = (st.auth.is_some() && !on_custom_domain).then(|| {
        let q: String = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("return_to", &back)
            .finish();
        format!("/admin/login?{q}")
    });
    let smtp = yasp_notify::worker::smtp_configured(&st.db)
        .await
        .unwrap_or(false);
    AccessTpl {
        l: layout(page, yasp_db::now_ms()),
        view,
        error: None,
        back,
        email: String::new(),
        by_email: !page.access.viewers.is_empty() && smtp,
        by_password: page.access.password_hash.is_some(),
        sso,
        token: String::new(),
    }
}

#[derive(Deserialize)]
struct BackQuery {
    return_to: Option<String>,
}

async fn form(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<BackQuery>,
) -> Response {
    let page = match load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let root = crate::public::current().map(|c| c.root).unwrap_or_default();
    if !page.private {
        return Redirect::to(&format!("{root}/")).into_response();
    }
    let back = safe_back(&root, q.return_to.as_deref());
    html(
        StatusCode::OK,
        &tpl(&st, &page, &headers, "form", back).await,
    )
}

fn client_ip(st: &AppState, req: &Request) -> String {
    crate::client::ip(
        req.headers(),
        req.extensions(),
        &st.probe_api.trusted_proxies,
    )
    .map_or_else(|| "unknown".into(), |ip| ip.to_string())
}

async fn send_link(State(st): State<AppState>, req: Request) -> Response {
    let page = match load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let root = crate::public::current().map(|c| c.root).unwrap_or_default();
    let headers = req.headers().clone();
    // a demo install sends no email: visitors could otherwise mail any address
    if !page.private || !same_site(&headers) || crate::public::current().is_some_and(|c| c.demo) {
        return crate::public_not_found();
    }
    let ip = client_ip(&st, &req);
    let Ok(form) = FormData::from_request(req, &st).await else {
        return (StatusCode::BAD_REQUEST, "bad form\n").into_response();
    };
    let back = safe_back(&root, form.get("return_to"));
    let mut t = tpl(&st, &page, &headers, "form", back.clone()).await;
    let email = form.get("email").unwrap_or("").trim().to_ascii_lowercase();
    t.email.clone_from(&email);
    if !email.contains('@') || email.len() > 254 || !yasp_notify::email::is_valid_mailbox(&email) {
        t.error = Some(crate::i18n::t("Enter your email address."));
        return html(StatusCode::UNPROCESSABLE_ENTITY, &t);
    }
    let now = yasp_db::now_ms();
    if !crate::client::allow(
        &format!("access-mail:{}", crate::client::rate_key(&ip)),
        10,
        3_600_000,
        now,
    ) {
        t.error = Some(crate::i18n::t("Too many attempts. Try again later."));
        return html(StatusCode::TOO_MANY_REQUESTS, &t);
    }
    // the same answer whether or not the address may see the page
    if page.access.admits_email(&email) {
        match email_logins::create(&st.db, &email, Some(page.id), &back, now).await {
            Ok(Some(token)) => {
                let url = format!("{}/access/link/{token}", crate::public::page_base(&page));
                let mail = link_mail(&page, &url);
                let (db, keyring, base) = (
                    st.db.clone(),
                    st.keyring.clone(),
                    st.probe_api.base_url.clone(),
                );
                // sent in the background: how long a reply takes mustn't tell who is listed
                tokio::spawn(async move {
                    match yasp_notify::worker::send_direct(&db, &keyring, &base, &email, &mail)
                        .await
                    {
                        Ok(yasp_notify::Sent::Ok(_)) => {}
                        Ok(other) => tracing::warn!(?other, "sign-in link not sent"),
                        Err(e) => tracing::warn!(error = %e, "sign-in link not sent"),
                    }
                });
            }
            Ok(None) => {}
            Err(e) => return crate::auth::internal_error(e),
        }
    }
    t.view = "sent";
    html(StatusCode::OK, &t)
}

fn link_mail(page: &Page, url: &str) -> yasp_notify::subscriber::Mail {
    let name = &page.name;
    let subject = crate::i18n::t("Sign in to {0}").replace("{0}", name);
    let intro = crate::i18n::t("Open this link to see the {0} status page:").replace("{0}", name);
    let note = crate::i18n::t(
        "It works once, within 15 minutes. If you didn't ask for it, you can ignore this email.",
    );
    let button = crate::i18n::t("Sign in");
    let esc = crate::pages::esc;
    yasp_notify::subscriber::Mail {
        text: format!("{intro}\n\n{url}\n\n{note}\n"),
        html: format!(
            "<!doctype html><html><body style=\"font-family:system-ui,sans-serif;line-height:1.5\">\
             <p>{}</p><p><a href=\"{}\" style=\"display:inline-block;padding:.6em 1.1em;background:#161616;color:#fff;text-decoration:none\">{}</a></p>\
             <p style=\"color:#555\">{}</p></body></html>",
            esc(&intro),
            esc(url),
            esc(button),
            esc(note)
        ),
        subject,
        unsubscribe: None,
        thread: None,
    }
}

async fn link_page(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(crate::params::Token { token }): Path<crate::params::Token>,
) -> Response {
    let page = match load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let mut t = tpl(&st, &page, &headers, "link", String::new()).await;
    match email_logins::peek(&st.db, &token, yasp_db::now_ms()).await {
        Ok(Some(l)) if l.page_id == Some(page.id) => {
            t.email = l.email;
            t.token = token;
            html(StatusCode::OK, &t)
        }
        Ok(_) => {
            t.view = "bad_link";
            html(StatusCode::NOT_FOUND, &t)
        }
        Err(e) => crate::auth::internal_error(e),
    }
}

async fn use_link(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(crate::params::Token { token }): Path<crate::params::Token>,
) -> Response {
    let page = match load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if !same_site(&headers) {
        return crate::public_not_found();
    }
    let root = crate::public::current().map(|c| c.root).unwrap_or_default();
    let now = yasp_db::now_ms();
    // only this page's links, and only while the address is still a viewer
    let ok = match email_logins::peek(&st.db, &token, now).await {
        Ok(Some(l)) => l.page_id == Some(page.id) && page.access.admits_email(&l.email),
        Ok(None) => false,
        Err(e) => return crate::auth::internal_error(e),
    };
    let used = if ok {
        match email_logins::consume(&st.db, &token, now).await {
            Ok(l) => l,
            Err(e) => return crate::auth::internal_error(e),
        }
    } else {
        None
    };
    let Some(l) = used else {
        let mut t = tpl(&st, &page, &headers, "bad_link", String::new()).await;
        t.view = "bad_link";
        return html(StatusCode::NOT_FOUND, &t);
    };
    let cookie = match grant_cookie(&st, &page, Some(l.email.clone()), None) {
        Ok(c) => c,
        Err(r) => return r,
    };
    tracing::info!(page = %page.slug, "viewer signed in by email link");
    let mut res = Redirect::to(&safe_back(&root, Some(&l.return_to))).into_response();
    res.headers_mut().append(header::SET_COOKIE, cookie);
    res
}

async fn password(State(st): State<AppState>, req: Request) -> Response {
    let page = match load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let headers = req.headers().clone();
    let Some(hash) = page.access.password_hash.clone().filter(|_| page.private) else {
        return crate::public_not_found();
    };
    if !same_site(&headers) {
        return crate::public_not_found();
    }
    let root = crate::public::current().map(|c| c.root).unwrap_or_default();
    let ip = client_ip(&st, &req);
    let Ok(form) = FormData::from_request(req, &st).await else {
        return (StatusCode::BAD_REQUEST, "bad form\n").into_response();
    };
    let back = safe_back(&root, form.get("return_to"));
    let now = yasp_db::now_ms();
    if !crate::client::allow(
        &format!("access-pw:{}", crate::client::rate_key(&ip)),
        10,
        15 * 60_000,
        now,
    ) {
        let mut t = tpl(&st, &page, &headers, "form", back).await;
        t.error = Some(crate::i18n::t("Too many attempts. Try again later."));
        return html(StatusCode::TOO_MANY_REQUESTS, &t);
    }
    let given = form.get("password").unwrap_or("").to_owned();
    let check = hash.clone();
    let ok = tokio::task::spawn_blocking(move || yasp_crypto::password::verify(&given, &check))
        .await
        .unwrap_or(false);
    if !ok {
        let mut t = tpl(&st, &page, &headers, "form", back).await;
        t.error = Some(crate::i18n::t("That password isn't right."));
        return html(StatusCode::UNAUTHORIZED, &t);
    }
    let cookie = match grant_cookie(&st, &page, None, Some(pw_fingerprint(&hash))) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let mut res = Redirect::to(&back).into_response();
    res.headers_mut().append(header::SET_COOKIE, cookie);
    res
}

async fn leave(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let page = match load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if !same_site(&headers) {
        return crate::public_not_found();
    }
    let root = crate::public::current().map(|c| c.root).unwrap_or_default();
    let mut res = Redirect::to(&format!("{root}/access")).into_response();
    res.headers_mut()
        .append(header::SET_COOKIE, set_cookie(&cookie_name(&page), "", 0));
    res
}

#[cfg(test)]
mod tests {
    use super::safe_back;

    #[test]
    fn back_stays_on_the_page() {
        assert_eq!(safe_back("", Some("/history")), "/history");
        assert_eq!(
            safe_back("/p/acme", Some("/p/acme/history")),
            "/p/acme/history"
        );
        assert_eq!(safe_back("/p/acme", Some("/p/other/")), "/p/acme/");
        for bad in [
            "//evil.example",
            "https://evil.example",
            "/\\x",
            "/access",
            "/access/link/x",
        ] {
            assert_eq!(safe_back("", Some(bad)), "/", "{bad}");
        }
        assert_eq!(safe_back("", None), "/");
    }
}
