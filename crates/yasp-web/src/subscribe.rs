//! Subscriptions on the public page.
//!
//! - `/subscribe`: email form (double opt-in), browser notifications, feeds.
//! - `/s/confirm/{token}`, `/s/manage/{token}`, `/s/unsubscribe/{token}`: links from emails.
//!   A GET only shows a page with a button; the button POSTs. Mail scanners that prefetch
//!   links therefore can't confirm or unsubscribe anyone. The unsubscribe URL
//!   also accepts RFC 8058 one-click POSTs from mail clients.
//! - `/push/subscribe`, `/push/unsubscribe`: JSON from the page's script; `/sw.js` is the
//!   service worker that shows notifications.
//!
//! Abuse controls: per-IP limits, a honeypot field, at most three mails per
//! address per day, and the same answer whether or not an address is already subscribed.

use askama::Template;
use axum::Router;
use axum::extract::{FromRequest, Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use yasp_db::repo::components;
use yasp_db::repo::events::{self, NewEvent};
use yasp_db::repo::pages::Page;
use yasp_db::repo::subscribers::{self, PushKeys, Subscribed, Subscriber};
use yasp_model::ComponentId;
use yasp_notify::tokens::{self, Purpose};

use crate::AppState;
use crate::admin::FormData;
use crate::filters;
use crate::public::{Layout, layout, load_page, not_found};

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/subscribe", get(form).post(subscribe))
        .route("/s/confirm/{token}", get(confirm_page).post(confirm))
        .route("/s/manage/{token}", get(manage_page).post(manage))
        .route(
            "/s/unsubscribe/{token}",
            get(unsubscribe_page).post(unsubscribe),
        )
        .route("/push/subscribe", post(push_subscribe))
        .route("/push/unsubscribe", post(push_unsubscribe))
        .route("/sw.js", get(service_worker))
        .route("/manifest.webmanifest", get(manifest))
}

const SW_JS: &str = include_str!("../assets/sw.js");

struct Choice {
    id: String,
    name: String,
    checked: bool,
}

#[derive(Template)]
#[template(path = "public/subscribe.html")]
struct SubTpl {
    l: Layout,
    /// `form`, `sent`, `confirm`, `manage`, `unsubscribe`, `gone`, `off`.
    view: &'static str,
    error: Option<String>,
    notice: Option<&'static str>,
    email: String,
    /// The chosen destination: `email`, `slack`, `teams` or `webhook`.
    via: String,
    vias: [(&'static str, &'static str); 4],
    hook_url: String,
    whole_page: bool,
    comps: Vec<Choice>,
    token: String,
    vapid: Option<String>,
}

impl SubTpl {
    fn new(page: &Page, view: &'static str) -> Self {
        Self {
            l: layout(page, yasp_db::now_ms()),
            view,
            error: None,
            notice: None,
            email: String::new(),
            via: "email".into(),
            vias: [
                ("email", crate::i18n::t("Email")),
                ("slack", "Slack"),
                ("teams", "Microsoft Teams"),
                ("webhook", crate::i18n::t("Webhook")),
            ],
            hook_url: String::new(),
            whole_page: true,
            comps: Vec::new(),
            token: String::new(),
            vapid: None,
        }
    }
}

fn html(status: StatusCode, t: &SubTpl) -> Response {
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

async fn choices(st: &AppState, chosen: &[ComponentId]) -> yasp_db::Result<Vec<Choice>> {
    let page = crate::public::load_page(st).await.ok();
    let mem = match &page {
        Some(p) => crate::public::members(st, p).await?,
        None => None,
    };
    Ok(components::list(&st.db)
        .await?
        .into_iter()
        .filter(|c| mem.as_ref().is_none_or(|m| m.contains(&c.id)))
        .map(|c| Choice {
            checked: chosen.contains(&c.id),
            id: c.id.to_string(),
            name: c.def.name,
        })
        .collect())
}

/// `scope=components` with the ticked `component` ids, or empty for the whole page.
fn picked(form: &FormData) -> Vec<ComponentId> {
    if form.get("scope") != Some("components") {
        return Vec::new();
    }
    form.all("component")
        .iter()
        .filter_map(|c| c.parse().ok())
        .collect()
}

async fn page_or_off(st: &AppState) -> Result<Page, Response> {
    let page = load_page(st).await?;
    if page.private {
        return Err(not_found());
    }
    Ok(page)
}

async fn vapid_key(st: &AppState) -> Option<String> {
    let w = st.notifier.as_ref()?;
    match w.vapid().await {
        Ok(v) => Some(v.public_key().to_owned()),
        Err(e) => {
            tracing::warn!(error = %e, "no VAPID key; browser notifications are off");
            None
        }
    }
}

async fn form(State(st): State<AppState>) -> Response {
    let page = match page_or_off(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if !page.allow_subscribe {
        return html(StatusCode::OK, &SubTpl::new(&page, "off"));
    }
    let mut t = SubTpl::new(&page, "form");
    t.comps = match choices(&st, &[]).await {
        Ok(c) => c,
        Err(e) => return crate::auth::internal_error(e),
    };
    t.vapid = vapid_key(&st).await;
    html(StatusCode::OK, &t)
}

async fn subscribe(State(st): State<AppState>, req: Request) -> Response {
    let page = match page_or_off(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if !page.allow_subscribe {
        return html(StatusCode::OK, &SubTpl::new(&page, "off"));
    }
    let ip = crate::client::ip(
        req.headers(),
        req.extensions(),
        &st.probe_api.trusted_proxies,
    )
    .map_or_else(|| "unknown".to_owned(), |i| i.to_string());
    let form = match FormData::from_request(req, &st).await {
        Ok(f) => f,
        Err(r) => return r,
    };
    let now = yasp_db::now_ms();
    // a filled honeypot means a bot: pretend it worked
    if form.text("website").is_some() {
        return html(StatusCode::OK, &SubTpl::new(&page, "sent"));
    }
    let chosen = picked(&form);
    let again = |error: String| async {
        let mut t = SubTpl::new(&page, "form");
        t.error = Some(error);
        t.email = form.get("email").unwrap_or_default().to_owned();
        t.via = form.get("via").unwrap_or("email").to_owned();
        t.hook_url = form.get("hook_url").unwrap_or_default().to_owned();
        t.whole_page = chosen.is_empty();
        t.comps = choices(&st, &chosen).await.unwrap_or_default();
        t.vapid = vapid_key(&st).await;
        html(StatusCode::UNPROCESSABLE_ENTITY, &t)
    };
    if form.get("scope") == Some("components") && chosen.is_empty() {
        return again(
            crate::i18n::t("Pick at least one component, or follow the whole page.").into(),
        )
        .await;
    }
    if !crate::client::allow(
        &format!("subscribe:{}", crate::client::rate_key(&ip)),
        5,
        3_600_000,
        now,
    ) {
        return again(
            crate::i18n::t("Too many sign-ups from your network. Try again in an hour.").into(),
        )
        .await;
    }
    let hook = match form.get("via") {
        Some("slack") => Some(subscribers::Kind::Slack),
        Some("teams") => Some(subscribers::Kind::Teams),
        Some("webhook") => Some(subscribers::Kind::Webhook),
        _ => None,
    };
    let outcome = match hook {
        Some(kind) => {
            subscribers::subscribe_hook(
                &st.db,
                page.id,
                kind,
                form.get("hook_url").unwrap_or_default(),
                &chosen,
                &page.language,
                now,
            )
            .await
        }
        None => {
            subscribers::subscribe_email(
                &st.db,
                page.id,
                form.get("email").unwrap_or_default(),
                &chosen,
                &page.language,
                now,
            )
            .await
        }
    };
    let (kind, sub) = match outcome {
        Ok(Subscribed::Confirm(s)) => ("subscriber.confirm", Some(s)),
        Ok(Subscribed::Already(s)) => ("subscriber.already", Some(s)),
        Ok(Subscribed::Capped) => ("", None),
        Err(yasp_db::Error::Invalid { .. }) => {
            let msg = match hook {
                Some(subscribers::Kind::Slack) => crate::i18n::t(
                    "Enter a Slack incoming webhook address, starting with https://hooks.slack.com/.",
                ),
                Some(subscribers::Kind::Teams) => {
                    crate::i18n::t("Enter the address of a Teams Workflows webhook.")
                }
                Some(_) => crate::i18n::t("Enter the full address, starting with https://."),
                None => crate::i18n::t("Enter an email address like you@example.com."),
            };
            return again(msg.into()).await;
        }
        Err(e) => return crate::auth::internal_error(e),
    };
    if let Some(s) = sub {
        let ev = NewEvent {
            kind: kind.into(),
            payload: serde_json::json!({ "subscriber_id": s.id }),
            incident_id: None,
            monitor_id: None,
            notify_subscribers: false,
        };
        if let Err(e) = events::append(&st.db, ev, now).await {
            return crate::auth::internal_error(e);
        }
    }
    html(
        StatusCode::OK,
        &SubTpl::new(&page, if hook.is_some() { "posted" } else { "sent" }),
    )
}

/// The subscriber named by a token, or a "this link no longer works" page.
async fn from_token(
    st: &AppState,
    page: &Page,
    token: &str,
    purpose: Purpose,
) -> Result<Subscriber, Response> {
    let gone = || html(StatusCode::NOT_FOUND, &SubTpl::new(page, "gone"));
    let Some(id) = tokens::verify(&st.keyring, token, purpose, yasp_db::now_ms()) else {
        return Err(gone());
    };
    match subscribers::get(&st.db, id).await {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(gone()),
        Err(e) => Err(crate::auth::internal_error(e)),
    }
}

async fn confirm_page(
    State(st): State<AppState>,
    Path(crate::params::Token { token }): Path<crate::params::Token>,
) -> Response {
    let page = match load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let s = match from_token(&st, &page, &token, Purpose::Confirm).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if s.confirmed_at.is_some() {
        return Redirect::to(&format!(
            "{}/s/manage/{}",
            root(),
            tokens::make(&st.keyring, Purpose::Manage, s.id, yasp_db::now_ms())
        ))
        .into_response();
    }
    let mut t = SubTpl::new(&page, "confirm");
    t.email = address_of(&s);
    t.token = token;
    html(StatusCode::OK, &t)
}

async fn confirm(
    State(st): State<AppState>,
    Path(crate::params::Token { token }): Path<crate::params::Token>,
) -> Response {
    let page = match load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let s = match from_token(&st, &page, &token, Purpose::Confirm).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let now = yasp_db::now_ms();
    if let Err(e) = subscribers::confirm(&st.db, s.id, now).await {
        return crate::auth::internal_error(e);
    }
    Redirect::to(&format!(
        "{}/s/manage/{}?ok=confirmed",
        root(),
        tokens::make(&st.keyring, Purpose::Manage, s.id, now)
    ))
    .into_response()
}

async fn manage_view(
    st: &AppState,
    page: &Page,
    s: &Subscriber,
    token: String,
    notice: Option<&'static str>,
) -> Response {
    let mut t = SubTpl::new(page, "manage");
    t.email = address_of(s);
    t.whole_page = s.components.is_empty();
    t.comps = match choices(st, &s.components).await {
        Ok(c) => c,
        Err(e) => return crate::auth::internal_error(e),
    };
    t.token = token;
    t.notice = notice;
    html(StatusCode::OK, &t)
}

async fn manage_page(
    State(st): State<AppState>,
    Path(crate::params::Token { token }): Path<crate::params::Token>,
    req: Request,
) -> Response {
    let page = match load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let s = match from_token(&st, &page, &token, Purpose::Manage).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let notice = match req.uri().query() {
        Some(q) if q.contains("ok=confirmed") => Some(crate::i18n::t(
            "You're subscribed. Updates arrive as they're posted.",
        )),
        Some(q) if q.contains("ok=saved") => Some(crate::i18n::t("Saved.")),
        _ => None,
    };
    manage_view(&st, &page, &s, token, notice).await
}

async fn manage(
    State(st): State<AppState>,
    Path(crate::params::Token { token }): Path<crate::params::Token>,
    form: FormData,
) -> Response {
    let page = match load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let s = match from_token(&st, &page, &token, Purpose::Manage).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let chosen = picked(&form);
    if form.get("scope") == Some("components") && chosen.is_empty() {
        let mut t = SubTpl::new(&page, "manage");
        t.email = address_of(&s);
        t.whole_page = false;
        t.comps = choices(&st, &[]).await.unwrap_or_default();
        t.token = token;
        t.error =
            Some(crate::i18n::t("Pick at least one component, or follow the whole page.").into());
        return html(StatusCode::UNPROCESSABLE_ENTITY, &t);
    }
    if let Err(e) = subscribers::set_components(&st.db, s.id, &chosen).await {
        return crate::auth::internal_error(e);
    }
    Redirect::to(&format!("{}/s/manage/{token}?ok=saved", root())).into_response()
}

async fn unsubscribe_page(
    State(st): State<AppState>,
    Path(crate::params::Token { token }): Path<crate::params::Token>,
) -> Response {
    let page = match load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let s = match from_token(&st, &page, &token, Purpose::Manage).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let mut t = SubTpl::new(&page, "unsubscribe");
    t.email = address_of(&s);
    t.token = token;
    html(StatusCode::OK, &t)
}

/// Deletes the subscriber. Also the RFC 8058 one-click target, so it never needs a session
/// or CSRF token: the token in the URL is the authority.
async fn unsubscribe(
    State(st): State<AppState>,
    Path(crate::params::Token { token }): Path<crate::params::Token>,
) -> Response {
    let page = match load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(id) = tokens::verify(&st.keyring, &token, Purpose::Manage, yasp_db::now_ms()) else {
        return html(StatusCode::NOT_FOUND, &SubTpl::new(&page, "gone"));
    };
    if let Err(e) = subscribers::delete(&st.db, id).await {
        return crate::auth::internal_error(e);
    }
    html(StatusCode::OK, &SubTpl::new(&page, "bye"))
}

#[derive(serde::Deserialize)]
struct PushSub {
    subscription: PushSubscription,
    #[serde(default)]
    components: Vec<String>,
}

#[derive(serde::Deserialize)]
struct PushSubscription {
    endpoint: String,
    keys: PushSubKeys,
}

#[derive(serde::Deserialize)]
struct PushSubKeys {
    p256dh: String,
    auth: String,
}

#[derive(serde::Deserialize)]
struct PushEndpoint {
    endpoint: String,
}

fn json_body<T: serde::de::DeserializeOwned>(
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> Result<T, Response> {
    // a JSON content type can't be sent cross-site without a CORS preflight
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if !is_json {
        return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, "send application/json").into_response());
    }
    serde_json::from_slice(body)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())
}

async fn push_subscribe(State(st): State<AppState>, req: Request) -> Response {
    let page = match page_or_off(&st).await {
        Ok(p) if p.allow_subscribe => p,
        Ok(_) => return (StatusCode::FORBIDDEN, "subscriptions are off").into_response(),
        Err(r) => return r,
    };
    let ip = crate::client::ip(
        req.headers(),
        req.extensions(),
        &st.probe_api.trusted_proxies,
    )
    .map_or_else(|| "unknown".to_owned(), |i| i.to_string());
    let now = yasp_db::now_ms();
    if !crate::client::allow(
        &format!("push:{}", crate::client::rate_key(&ip)),
        20,
        3_600_000,
        now,
    ) {
        return (StatusCode::TOO_MANY_REQUESTS, "slow down").into_response();
    }
    let (parts, body) = req.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, 16 * 1024).await else {
        return (StatusCode::PAYLOAD_TOO_LARGE, "too large").into_response();
    };
    let p: PushSub = match json_body(&parts.headers, &bytes) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let comps: Vec<ComponentId> = p.components.iter().filter_map(|c| c.parse().ok()).collect();
    let keys = PushKeys {
        endpoint: p.subscription.endpoint,
        p256dh: p.subscription.keys.p256dh,
        auth: p.subscription.keys.auth,
    };
    match subscribers::upsert_push(&st.db, page.id, &keys, &comps, &page.language, now).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(yasp_db::Error::Invalid { reason, .. }) => {
            (StatusCode::BAD_REQUEST, reason).into_response()
        }
        Err(e) => crate::auth::internal_error(e),
    }
}

async fn push_unsubscribe(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, 16 * 1024).await else {
        return (StatusCode::PAYLOAD_TOO_LARGE, "too large").into_response();
    };
    let p: PushEndpoint = match json_body(&parts.headers, &bytes) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match subscribers::delete_push(&st.db, &p.endpoint).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => crate::auth::internal_error(e),
    }
}

async fn service_worker() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        SW_JS,
    )
        .into_response()
}

async fn manifest(State(st): State<AppState>) -> Response {
    let page = match load_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let body = serde_json::json!({
        "name": page.name,
        "short_name": page.name.chars().take(12).collect::<String>(),
        "start_url": format!("{}/", root()),
        "scope": format!("{}/", root()),
        "display": "standalone",
        "background_color": "#E4E5E0",
        "theme_color": page.accent.clone().unwrap_or_else(|| "#000000".into()),
        "icons": [{"src": format!("/static/favicon-operational.svg?v={}", *crate::assets::VERSION), "sizes": "any", "type": "image/svg+xml"}],
    });
    (
        [
            (header::CONTENT_TYPE, "application/manifest+json"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        body.to_string(),
    )
        .into_response()
}

/// The path prefix of the page being served (`/p/{slug}` or nothing).
fn root() -> String {
    crate::public::current().map(|c| c.root).unwrap_or_default()
}

/// Where a subscriber's updates go, in words: the email address, "this browser", "your Slack
/// channel", or the webhook's host. Never the full Slack, Teams or webhook address, which is
/// a credential.
pub(crate) fn address_of(s: &subscribers::Subscriber) -> String {
    use subscribers::Kind;
    let host = || {
        s.hook_url
            .as_deref()
            .and_then(|u| url::Url::parse(u).ok())
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default()
    };
    match s.kind {
        Kind::Email => s.email.clone().unwrap_or_default(),
        Kind::Push => crate::i18n::t("this browser").to_owned(),
        Kind::Slack => crate::i18n::t("a Slack channel").to_owned(),
        Kind::Teams => crate::i18n::t("a Microsoft Teams channel").to_owned(),
        Kind::Webhook => crate::i18n::tf("a webhook at {0}", &[&host()]),
    }
}
