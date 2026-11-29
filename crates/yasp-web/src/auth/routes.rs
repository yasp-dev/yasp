//! `/admin/login`, `/admin/auth/callback` and `/admin/logout`.

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use yasp_crypto::{Purpose, Sealed};
use yasp_db::repo::{sessions, users};

use super::Auth;
use super::roles::{Identity, claim_values};
use super::session::{
    CurrentUser, LOGIN, SESSION, clear_cookie, internal, read_cookie, set_cookie,
};
use crate::AppState;
use crate::pages::{self, esc, page};

/// How long a started login stays valid.
const LOGIN_TTL_MS: i64 = 10 * 60 * 1000;

/// The auth routes (mounted under `/admin`).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/login", get(login))
        .route("/auth/callback", get(callback))
        .route("/logout", post(logout))
}

#[derive(Serialize, Deserialize)]
struct LoginState {
    state: String,
    nonce: String,
    pkce: String,
    return_to: String,
    exp: i64,
}

/// Only same-site dashboard and status-page paths; anything else (absolute URLs, `//host`, backslashes)
/// falls back to `/admin`, so the login flow can't be used as an open redirect.
fn safe_return_to(r: Option<&str>) -> String {
    match r {
        Some(p)
            if (p.starts_with("/admin")
                || p == "/"
                || p.starts_with("/?")
                || p.starts_with("/incidents/")
                || p.starts_with("/history")
                || p.starts_with("/components/"))
                && !p.contains("//")
                && !p.contains('\\')
                && !p.chars().any(char::is_control) =>
        {
            p.to_owned()
        }
        _ => "/admin".to_owned(),
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    return_to: Option<String>,
    /// `oidc` or `saml`, when both are configured.
    via: Option<String>,
}

async fn login(State(state): State<AppState>, Query(q): Query<LoginQuery>) -> Response {
    let Some(auth) = state.auth.clone() else {
        return pages::dashboard_disabled();
    };
    let back = safe_return_to(q.return_to.as_deref());
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", &back)
        .finish();
    let oidc = match (&auth.oidc, &auth.saml, q.via.as_deref()) {
        (Some(o), _, Some("oidc")) | (Some(o), None, _) => o,
        (_, Some(_), Some("saml")) | (None, Some(_), _) => {
            return Redirect::to(&format!("/saml/login?{encoded}")).into_response();
        }
        (Some(_), Some(_), _) => {
            // both configured: let the person pick
            return axum::response::Html(choice_page(&esc(&encoded))).into_response();
        }
        (None, None, _) => return pages::dashboard_disabled(),
    };
    let begin = match oidc.begin().await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "cannot start login");
            return page(
                StatusCode::BAD_GATEWAY,
                "Identity provider unreachable",
                "yasp couldn't reach the identity provider. If it is down, post updates with \
                 the break-glass CLI on the server (`yasp incident …`).",
            );
        }
    };
    let ls = LoginState {
        state: begin.state,
        nonce: begin.nonce,
        pkce: begin.pkce_verifier,
        return_to: safe_return_to(q.return_to.as_deref()),
        exp: yasp_db::now_ms() + LOGIN_TTL_MS,
    };
    let sealed = match serde_json::to_vec(&ls)
        .map_err(|e| e.to_string())
        .and_then(|j| {
            auth.keyring
                .seal(Purpose::Sessions, b"login", &j)
                .map_err(|e| e.to_string())
        }) {
        Ok(s) => s.to_compact(),
        Err(e) => return internal(e),
    };
    let mut res = Redirect::to(&begin.url).into_response();
    res.headers_mut().append(
        header::SET_COOKIE,
        set_cookie(
            &auth,
            &auth.cookie_name(LOGIN),
            &sealed,
            LOGIN_TTL_MS / 1000,
        ),
    );
    res
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

fn restart(auth: &Auth, title: &str, msg: &str, status: StatusCode) -> Response {
    let mut res = page(
        status,
        title,
        &format!("{} <a href=\"/admin/login\">Sign in again</a>.", esc(msg)),
    );
    res.headers_mut().append(
        header::SET_COOKIE,
        clear_cookie(auth, &auth.cookie_name(LOGIN)),
    );
    res
}

async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(auth) = state.auth.clone() else {
        return pages::dashboard_disabled();
    };
    if let Some(err) = q.error {
        tracing::info!(error = %err, description = ?q.error_description, "IdP refused the login");
        return restart(
            &auth,
            "Sign-in cancelled",
            "The identity provider did not sign you in.",
            StatusCode::UNAUTHORIZED,
        );
    }
    let ls: Option<LoginState> = read_cookie(&headers, &auth.cookie_name(LOGIN))
        .and_then(|c| Sealed::from_compact(c).ok())
        .and_then(|s| auth.keyring.open(Purpose::Sessions, b"login", &s).ok())
        .and_then(|j| serde_json::from_slice(&j).ok());
    let Some(ls) = ls.filter(|ls| ls.exp > yasp_db::now_ms()) else {
        return restart(
            &auth,
            "Sign-in expired",
            "This sign-in attempt expired or came from another browser.",
            StatusCode::BAD_REQUEST,
        );
    };
    let state_ok = q
        .state
        .as_deref()
        .is_some_and(|s| yasp_crypto::token::ct_eq(s.as_bytes(), ls.state.as_bytes()));
    let (true, Some(code)) = (state_ok, q.code) else {
        return restart(
            &auth,
            "Sign-in failed",
            "The sign-in response didn't match this browser's request.",
            StatusCode::BAD_REQUEST,
        );
    };

    let Some(oidc) = auth.oidc.as_ref() else {
        return pages::dashboard_disabled();
    };
    let verified = match oidc.finish(&code, &ls.pkce, &ls.nonce).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "login failed");
            return restart(
                &auth,
                "Sign-in failed",
                "yasp couldn't verify the sign-in with the identity provider.",
                StatusCode::BAD_GATEWAY,
            );
        }
    };
    let values = claim_values(&verified.payload, &auth.roles.claim);
    complete_login(
        &state,
        &auth,
        &auth.roles,
        LoginFacts {
            issuer: verified.issuer,
            subject: verified.subject,
            email: verified.email,
            name: verified.name,
            email_verified: verified.email_verified,
            groups: values,
        },
        &ls.return_to,
    )
    .await
}

/// What an identity provider vouched for.
pub(crate) struct LoginFacts {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub email_verified: bool,
    pub groups: Vec<String>,
}

/// Finishes a verified sign-in (OIDC or SAML): records the user, maps the role (SCIM groups
/// included), creates the session and goes back where the person was headed.
pub(crate) async fn complete_login(
    state: &AppState,
    auth: &Auth,
    roles: &super::RoleMapping,
    f: LoginFacts,
    return_to: &str,
) -> Response {
    let values = f.groups;
    let email_verified = f.email_verified;
    let claim_role = roles.role_for(&Identity {
        claim_values: &values,
        email: f.email.as_deref(),
        email_verified,
    });
    let now = yasp_db::now_ms();
    let user = match users::record_login(
        &state.db,
        &users::Login {
            issuer: f.issuer,
            subject: f.subject,
            email: f.email,
            name: f.name,
            claim_role,
            groups: values.clone(),
            email_verified,
        },
        now,
    )
    .await
    {
        Ok(u) => u,
        Err(e) => return internal(e),
    };
    // groups pushed by SCIM map to roles like the groups claim does
    let user = match yasp_db::repo::scim::groups_of(&state.db, user.id).await {
        Ok(extra) if !extra.is_empty() => {
            let mut all = values.clone();
            all.extend(extra);
            let role = roles.role_for(&Identity {
                claim_values: &all,
                email: user.email.as_deref(),
                email_verified,
            });
            if role == user.claim_role {
                user
            } else {
                match users::set_claim_role(&state.db, user.id, role).await {
                    Ok(()) => users::User {
                        claim_role: role,
                        ..user
                    },
                    Err(e) => return internal(e),
                }
            }
        }
        Ok(_) => user,
        Err(e) => return internal(e),
    };
    let who = user.email.clone().unwrap_or_else(|| user.subject.clone());
    let role = match (user.disabled, user.role()) {
        (false, Some(r)) => r,
        (true, _) => {
            return restart(
                auth,
                "Account disabled",
                &format!("{who} is disabled in yasp."),
                StatusCode::FORBIDDEN,
            );
        }
        (false, None) => {
            return restart(
                auth,
                "No access",
                &format!(
                    "{who} has no yasp role. Ask an admin to grant one, or to map one of your groups."
                ),
                StatusCode::FORBIDDEN,
            );
        }
    };

    let (token, csrf) = match (
        yasp_crypto::token::random_bytes::<32>(),
        yasp_crypto::token::random_bytes::<32>(),
    ) {
        (Ok(t), Ok(c)) => (BASE64URL_NOPAD.encode(&t), c),
        _ => return internal("random number generator failed"),
    };
    let hash = yasp_crypto::token::sha256_hex(token.as_bytes());
    if let Err(e) = sessions::create(
        &state.db,
        &hash,
        user.id,
        role,
        &csrf,
        None,
        auth.lifetimes,
        now,
    )
    .await
    {
        return internal(e);
    }
    tracing::info!(user = %user.id, %role, "signed in");
    let entry = yasp_db::repo::audit::NewEntry {
        actor_kind: yasp_db::repo::audit::ActorKind::User,
        actor_id: Some(user.id.to_string()),
        action: "user.login".into(),
        entity_type: "user".into(),
        entity_id: Some(user.id.to_string()),
        detail: Some(serde_json::json!({ "role": role.as_str() })),
        ip: None,
    };
    if let Err(e) = yasp_db::repo::audit::record(&state.db, entry, now).await {
        tracing::warn!(error = %e, "could not write the audit log");
    }
    let mut res = Redirect::to(return_to).into_response();
    let h = res.headers_mut();
    h.append(
        header::SET_COOKIE,
        clear_cookie(auth, &auth.cookie_name(LOGIN)),
    );
    h.append(
        header::SET_COOKIE,
        set_cookie(
            auth,
            &auth.cookie_name(SESSION),
            &token,
            auth.lifetimes.absolute_ms / 1000,
        ),
    );
    res
}

async fn logout(State(state): State<AppState>, user: CurrentUser) -> Response {
    let Some(auth) = state.auth.clone() else {
        return pages::dashboard_disabled();
    };
    if let Err(e) = sessions::delete(&state.db, &user.session_hash).await {
        return internal(e);
    }
    let mut res = page(
        StatusCode::OK,
        "Signed out",
        "You have been signed out. <a href=\"/admin\">Sign in</a>.",
    );
    res.headers_mut().append(
        header::SET_COOKIE,
        clear_cookie(&auth, &auth.cookie_name(SESSION)),
    );
    res
}

#[cfg(test)]
mod tests {
    use super::safe_return_to;

    #[test]
    fn return_to_is_never_an_open_redirect() {
        assert_eq!(
            safe_return_to(Some("/admin/monitors?x=1")),
            "/admin/monitors?x=1"
        );
        for bad in [
            "https://evil.example",
            "//evil.example",
            "/admin//evil",
            "/\\evil",
            "/public",
            "/admin\n",
        ] {
            assert_eq!(safe_return_to(Some(bad)), "/admin", "{bad:?}");
        }
        assert_eq!(safe_return_to(None), "/admin");
    }
}

/// The SAML routes (mounted at the root, outside the dashboard's CSRF guard: the IdP posts the
/// response from its own site, and the signed response is the proof).
pub fn saml_routes() -> Router<AppState> {
    Router::new()
        .route("/saml/metadata", get(saml_metadata))
        .route("/saml/login", get(saml_login))
        .route("/saml/acs", post(saml_acs))
        .route("/saml/continue", get(saml_continue))
}

/// Cookie remembering where to go after a SAML sign-in.
const SAML_BACK: &str = "yasp_saml_back";

/// The request id for a relay state: a keyed MAC of it, so only yasp can make a pair that
/// matches, and a response must answer the request this relay state was issued with.
fn saml_request_id(auth: &Auth, relay: &str) -> String {
    let tag = auth.keyring.mac(
        Purpose::Sessions,
        format!("saml-request:{relay}").as_bytes(),
    );
    format!("_{}", data_encoding::HEXLOWER.encode(&tag.mac[..20]))
}

async fn saml_metadata(State(state): State<AppState>) -> Response {
    let Some(saml) = state.auth.as_ref().and_then(|a| a.saml.as_ref()) else {
        return crate::public_not_found();
    };
    match saml.metadata_xml() {
        Ok(xml) => (
            [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
            xml,
        )
            .into_response(),
        Err(e) => internal(e),
    }
}

async fn saml_login(State(state): State<AppState>, Query(q): Query<LoginQuery>) -> Response {
    let Some(auth) = state.auth.clone() else {
        return pages::dashboard_disabled();
    };
    let Some(saml) = auth.saml.as_ref() else {
        return crate::public_not_found();
    };
    let nonce = match yasp_crypto::token::random_bytes::<12>() {
        Ok(n) => data_encoding::HEXLOWER.encode(&n),
        Err(_) => return internal("random number generator failed"),
    };
    // short, as SAML wants (80 bytes at most): a nonce and an expiry
    let relay = format!("{nonce}.{}", yasp_db::now_ms() + LOGIN_TTL_MS);
    let (url, _) = match saml.begin(&relay) {
        Ok(x) => x,
        Err(e) => return internal(e),
    };
    // the AuthnRequest's id is the relay state's MAC; rebuild the redirect with it
    let id = saml_request_id(&auth, &relay);
    let url = match rewrite_request_id(&url, &id) {
        Some(u) => u,
        None => return internal("couldn't build the SAML request"),
    };
    let mut res = Redirect::to(&url).into_response();
    res.headers_mut().append(
        header::SET_COOKIE,
        set_cookie(
            &auth,
            &auth.cookie_name(SAML_BACK),
            &url::form_urlencoded::byte_serialize(
                safe_return_to(q.return_to.as_deref()).as_bytes(),
            )
            .collect::<String>(),
            LOGIN_TTL_MS / 1000,
        ),
    );
    res
}

/// Without SAML support there are no SAML requests to rewrite.
#[cfg(not(feature = "saml"))]
fn rewrite_request_id(_url: &str, _id: &str) -> Option<String> {
    None
}

/// Replaces the `ID` of the deflated `SAMLRequest` in an HTTP-Redirect URL.
#[cfg(feature = "saml")]
fn rewrite_request_id(url: &str, id: &str) -> Option<String> {
    use std::io::{Read, Write};
    let mut u = url::Url::parse(url).ok()?;
    let pairs: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let req = pairs.iter().find(|(k, _)| k == "SAMLRequest")?.1.clone();
    let raw = data_encoding::BASE64.decode(req.as_bytes()).ok()?;
    let mut xml = String::new();
    flate2::read::DeflateDecoder::new(&raw[..])
        .read_to_string(&mut xml)
        .ok()?;
    let start = xml.find(" ID=\"")? + 5;
    let end = start + xml[start..].find('"')?;
    xml.replace_range(start..end, id);
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(xml.as_bytes()).ok()?;
    let packed = data_encoding::BASE64.encode(&enc.finish().ok()?);
    u.query_pairs_mut().clear();
    for (k, v) in pairs {
        u.query_pairs_mut()
            .append_pair(&k, if k == "SAMLRequest" { &packed } else { &v });
    }
    Some(u.to_string())
}

#[derive(Deserialize)]
struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: String,
    #[serde(rename = "RelayState")]
    relay_state: Option<String>,
}

async fn saml_acs(State(state): State<AppState>, axum::Form(f): axum::Form<AcsForm>) -> Response {
    let Some(auth) = state.auth.clone() else {
        return pages::dashboard_disabled();
    };
    let Some(saml) = auth.saml.as_ref() else {
        return crate::public_not_found();
    };
    let fail = |msg: &str| {
        page(
            StatusCode::BAD_REQUEST,
            "Sign-in failed",
            &format!("{} <a href=\"/saml/login\">Sign in again</a>.", esc(msg)),
        )
    };
    // only responses to yasp's own, recent requests (no IdP-initiated sign-in)
    let Some(relay) = f.relay_state.filter(|r| r.len() <= 80) else {
        return fail("Sign-ins must start at yasp.");
    };
    let fresh = relay
        .split_once('.')
        .and_then(|(_, exp)| exp.parse::<i64>().ok())
        .is_some_and(|exp| exp > yasp_db::now_ms());
    if !fresh {
        return fail("This sign-in attempt expired.");
    }
    let id = saml_request_id(&auth, &relay);
    let v = match saml.finish(&f.saml_response, &id) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "SAML response rejected");
            return fail("yasp couldn't verify the identity provider's response.");
        }
    };
    complete_login(
        &state,
        &auth,
        &saml.roles,
        LoginFacts {
            issuer: v.issuer,
            subject: v.subject,
            // a SAML IdP vouches for the address it sends
            email_verified: v.email.is_some(),
            email: v.email,
            name: v.name,
            groups: v.groups,
        },
        "/saml/continue",
    )
    .await
}

/// After a SAML sign-in: back to where the person was headed (the cookie is readable now,
/// on a same-site navigation).
async fn saml_continue(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(auth) = state.auth.clone() else {
        return pages::dashboard_disabled();
    };
    let back = read_cookie(&headers, &auth.cookie_name(SAML_BACK))
        .map(|c| {
            url::form_urlencoded::parse(format!("x={c}").as_bytes())
                .map(|(_, v)| v.into_owned())
                .next()
                .unwrap_or_default()
        })
        .map_or_else(|| "/admin".to_owned(), |b| safe_return_to(Some(&b)));
    let mut res = Redirect::to(&back).into_response();
    res.headers_mut().append(
        header::SET_COOKIE,
        clear_cookie(&auth, &auth.cookie_name(SAML_BACK)),
    );
    res
}

/// The sign-in page when both OIDC and SAML are configured: yasp's own look, no script.
fn choice_page(query: &str) -> String {
    let v = &*crate::assets::VERSION;
    format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Sign in · yasp</title>
<style>
@font-face{{font-family:"Chakra Petch";font-weight:700;src:url(/static/chakra-petch-700.woff2?v={v}) format("woff2")}}
@font-face{{font-family:"IBM Plex Sans";font-weight:400;src:url(/static/plex-sans-400.woff2?v={v}) format("woff2")}}
@font-face{{font-family:"IBM Plex Mono";font-weight:600;src:url(/static/plex-mono-600.woff2?v={v}) format("woff2")}}
:root{{color-scheme:light;--bg:#F6F5F0;--card:#fff;--ink:#161616;--mute:#55554F}}
@media(prefers-color-scheme:dark){{:root{{color-scheme:dark;--bg:#121212;--card:#1D1D1B;--ink:#F6F5F0;--mute:#A6A69E}}}}
*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:1.5rem;background:var(--bg);color:var(--ink);font:400 1rem/1.5 "IBM Plex Sans",system-ui,sans-serif}}
main{{width:100%;max-width:26rem;padding:2rem;border:3px solid var(--ink);background:var(--card)}}
.logo{{display:block;height:1.9rem;margin-bottom:1.75rem}}.dark{{display:none}}@media(prefers-color-scheme:dark){{.light{{display:none}}.dark{{display:block}}}}
h1{{margin:0 0 .4rem;font:700 1.9rem/1.1 "Chakra Petch","Arial Narrow",sans-serif}}p{{margin:0 0 1.5rem;color:var(--mute)}}
a.btn{{display:flex;align-items:center;justify-content:center;margin-top:.75rem;padding:.85rem 1rem;border:2px solid var(--ink);font:600 .875rem/1 "IBM Plex Mono",ui-monospace,monospace;letter-spacing:.05em;text-transform:uppercase;text-decoration:none;color:var(--ink);transition:transform .08s,box-shadow .08s}}
a.btn.primary{{background:var(--ink);color:var(--bg)}}
a.btn:hover{{transform:translate(-2px,-2px);box-shadow:3px 3px 0 0 var(--bg),3px 3px 0 2px var(--ink)}}a.btn:focus-visible{{outline:3px dashed var(--ink);outline-offset:3px}}
@media(prefers-reduced-motion:reduce){{a.btn{{transition:none}}}}
</style>
<main><img class="logo light" src="/static/yasp-light.svg?v={v}" alt="YASP"><img class="logo dark" src="/static/yasp-dark.svg?v={v}" alt="YASP">
<h1>Sign in</h1><p>Use your organization's account.</p>
<a class="btn primary" href="/admin/login?via=oidc&amp;{query}">Continue with OpenID Connect</a>
<a class="btn" href="/saml/login?{query}">Continue with SAML</a></main></html>"#
    )
}
