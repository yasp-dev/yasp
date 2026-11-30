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
                || p.starts_with("/components/")
                || p.starts_with("/p/"))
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
    // email sign-in on: show every way in, unless one was picked
    if (auth.email || auth.demo) && q.via.is_none() {
        return axum::response::Html(choice_page(&auth, &back, None)).into_response();
    }
    let oidc = match (&auth.oidc, &auth.saml, q.via.as_deref()) {
        (Some(o), _, Some("oidc")) | (Some(o), None, _) => o,
        (_, Some(_), Some("saml")) | (None, Some(_), _) => {
            return Redirect::to(&format!("/saml/login?{encoded}")).into_response();
        }
        (Some(_), Some(_), _) => {
            // both configured: let the person pick
            return axum::response::Html(choice_page(&auth, &back, None)).into_response();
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
                "yasp couldn't reach the identity provider. While it's down, post updates through \
                 the REST API with an API token, or turn on email sign-in and run \
                 `yasp admin invite --email … --role admin` on the server for a one-time link.",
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
    let expires = relay
        .split_once('.')
        .and_then(|(_, exp)| exp.parse::<i64>().ok())
        .filter(|exp| *exp > yasp_db::now_ms());
    let Some(expires) = expires else {
        return fail("This sign-in attempt expired.");
    };
    let id = saml_request_id(&auth, &relay);
    let v = match saml.finish(&f.saml_response, &id) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "SAML response rejected");
            return fail("yasp couldn't verify the identity provider's response.");
        }
    };
    // each attempt signs in once: a captured response can't be posted again while its
    // attempt is still fresh (claimed only after it verified, so junk can't burn it)
    let key = format!("saml:{}", yasp_crypto::token::sha256_hex(relay.as_bytes()));
    match yasp_db::repo::used_once::claim(&state.db, &key, expires).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!("SAML response replayed");
            return fail("This sign-in response was already used.");
        }
        Err(e) => return internal(e),
    }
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
/// The sign-in page: every configured way in. `sent` replaces the email form with "check
/// your inbox".
fn choice_page(auth: &Auth, back: &str, sent: Option<&str>) -> String {
    let v = &*crate::assets::VERSION;
    let query = esc(&url::form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", back)
        .finish());
    let mut ways = String::new();
    if auth.demo {
        ways.push_str(
            r#"<form method="post" action="/signin/demo"><button class="btn primary">Explore the demo dashboard</button></form><p class="note">Read-only: look at every screen, no account needed.</p>"#,
        );
    }
    let demo_only = auth.demo && auth.oidc.is_none() && auth.saml.is_none() && !auth.email;
    if auth.demo && !demo_only {
        ways.push_str(r#"<p class="or">or, if you run this yasp</p>"#);
    }
    if auth.oidc.is_some() {
        let primary = if auth.demo { "" } else { " primary" };
        ways.push_str(&format!(
            r#"<a class="btn{primary}" href="/admin/login?via=oidc&amp;{query}">Continue with OpenID Connect</a>"#
        ));
    }
    if auth.saml.is_some() {
        ways.push_str(&format!(
            r#"<a class="btn" href="/saml/login?{query}">Continue with SAML</a>"#
        ));
    }
    let sso = !ways.is_empty();
    if auth.email {
        if sso {
            ways.push_str(r#"<p class="or">or</p>"#);
        }
        match sent {
            Some(addr) => ways.push_str(&format!(
                r#"<p class="sent" role="status">If {} has an account, a sign-in link is on its way. It works once, within 15 minutes.</p>"#,
                esc(addr)
            )),
            None => ways.push_str(&format!(
                r#"<form method="post" action="/signin/email"><input type="hidden" name="return_to" value="{}"><label for="email">Email address</label><input id="email" name="email" type="email" autocomplete="email" required placeholder="you@example.com"><button class="btn{}">Email me a sign-in link</button></form>"#,
                esc(back),
                if sso || auth.demo { "" } else { " primary" }
            )),
        }
    }
    let lede = if auth.demo {
        "This is a demo of yasp, the self-hosted status page and uptime monitor."
    } else if sso && auth.email {
        "Use your organization's account, or a link sent to your email."
    } else if sso {
        "Use your organization's account."
    } else {
        "We'll email you a link to sign in."
    };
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
.btn{{display:flex;width:100%;align-items:center;justify-content:center;margin-top:.75rem;padding:.85rem 1rem;border:2px solid var(--ink);background:none;font:600 .875rem/1 "IBM Plex Mono",ui-monospace,monospace;letter-spacing:.05em;text-transform:uppercase;text-decoration:none;color:var(--ink);cursor:pointer;transition:transform .08s,box-shadow .08s}}
.btn.primary{{background:var(--ink);color:var(--bg)}}
.btn:hover{{transform:translate(-2px,-2px);box-shadow:3px 3px 0 0 var(--bg),3px 3px 0 2px var(--ink)}}.btn:focus-visible,input:focus-visible{{outline:3px dashed var(--ink);outline-offset:3px}}
label{{display:block;margin:0 0 .35rem;font-weight:600;font-size:.875rem}}input{{width:100%;padding:.7rem .8rem;border:2px solid var(--ink);background:var(--card);color:var(--ink);font:inherit}}
.or{{margin:1.25rem 0 .75rem;text-align:center;font:600 .75rem "IBM Plex Mono",monospace;text-transform:uppercase;letter-spacing:.1em}}
.note{{margin:.6rem 0 0;font-size:.875rem;text-align:center}}
.sent{{margin:1rem 0 0;padding:.8rem 1rem;border:2px solid var(--ink);color:var(--ink)}}
@media(prefers-reduced-motion:reduce){{.btn{{transition:none}}}}
</style>
<main><img class="logo light" src="/static/yasp-light.svg?v={v}" alt="YASP"><img class="logo dark" src="/static/yasp-dark.svg?v={v}" alt="YASP">
<h1>Sign in</h1><p>{lede}</p>
{ways}</main></html>"#
    )
}

/// Email sign-in (mounted at the root, outside the dashboard's CSRF guard: the person has no
/// session yet). Form posts must be same-site.
pub fn email_routes() -> Router<AppState> {
    Router::new()
        .route("/signin/email", post(email_send))
        .route(
            "/signin/link/{token}",
            get(email_link_page).post(email_link_use),
        )
        .route("/signin/demo", post(demo_signin))
}

/// `[demo]`: signs the visitor in as the shared read-only demo account.
async fn demo_signin(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(auth) = state.auth.clone().filter(|a| a.demo) else {
        return crate::public_not_found();
    };
    if cross_site(&headers) {
        return crate::public_not_found();
    }
    let now = yasp_db::now_ms();
    let user = match users::ensure_demo_account(&state.db, now).await {
        Ok(u) => u,
        Err(e) => return internal(e),
    };
    complete_login(
        &state,
        &auth,
        &auth.roles,
        LoginFacts {
            issuer: user.issuer,
            subject: user.subject,
            email: None,
            name: user.name,
            email_verified: false,
            groups: Vec::new(),
        },
        "/admin",
    )
    .await
}

fn cross_site(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s == "cross-site")
}

/// Whether `email` may get a dashboard sign-in link: an invited, enabled account with a role,
/// or a bootstrap admin.
async fn may_use_email(state: &AppState, auth: &Auth, email: &str) -> yasp_db::Result<bool> {
    if auth
        .roles
        .bootstrap_emails
        .iter()
        .any(|b| b.eq_ignore_ascii_case(email))
    {
        return Ok(true);
    }
    Ok(users::email_account(&state.db, email)
        .await?
        .is_some_and(|u| !u.disabled && u.role().is_some()))
}

/// The mail inviting someone to the dashboard, with a first sign-in link.
pub(crate) fn invite_mail(url: &str, email: &str) -> yasp_notify::subscriber::Mail {
    let mut m = dashboard_link_mail(url);
    m.subject = "You're invited to the yasp dashboard".into();
    let intro = format!(
        "You've been given access to the yasp dashboard as {email}. Next time, ask for a new link on the sign-in page."
    );
    m.text = format!("{intro}\n\n{}", m.text);
    m.html = m
        .html
        .replacen("<p>", &format!("<p>{}</p><p>", esc(&intro)), 1);
    m
}

/// The mail with a dashboard sign-in link.
pub(crate) fn dashboard_link_mail(url: &str) -> yasp_notify::subscriber::Mail {
    yasp_notify::subscriber::Mail {
        subject: "Sign in to yasp".into(),
        text: format!(
            "Open this link to sign in to the yasp dashboard:\n\n{url}\n\nIt works once, within 15 minutes. If you didn't ask for it, you can ignore this email.\n"
        ),
        html: format!(
            "<!doctype html><html><body style=\"font-family:system-ui,sans-serif;line-height:1.5\">\
             <p>Open this link to sign in to the yasp dashboard:</p>\
             <p><a href=\"{u}\" style=\"display:inline-block;padding:.6em 1.1em;background:#161616;color:#fff;text-decoration:none\">Sign in</a></p>\
             <p style=\"color:#555\">It works once, within 15 minutes. If you didn't ask for it, you can ignore this email.</p></body></html>",
            u = esc(url)
        ),
        unsubscribe: None,
        thread: None,
    }
}

async fn email_send(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Response {
    let Some(auth) = state.auth.clone().filter(|a| a.email) else {
        return crate::public_not_found();
    };
    if cross_site(&headers) {
        return crate::public_not_found();
    }
    let ip = crate::client::ip(
        req.headers(),
        req.extensions(),
        &state.probe_api.trusted_proxies,
    )
    .map_or_else(|| "unknown".into(), |ip| ip.to_string());
    let Ok(form) =
        <crate::admin::FormData as axum::extract::FromRequest<AppState>>::from_request(req, &state)
            .await
    else {
        return (StatusCode::BAD_REQUEST, "bad form\n").into_response();
    };
    let back = safe_return_to(form.get("return_to"));
    let email = form.get("email").unwrap_or("").trim().to_ascii_lowercase();
    if !yasp_notify::email::is_valid_mailbox(&email) || !email.contains('@') {
        return axum::response::Html(choice_page(&auth, &back, None)).into_response();
    }
    let now = yasp_db::now_ms();
    if !crate::client::allow(
        &format!("signin-mail:{}", crate::client::rate_key(&ip)),
        10,
        3_600_000,
        now,
    ) {
        return page(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            "Try again later.",
        );
    }
    // the same answer either way, so the form can't tell who has an account
    match may_use_email(&state, &auth, &email).await {
        Ok(true) => match yasp_db::repo::email_logins::create(&state.db, &email, None, &back, now)
            .await
        {
            Ok(Some(token)) => {
                let url = format!(
                    "{}/signin/link/{token}",
                    state.probe_api.base_url.trim_end_matches('/')
                );
                let mail = dashboard_link_mail(&url);
                let (db, keyring, base, to) = (
                    state.db.clone(),
                    state.keyring.clone(),
                    state.probe_api.base_url.clone(),
                    email.clone(),
                );
                tokio::spawn(async move {
                    match yasp_notify::worker::send_direct(&db, &keyring, &base, &to, &mail).await {
                        Ok(yasp_notify::Sent::Ok(_)) => {}
                        Ok(other) => tracing::warn!(?other, "sign-in link not sent"),
                        Err(e) => tracing::warn!(error = %e, "sign-in link not sent"),
                    }
                });
            }
            Ok(None) => {}
            Err(e) => return internal(e),
        },
        Ok(false) => tracing::info!("sign-in link asked for an address without an account"),
        Err(e) => return internal(e),
    }
    axum::response::Html(choice_page(&auth, &back, Some(&email))).into_response()
}

fn link_page(body: &str) -> Response {
    page(StatusCode::OK, "Sign in", body)
}

async fn email_link_page(
    State(state): State<AppState>,
    axum::extract::Path(token): axum::extract::Path<String>,
) -> Response {
    if state.auth.as_ref().is_none_or(|a| !a.email) {
        return crate::public_not_found();
    }
    match yasp_db::repo::email_logins::peek(&state.db, &token, yasp_db::now_ms()).await {
        Ok(Some(l)) if l.page_id.is_none() => link_page(&format!(
            "Continue as {}.</p><form method=\"post\"><button>Sign in</button></form><p>",
            esc(&l.email)
        )),
        Ok(_) => page(
            StatusCode::NOT_FOUND,
            "This link doesn't work any more",
            "Sign-in links work once, within 15 minutes. <a href=\"/admin/login\">Ask for a new one</a>.",
        ),
        Err(e) => internal(e),
    }
}

async fn email_link_use(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path(token): axum::extract::Path<String>,
) -> Response {
    let Some(auth) = state.auth.clone().filter(|a| a.email) else {
        return crate::public_not_found();
    };
    if cross_site(&headers) {
        return crate::public_not_found();
    }
    let now = yasp_db::now_ms();
    let link = match yasp_db::repo::email_logins::peek(&state.db, &token, now).await {
        Ok(Some(l)) if l.page_id.is_none() => {
            match yasp_db::repo::email_logins::consume(&state.db, &token, now).await {
                Ok(l) => l,
                Err(e) => return internal(e),
            }
        }
        Ok(_) => None,
        Err(e) => return internal(e),
    };
    let Some(l) = link else {
        return page(
            StatusCode::NOT_FOUND,
            "This link doesn't work any more",
            "Sign-in links work once, within 15 minutes. <a href=\"/admin/login\">Ask for a new one</a>.",
        );
    };
    complete_login(
        &state,
        &auth,
        &auth.roles,
        LoginFacts {
            issuer: users::EMAIL_ISSUER.into(),
            subject: l.email.clone(),
            email: Some(l.email),
            name: None,
            email_verified: true,
            groups: Vec::new(),
        },
        &safe_return_to(Some(&l.return_to)),
    )
    .await
}
