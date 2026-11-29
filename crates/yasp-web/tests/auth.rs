//! Dashboard sign-in end to end against an in-process mock OIDC provider that signs EdDSA
//! ID tokens. Covers login, role mapping, bootstrap admins, state/nonce checks, CSRF and
//! logout.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use http_body_util::BodyExt;
use openidconnect::core::{
    CoreEdDsaPrivateSigningKey, CoreGenderClaim, CoreJsonWebKeySet,
    CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
};
use openidconnect::{
    AdditionalClaims, Audience, EndUserEmail, IdToken, IdTokenClaims, IssuerUrl, JsonWebKeyId,
    Nonce, PrivateSigningKey, StandardClaims, SubjectIdentifier,
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tower::ServiceExt;
use yasp_crypto::{Keyring, MasterKey};
use yasp_model::Role;
use yasp_web::auth::{Auth, AuthSettings, RoleMapping};
use yasp_web::{AppState, Metrics, router};

const CLIENT_ID: &str = "yasp-test";

// ---------------------------------------------------------------- mock identity provider ---

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Groups {
    #[serde(default)]
    groups: Vec<String>,
}
impl AdditionalClaims for Groups {}

type Token =
    IdToken<Groups, CoreGenderClaim, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm>;

/// What the test wants the IdP to assert; travels inside the authorization code.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Grant {
    sub: String,
    email: Option<String>,
    email_verified: bool,
    groups: Vec<String>,
    nonce: String,
}

struct Idp {
    issuer: String,
    key: CoreEdDsaPrivateSigningKey,
}

fn ed25519_pem() -> String {
    // PKCS#8 wrapping of a raw Ed25519 seed is a fixed 16-byte prefix.
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&yasp_crypto::token::random_bytes::<32>().unwrap());
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        BASE64.encode(&der)
    )
}

async fn discovery(State(idp): State<Arc<Idp>>) -> impl IntoResponse {
    let i = &idp.issuer;
    Json(serde_json::json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "jwks_uri": format!("{i}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
    }))
}

async fn jwks(State(idp): State<Arc<Idp>>) -> impl IntoResponse {
    Json(serde_json::to_value(CoreJsonWebKeySet::new(vec![idp.key.as_verification_key()])).unwrap())
}

async fn token(
    State(idp): State<Arc<Idp>>,
    Form(form): Form<BTreeMap<String, String>>,
) -> impl IntoResponse {
    assert!(
        form.get("code_verifier").is_some_and(|v| v.len() >= 43),
        "PKCE verifier sent"
    );
    let grant: Grant =
        serde_json::from_slice(&BASE64URL_NOPAD.decode(form["code"].as_bytes()).unwrap()).unwrap();
    let now = chrono::Utc::now();
    let mut std = StandardClaims::new(SubjectIdentifier::new(grant.sub));
    if let Some(e) = grant.email {
        std = std
            .set_email(Some(EndUserEmail::new(e)))
            .set_email_verified(Some(grant.email_verified));
    }
    let claims = IdTokenClaims::new(
        IssuerUrl::new(idp.issuer.clone()).unwrap(),
        vec![Audience::new(CLIENT_ID.into())],
        now + chrono::Duration::minutes(5),
        now,
        std,
        Groups {
            groups: grant.groups,
        },
    )
    .set_nonce(Some(Nonce::new(grant.nonce)));
    let t = Token::new(claims, &idp.key, CoreJwsSigningAlgorithm::EdDsa, None, None).unwrap();
    Json(serde_json::json!({
        "access_token": "opaque", "token_type": "Bearer", "expires_in": 300, "id_token": t.to_string()
    }))
}

async fn start_idp() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let key = CoreEdDsaPrivateSigningKey::from_ed25519_pem(
        &ed25519_pem(),
        Some(JsonWebKeyId::new("k1".into())),
    )
    .unwrap();
    let idp = Arc::new(Idp {
        issuer: issuer.clone(),
        key,
    });
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/token", post(token))
        .with_state(idp);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    issuer
}

// ------------------------------------------------------------------------------ harness ---

struct Harness {
    app: Router,
    db_path: std::path::PathBuf,
}

async fn harness(with_auth: bool) -> Harness {
    let issuer = start_idp().await;
    let db_path = std::env::temp_dir().join(format!("yasp-auth-{}.db", uuid::Uuid::now_v7()));
    let db = yasp_db::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    yasp_db::migrate::run(&db).await.unwrap();
    let keyring = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
    let keyring_for_state = keyring.clone();
    let auth = with_auth.then(|| {
        Auth::new(AuthSettings {
            base_url: "http://status.test".into(),
            oidc: Some(yasp_web::auth::OidcLogin {
                issuer,
                client_id: CLIENT_ID.into(),
                client_secret: "shh".to_owned().into(),
            }),
            saml: None,
            roles: RoleMapping {
                claim: "groups".into(),
                map: BTreeMap::from([
                    (Role::Editor, vec!["ops".into()]),
                    (Role::Viewer, vec!["staff".into()]),
                ]),
                bootstrap_emails: vec!["boss@example.com".into()],
                bootstrap_claim: None,
            },
            keyring,
            lifetimes: Default::default(),
            email_login: false,
            demo: false,
        })
        .unwrap()
    });
    let (tx, rx) = watch::channel(true);
    std::mem::forget(tx);
    let app = router(AppState {
        db,
        leader: rx,
        metrics: Arc::new(Metrics::new("test")),
        metrics_token_sha256: None,
        auth,
        keyring: keyring_for_state,
        probe_api: Arc::new(yasp_web::probe_api::ProbeApiConfig::for_base_url(
            "http://status.test",
        )),
        notifier: None,
    });
    Harness { app, db_path }
}

impl Drop for Harness {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.db_path.display()));
        }
    }
}

struct Res {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Res {
    fn location(&self) -> &str {
        self.headers
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
    }
    /// `name=value` of a Set-Cookie with that name.
    fn cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|v| v.starts_with(&format!("{name}=")))
            .map(|v| v.split(';').next().unwrap().to_owned())
    }
}

async fn send(app: &Router, req: Request<Body>) -> Res {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    Res {
        status,
        headers,
        body,
    }
}

fn get_req(uri: &str, cookie: Option<&str>) -> Request<Body> {
    let mut r = Request::get(uri);
    if let Some(c) = cookie {
        r = r.header(header::COOKIE, c);
    }
    r.body(Body::empty()).unwrap()
}

fn query(url: &str) -> BTreeMap<String, String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

/// Runs the browser side of a login. Returns the callback response.
async fn login(app: &Router, grant: Grant, tamper: impl FnOnce(&mut Grant, &mut String)) -> Res {
    let start = send(
        app,
        get_req("/admin/login?return_to=%2Fadmin%3Ftab%3D1", None),
    )
    .await;
    assert_eq!(start.status, StatusCode::SEE_OTHER, "{}", start.body);
    let login_cookie = start.cookie("yasp_login").unwrap();
    let authorize = query(start.location());
    assert_eq!(authorize["client_id"], CLIENT_ID);
    assert_eq!(authorize["code_challenge_method"], "S256");
    assert_eq!(
        authorize["redirect_uri"],
        "http://status.test/admin/auth/callback"
    );
    assert!(authorize["scope"].contains("openid"));
    let mut grant = Grant {
        nonce: authorize["nonce"].clone(),
        ..grant
    };
    let mut state = authorize["state"].clone();
    tamper(&mut grant, &mut state);
    let code = BASE64URL_NOPAD.encode(&serde_json::to_vec(&grant).unwrap());
    send(
        app,
        get_req(
            &format!("/admin/auth/callback?code={code}&state={state}"),
            Some(&login_cookie),
        ),
    )
    .await
}

fn editor() -> Grant {
    Grant {
        sub: "u-1".into(),
        email: Some("ed@example.com".into()),
        email_verified: true,
        groups: vec!["ops".into(), "staff".into()],
        nonce: String::new(),
    }
}

// -------------------------------------------------------------------------------- tests ---

#[tokio::test]
async fn login_session_csrf_and_logout() {
    let h = harness(true).await;
    // unauthenticated: sent to login, remembering where we were going
    let r = send(&h.app, get_req("/admin", None)).await;
    assert_eq!(
        (r.status, r.location()),
        (StatusCode::SEE_OTHER, "/admin/login?return_to=%2Fadmin")
    );

    let cb = login(&h.app, editor(), |_, _| {}).await;
    assert_eq!(cb.status, StatusCode::SEE_OTHER, "{}", cb.body);
    assert_eq!(cb.location(), "/admin?tab=1");
    assert!(
        cb.cookie("yasp_login").is_some_and(|c| c == "yasp_login="),
        "login cookie cleared"
    );
    let session = cb.cookie("yasp_session").unwrap();
    let set = cb
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        set.contains("HttpOnly") && set.contains("SameSite=Lax"),
        "{set}"
    );

    let home = send(&h.app, get_req("/admin", Some(&session))).await;
    assert_eq!(home.status, StatusCode::OK);
    assert!(
        home.body.contains("ed@example.com")
            && home
                .body
                .contains("<b title=\"ed@example.com\">ed@example.com</b><small>Editor</small>"),
        "{}",
        home.body
    );
    let csrf = home
        .body
        .split("name=\"_csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();

    let post = |origin: Option<&'static str>, site: Option<&'static str>, body: String| {
        let mut r = Request::post("/admin/logout")
            .header(header::COOKIE, session.clone())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(o) = origin {
            r = r.header(header::ORIGIN, o);
        }
        if let Some(s) = site {
            r = r.header("sec-fetch-site", s);
        }
        r.body(Body::from(body)).unwrap()
    };
    // CSRF: token missing, wrong origin, cross-site fetch, no origin evidence at all
    assert_eq!(
        send(
            &h.app,
            post(Some("http://status.test"), None, String::new())
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            &h.app,
            post(Some("http://evil.test"), None, format!("_csrf={csrf}"))
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            &h.app,
            post(None, Some("cross-site"), format!("_csrf={csrf}"))
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&h.app, post(None, None, format!("_csrf={csrf}")))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&h.app, get_req("/admin", Some(&session))).await.status,
        StatusCode::OK,
        "still signed in"
    );

    let out = send(
        &h.app,
        post(None, Some("same-origin"), format!("_csrf={csrf}")),
    )
    .await;
    assert_eq!(out.status, StatusCode::OK, "{}", out.body);
    assert_eq!(out.cookie("yasp_session").as_deref(), Some("yasp_session="));
    assert_eq!(
        send(&h.app, get_req("/admin", Some(&session))).await.status,
        StatusCode::SEE_OTHER,
        "session ended server-side"
    );
}

#[tokio::test]
async fn roles_and_bootstrap() {
    let h = harness(true).await;
    // no mapped group: denied, and no session is created
    let none = login(
        &h.app,
        Grant {
            groups: vec!["unrelated".into()],
            ..editor()
        },
        |_, _| {},
    )
    .await;
    assert_eq!(none.status, StatusCode::FORBIDDEN);
    assert!(none.body.contains("no yasp role") && none.cookie("yasp_session").is_none());

    // a verified bootstrap email is admin; an unverified one is not
    let boss = Grant {
        sub: "u-boss".into(),
        email: Some("boss@example.com".into()),
        groups: vec![],
        ..editor()
    };
    let cb = login(&h.app, boss.clone(), |_, _| {}).await;
    let home = send(
        &h.app,
        get_req("/admin", Some(&cb.cookie("yasp_session").unwrap())),
    )
    .await;
    assert!(home.body.contains("<small>Admin</small>"), "{}", home.body);
    let fake = login(
        &h.app,
        Grant {
            sub: "u-fake".into(),
            email_verified: false,
            ..boss
        },
        |_, _| {},
    )
    .await;
    assert_eq!(fake.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn state_and_nonce_are_enforced() {
    let h = harness(true).await;
    let r = login(&h.app, editor(), |_, state| *state = "forged".into()).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let r = login(&h.app, editor(), |g, _| g.nonce = "replayed".into()).await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.body);
    assert!(r.cookie("yasp_session").is_none());
    // a callback without the login cookie (another browser) is refused
    let r = send(&h.app, get_req("/admin/auth/callback?code=x&state=y", None)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // the IdP reporting an error
    let r = send(
        &h.app,
        get_req("/admin/auth/callback?error=access_denied", None),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn open_redirects_are_refused() {
    let h = harness(true).await;
    let start = send(
        &h.app,
        get_req("/admin/login?return_to=https%3A%2F%2Fevil.example", None),
    )
    .await;
    let login_cookie = start.cookie("yasp_login").unwrap();
    let a = query(start.location());
    let code = BASE64URL_NOPAD.encode(
        &serde_json::to_vec(&Grant {
            nonce: a["nonce"].clone(),
            ..editor()
        })
        .unwrap(),
    );
    let cb = send(
        &h.app,
        get_req(
            &format!("/admin/auth/callback?code={code}&state={}", a["state"]),
            Some(&login_cookie),
        ),
    )
    .await;
    assert_eq!(cb.location(), "/admin");
}

#[tokio::test]
async fn dashboard_disabled_without_oidc() {
    let h = harness(false).await;
    for path in ["/admin", "/admin/login"] {
        assert_eq!(
            send(&h.app, get_req(path, None)).await.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{path}"
        );
    }
    assert_eq!(
        send(&h.app, get_req("/healthz", None)).await.status,
        StatusCode::OK
    );
}
