//! A local OpenID Connect provider for trying the dashboard without a real IdP.
//!
//! **Development only.** It signs in whoever fills in the form: no passwords. It binds to
//! 127.0.0.1. Point yasp at it with
//!
//! ```toml
//! [oidc]
//! issuer = "http://localhost:8090"
//! client_id = "yasp"
//! client_secret = "dev"
//! [oidc.role_map]
//! admin = ["yasp-admins"]
//! editor = ["yasp-editors"]
//! viewer = ["yasp-viewers"]
//! ```

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Form, Query, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use openidconnect::core::{
    CoreEdDsaPrivateSigningKey, CoreGenderClaim, CoreJsonWebKeySet,
    CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
};
use openidconnect::{
    AdditionalClaims, Audience, EndUserEmail, IdToken, IdTokenClaims, IssuerUrl, JsonWebKeyId,
    Nonce, PrivateSigningKey, StandardClaims, SubjectIdentifier,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Groups {
    groups: Vec<String>,
}
impl AdditionalClaims for Groups {}

type Token =
    IdToken<Groups, CoreGenderClaim, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm>;

struct Idp {
    issuer: String,
    key: CoreEdDsaPrivateSigningKey,
}

/// What the login form asserts; it travels inside the authorization code.
#[derive(Serialize, Deserialize)]
struct Grant {
    email: String,
    groups: Vec<String>,
    nonce: String,
    client_id: String,
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub async fn run(port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let seed = yasp_crypto::token::random_bytes::<32>()?;
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&seed);
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        BASE64.encode(&der)
    );
    let key =
        CoreEdDsaPrivateSigningKey::from_ed25519_pem(&pem, Some(JsonWebKeyId::new("dev".into())))?;
    let issuer = format!("http://localhost:{port}");
    let idp = Arc::new(Idp {
        issuer: issuer.clone(),
        key,
    });
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/authorize", get(login_form).post(login))
        .route("/token", post(token))
        .with_state(idp);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    println!("dev-idp: DEVELOPMENT ONLY, signs in anyone. Issuer {issuer}");
    axum::serve(listener, app).await?;
    Ok(())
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
    Json(
        serde_json::to_value(CoreJsonWebKeySet::new(vec![idp.key.as_verification_key()]))
            .unwrap_or_default(),
    )
}

async fn login_form(Query(q): Query<BTreeMap<String, String>>) -> Html<String> {
    let hidden: String = ["redirect_uri", "state", "nonce", "client_id"]
        .iter()
        .map(|k| {
            format!(
                "<input type=hidden name=\"{k}\" value=\"{}\">",
                esc(q.get(*k).map_or("", String::as_str))
            )
        })
        .collect();
    Html(format!(
        "<!doctype html><meta charset=utf-8><title>dev-idp sign in</title>\
         <style>body{{font:16px system-ui;max-width:28rem;margin:4rem auto}}input,select{{font:inherit;width:100%;margin:.3rem 0 1rem}}</style>\
         <h1>dev-idp</h1><p><strong>Development only.</strong> Pick who to sign in as.</p>\
         <form method=post action=/authorize>{hidden}\
         <label>Email<input name=email value=\"you@example.com\"></label>\
         <label>Role group<select name=group><option>yasp-admins</option><option>yasp-editors</option><option>yasp-viewers</option><option value=\"\">(none)</option></select></label>\
         <button>Sign in</button></form>"
    ))
}

#[derive(Deserialize)]
struct LoginForm {
    redirect_uri: String,
    state: String,
    nonce: String,
    client_id: String,
    email: String,
    group: String,
}

async fn login(Form(f): Form<LoginForm>) -> Response {
    let grant = Grant {
        email: f.email,
        groups: if f.group.is_empty() {
            vec![]
        } else {
            vec![f.group]
        },
        nonce: f.nonce,
        client_id: f.client_id,
    };
    let code = BASE64URL_NOPAD.encode(&serde_json::to_vec(&grant).unwrap_or_default());
    let sep = if f.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };
    let q: String = openidconnect::url::form_urlencoded::Serializer::new(String::new())
        .append_pair("code", &code)
        .append_pair("state", &f.state)
        .finish();
    Redirect::to(&format!("{}{sep}{q}", f.redirect_uri)).into_response()
}

async fn token(
    State(idp): State<Arc<Idp>>,
    Form(form): Form<BTreeMap<String, String>>,
) -> Response {
    let Some(grant) = form
        .get("code")
        .and_then(|c| BASE64URL_NOPAD.decode(c.as_bytes()).ok())
        .and_then(|b| serde_json::from_slice::<Grant>(&b).ok())
    else {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid_grant"})),
        )
            .into_response();
    };
    let now = chrono::Utc::now();
    let Ok(issuer) = IssuerUrl::new(idp.issuer.clone()) else {
        return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let claims = IdTokenClaims::new(
        issuer,
        vec![Audience::new(grant.client_id)],
        now + chrono::Duration::minutes(5),
        now,
        StandardClaims::new(SubjectIdentifier::new(grant.email.clone()))
            .set_email(Some(EndUserEmail::new(grant.email)))
            .set_email_verified(Some(true)),
        Groups {
            groups: grant.groups,
        },
    )
    .set_nonce(Some(Nonce::new(grant.nonce)));
    match Token::new(claims, &idp.key, CoreJwsSigningAlgorithm::EdDsa, None, None) {
        Ok(t) => Json(serde_json::json!({"access_token": "dev", "token_type": "Bearer", "expires_in": 300, "id_token": t.to_string()})).into_response(),
        Err(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
