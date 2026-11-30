//! SAML sign-in end to end against a signing identity provider (libxmlsec1). Runs only in
//! builds with the `saml` feature: `cargo test -p yasp-web --features saml --test saml`.
#![cfg(feature = "saml")]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use data_encoding::BASE64;
use http_body_util::BodyExt;
use tokio::sync::watch;
use tower::ServiceExt;
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::repo::sessions::Lifetimes;
use yasp_model::Role;
use yasp_web::auth::saml::samael::crypto::{CertificateDer, Crypto, CryptoProvider};
use yasp_web::auth::saml::samael::idp::response_builder::{
    ResponseAttribute, build_response_template,
};
use yasp_web::auth::saml::samael::idp::sp_extractor::RequiredAttribute;
use yasp_web::auth::saml::samael::idp::{CertificateParams, IdentityProvider, KeyType, Rsa};
use yasp_web::auth::saml::samael::traits::ToXml;
use yasp_web::auth::{Auth, AuthSettings, RoleMapping, SamlSettings};
use yasp_web::{AppState, Metrics, router};

const BASE: &str = "http://status.test";
const IDP: &str = "https://idp.test/metadata";

struct H {
    app: axum::Router,
    idp: IdentityProvider,
    cert: CertificateDer,
    path: std::path::PathBuf,
}

impl Drop for H {
    fn drop(&mut self) {
        for s in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{s}", self.path.display()));
        }
    }
}

fn metadata(cert_der: &[u8]) -> String {
    format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP}"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#,
        BASE64.encode(cert_der)
    )
}

async fn harness() -> H {
    let path = std::env::temp_dir().join(format!("yasp-saml-{}.db", uuid::Uuid::now_v7()));
    let db = yasp_db::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    yasp_db::migrate::run(&db).await.unwrap();
    let kr = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
    let idp = IdentityProvider::generate_new(KeyType::Rsa(Rsa::Rsa2048)).unwrap();
    let cert = idp
        .create_certificate(&CertificateParams {
            common_name: "idp.test",
            issuer_name: "idp.test",
            days_until_expiration: 30,
        })
        .unwrap();
    let auth = Auth::new(AuthSettings {
        base_url: BASE.into(),
        oidc: None,
        saml: Some(SamlSettings {
            idp_metadata_xml: metadata(cert.der_data()),
            roles: RoleMapping {
                claim: "groups".into(),
                map: BTreeMap::from([(Role::Editor, vec!["ops".into()])]),
                ..RoleMapping::default()
            },
            email_attribute: None,
            name_attribute: None,
        }),
        roles: RoleMapping::default(),
        keyring: kr.clone(),
        lifetimes: Lifetimes::default(),
        email_login: false,
        demo: false,
    })
    .unwrap();
    let (tx, rx) = watch::channel(true);
    std::mem::forget(tx);
    let app = router(AppState {
        db,
        leader: rx,
        metrics: Arc::new(Metrics::new("t")),
        metrics_token_sha256: None,
        auth: Some(auth),
        keyring: kr,
        probe_api: Arc::new(yasp_web::probe_api::ProbeApiConfig::for_base_url(BASE)),
        notifier: None,
    });
    H {
        app,
        idp,
        cert,
        path,
    }
}

async fn send(h: &H, req: Request<Body>) -> (StatusCode, Option<String>, Vec<String>, String) {
    let res = h.app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let loc = res
        .headers()
        .get(header::LOCATION)
        .map(|v| v.to_str().unwrap().to_owned());
    let cookies = res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    let body =
        String::from_utf8_lossy(&res.into_body().collect().await.unwrap().to_bytes()).into_owned();
    (status, loc, cookies, body)
}

/// Starts a sign-in: the IdP address yasp redirects to, decoded.
async fn start(h: &H) -> (String, String) {
    let (s, loc, _, _) = send(
        h,
        Request::get("/saml/login?return_to=%2Fadmin%2Fmonitors")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let url = url::Url::parse(&loc.unwrap()).unwrap();
    assert_eq!(url.host_str(), Some("idp.test"));
    let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    let raw = BASE64.decode(q["SAMLRequest"].as_bytes()).unwrap();
    let mut xml = String::new();
    flate2::read::DeflateDecoder::new(&raw[..])
        .read_to_string(&mut xml)
        .unwrap();
    let start = xml.find(" ID=\"").unwrap() + 5;
    let id = xml[start..start + xml[start..].find('"').unwrap()].to_owned();
    (id, q["RelayState"].clone())
}

/// A response as an IdP sends it: the template, signed, as raw bytes (re-serializing a parsed
/// response would change what the signature covers).
fn signed(
    idp: &IdentityProvider,
    cert: &CertificateDer,
    request_id: &str,
    attrs: &[ResponseAttribute],
) -> String {
    signed_with(
        idp,
        cert,
        request_id,
        attrs,
        "http://www.w3.org/2001/04/xmlenc#sha256",
    )
}

fn signed_with(
    idp: &IdentityProvider,
    cert: &CertificateDer,
    request_id: &str,
    attrs: &[ResponseAttribute],
    digest: &str,
) -> String {
    let template = build_response_template(
        cert,
        "dana",
        &format!("{BASE}/saml/metadata"),
        IDP,
        &format!("{BASE}/saml/acs"),
        request_id,
        attrs,
    );
    // real IdPs digest with SHA-256; the library's template says SHA-1
    let xml = template
        .to_string()
        .unwrap()
        .replace("http://www.w3.org/2000/09/xmldsig#sha1", digest)
        // bearer confirmations carry an expiry, as the SAML profile requires
        .replace(
            "<saml2:SubjectConfirmationData ",
            &format!(
                "<saml2:SubjectConfirmationData NotOnOrAfter=\"{}\" ",
                jiff::Timestamp::now()
                    .checked_add(jiff::SignedDuration::from_mins(5))
                    .unwrap()
                    .strftime("%Y-%m-%dT%H:%M:%SZ")
            ),
        );
    let signed = Crypto::sign_xml(xml.as_bytes(), &idp.export_private_key_der().unwrap()).unwrap();
    BASE64.encode(signed.as_bytes())
}

fn respond(h: &H, request_id: &str, groups: &str) -> String {
    let attrs = [
        ResponseAttribute {
            required_attribute: RequiredAttribute {
                name: "email".into(),
                format: None,
            },
            value: "dana@example.com",
        },
        ResponseAttribute {
            required_attribute: RequiredAttribute {
                name: "groups".into(),
                format: None,
            },
            value: groups,
        },
    ];
    signed(&h.idp, &h.cert, request_id, &attrs)
}

fn acs(response: &str, relay: &str) -> Request<Body> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLResponse", response)
        .append_pair("RelayState", relay)
        .finish();
    // the IdP's page posts it: cross-site, no yasp cookies
    Request::post("/saml/acs")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "cross-site")
        .body(Body::from(body))
        .unwrap()
}

#[tokio::test]
async fn a_signed_response_to_our_request_signs_in() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let h = harness().await;
    let (s, _, _, meta) = send(
        &h,
        Request::get("/saml/metadata").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(meta.contains("http://status.test/saml/acs"), "{meta}");

    let (id, relay) = start(&h).await;
    assert!(relay.len() <= 80, "RelayState stays within SAML's limit");
    let (s, loc, cookies, body) = send(&h, acs(&respond(&h, &id, "ops"), &relay)).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(loc.as_deref(), Some("/saml/continue"));
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("yasp_session=") && !c.starts_with("yasp_session=;")),
        "{cookies:?}"
    );

    // the same response again, while its attempt is still fresh: refused
    let response = respond(&h, &id, "ops");
    let (s, _, cookies, body) = send(&h, acs(&response, &relay)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("already used"), "{body}");
    assert!(
        !cookies
            .iter()
            .any(|c| c.starts_with("yasp_session=") && !c.starts_with("yasp_session=;"))
    );
}

#[tokio::test]
async fn forged_or_stray_responses_are_refused() {
    let h = harness().await;
    let (id, relay) = start(&h).await;
    let good = respond(&h, &id, "ops");

    // tampered after signing
    let xml = String::from_utf8(BASE64.decode(good.as_bytes()).unwrap()).unwrap();
    let tampered = BASE64.encode(
        xml.replace("dana@example.com", "admin@example.com")
            .as_bytes(),
    );
    assert_eq!(
        send(&h, acs(&tampered, &relay)).await.0,
        StatusCode::BAD_REQUEST
    );

    // answering a request yasp didn't make
    let other = respond(&h, "_somebody-elses-request", "ops");
    assert_eq!(
        send(&h, acs(&other, &relay)).await.0,
        StatusCode::BAD_REQUEST
    );

    // a relay state yasp didn't issue, or one that expired
    assert_eq!(
        send(&h, acs(&good, "deadbeef.99999999999999")).await.0,
        StatusCode::BAD_REQUEST
    );
    let expired = format!("{}.1", relay.split('.').next().unwrap());
    assert_eq!(
        send(&h, acs(&good, &expired)).await.0,
        StatusCode::BAD_REQUEST
    );

    // signed by another key
    let rogue = IdentityProvider::generate_new(KeyType::Rsa(Rsa::Rsa2048)).unwrap();
    let rogue_cert = rogue
        .create_certificate(&CertificateParams {
            common_name: "idp.test",
            issuer_name: "idp.test",
            days_until_expiration: 30,
        })
        .unwrap();
    let forged = signed(&rogue, &rogue_cert, &id, &[]);
    assert_eq!(
        send(&h, acs(&forged, &relay)).await.0,
        StatusCode::BAD_REQUEST
    );

    // a SHA-1 digest isn't accepted, even when the signature is otherwise valid
    let weak = signed_with(
        &h.idp,
        &h.cert,
        &id,
        &[],
        "http://www.w3.org/2000/09/xmldsig#sha1",
    );
    assert_eq!(
        send(&h, acs(&weak, &relay)).await.0,
        StatusCode::BAD_REQUEST
    );

    // a person without a mapped group gets no access
    let (id, relay) = start(&h).await;
    let (s, _, _, body) = send(&h, acs(&respond(&h, &id, "marketing"), &relay)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
}
