//! Web Push: message encryption per RFC 8291 (`aes128gcm`, RFC 8188) and server
//! identification per RFC 8292 (VAPID, an ES256 JWT), sent through our own HTTP client so
//! the network policy applies. Built directly on the RustCrypto crates yasp already uses;
//! the encryption is checked against the RFC 8291 worked example.
//!
//! The VAPID key pair is made on first use and its private half stored encrypted in the
//! settings. Rotating it would invalidate every browser subscription, so yasp never does.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use data_encoding::BASE64URL_NOPAD;
use hkdf::Hkdf;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::{PublicKey, SecretKey};
use sha2::Sha256;
use yasp_db::repo::subscribers::PushKeys;

use crate::Sent;
use crate::subscriber::Push;

/// Record size advertised in the `aes128gcm` header (one record carries the whole message).
const RECORD_SIZE: u32 = 4096;
/// How long a push service may keep an undelivered message.
const TTL_S: u64 = 86_400;

/// A random P-256 private key.
fn random_secret() -> Result<SecretKey, String> {
    // Practically every 32-byte string is a valid scalar; retry the astronomically rare rest.
    for _ in 0..8 {
        let bytes = yasp_crypto::token::random_bytes::<32>().map_err(|e| e.to_string())?;
        if let Ok(k) = SecretKey::from_slice(&bytes) {
            return Ok(k);
        }
    }
    Err("could not generate a P-256 key".into())
}

fn sec1(pk: &PublicKey) -> Vec<u8> {
    pk.to_sec1_bytes().to_vec()
}

/// The server's VAPID identity.
pub struct Vapid {
    key: SigningKey,
    public: String,
    subject: String,
}

impl std::fmt::Debug for Vapid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vapid")
            .field("public", &self.public)
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

impl Vapid {
    fn from_secret(secret: &SecretKey, subject: &str) -> Self {
        Self {
            key: SigningKey::from(secret.clone()),
            public: BASE64URL_NOPAD.encode(&sec1(&secret.public_key())),
            subject: subject.to_owned(),
        }
    }

    /// Loads a key pair from its private scalar. `subject` is a `mailto:` or `https:` URL
    /// push services can use to reach the operator.
    ///
    /// # Errors
    /// The bytes aren't a P-256 private key.
    pub fn from_private(private: &[u8], subject: &str) -> Result<Self, String> {
        let secret = SecretKey::from_slice(private).map_err(|e| e.to_string())?;
        Ok(Self::from_secret(&secret, subject))
    }

    /// A new key pair, with the private scalar to store.
    ///
    /// # Errors
    /// The system random source failed.
    pub fn generate(subject: &str) -> Result<(Self, Vec<u8>), String> {
        let secret = random_secret()?;
        Ok((
            Self::from_secret(&secret, subject),
            secret.to_bytes().to_vec(),
        ))
    }

    /// The public key browsers pass to `pushManager.subscribe` (base64url, uncompressed).
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.public
    }

    /// The `Authorization` header for a push service at `audience` (its origin).
    fn authorization(&self, audience: &str, now_s: u64) -> String {
        let header = BASE64URL_NOPAD.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
        let claims =
            serde_json::json!({ "aud": audience, "exp": now_s + 12 * 3600, "sub": self.subject });
        let claims = BASE64URL_NOPAD.encode(claims.to_string().as_bytes());
        let signing_input = format!("{header}.{claims}");
        let sig: Signature = self.key.sign(signing_input.as_bytes());
        let jwt = format!(
            "{signing_input}.{}",
            BASE64URL_NOPAD.encode(&sig.to_bytes())
        );
        format!("vapid t={jwt}, k={}", self.public)
    }
}

fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), String> {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, out)
        .map_err(|e| e.to_string())
}

/// Encrypts `plaintext` for one subscription (RFC 8291 §3.4), with the given ephemeral
/// key and salt; returns the `aes128gcm` body.
fn encrypt_with(
    plaintext: &[u8],
    ua_public: &[u8],
    auth: &[u8],
    as_secret: &SecretKey,
    salt: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let ua = PublicKey::from_sec1_bytes(ua_public).map_err(|_| "bad p256dh key".to_owned())?;
    let as_public = sec1(&as_secret.public_key());
    let shared = p256::ecdh::diffie_hellman(as_secret.to_nonzero_scalar(), ua.as_affine());
    // IKM = HKDF(auth, ecdh_secret, "WebPush: info" || 0 || ua_public || as_public, 32)
    let mut key_info = b"WebPush: info\0".to_vec();
    key_info.extend_from_slice(ua_public);
    key_info.extend_from_slice(&as_public);
    let mut ikm = [0u8; 32];
    hkdf(auth, shared.raw_secret_bytes(), &key_info, &mut ikm)?;
    let mut cek = [0u8; 16];
    hkdf(salt, &ikm, b"Content-Encoding: aes128gcm\0", &mut cek)?;
    let mut nonce = [0u8; 12];
    hkdf(salt, &ikm, b"Content-Encoding: nonce\0", &mut nonce)?;
    // a single, final record: the plaintext then the 0x02 delimiter
    let mut record = plaintext.to_vec();
    record.push(2);
    let cipher = Aes128Gcm::new_from_slice(&cek).map_err(|e| e.to_string())?;
    let sealed = cipher
        .encrypt(&Nonce::from(nonce), record.as_slice())
        .map_err(|e| e.to_string())?;
    let mut body = Vec::with_capacity(21 + as_public.len() + sealed.len());
    body.extend_from_slice(salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(u8::try_from(as_public.len()).unwrap_or(65));
    body.extend_from_slice(&as_public);
    body.extend_from_slice(&sealed);
    Ok(body)
}

fn encrypt(plaintext: &[u8], keys: &PushKeys) -> Result<Vec<u8>, String> {
    let decode = |s: &str| {
        BASE64URL_NOPAD
            .decode(s.trim_end_matches('=').as_bytes())
            .map_err(|e| e.to_string())
    };
    let auth = decode(&keys.auth)?;
    if auth.len() != 16 {
        return Err("auth secret must be 16 bytes".into());
    }
    if plaintext.len() > 3000 {
        return Err("message too long for one push".into());
    }
    let salt = yasp_crypto::token::random_bytes::<16>().map_err(|e| e.to_string())?;
    encrypt_with(
        plaintext,
        &decode(&keys.p256dh)?,
        &auth,
        &random_secret()?,
        &salt,
    )
}

/// How quickly the push service should deliver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Urgency {
    /// Incidents.
    High,
    /// Maintenance.
    Normal,
}

/// Sends one notification. 404/410 mean the subscription is gone (permanent).
pub async fn send(
    http: &reqwest::Client,
    vapid: &Vapid,
    keys: &PushKeys,
    msg: &Push,
    urgency: Urgency,
) -> Sent {
    let bad = |error: String| Sent::Permanent {
        error: format!("bad push subscription: {error}"),
        code: None,
    };
    let Ok(url) = url::Url::parse(&keys.endpoint) else {
        return bad("endpoint is not a URL".into());
    };
    // older subscriptions predate the check at sign-up: an address literal skips the
    // resolver's private-address policy, so refuse it here too
    if !yasp_db::repo::subscribers::push_host_ok(&keys.endpoint) {
        return bad("endpoint must be on a public domain name".into());
    }
    let audience = url.origin().ascii_serialization();
    let body = match serde_json::to_vec(msg)
        .map_err(|e| e.to_string())
        .and_then(|b| encrypt(&b, keys))
    {
        Ok(b) => b,
        Err(e) => return bad(e),
    };
    let now_s = u64::try_from(yasp_db::now_ms() / 1000).unwrap_or(0);
    let res = http
        .post(url)
        .header("Authorization", vapid.authorization(&audience, now_s))
        .header("TTL", TTL_S.to_string())
        .header("Content-Encoding", "aes128gcm")
        .header("Content-Type", "application/octet-stream")
        .header(
            "Urgency",
            if urgency == Urgency::High {
                "high"
            } else {
                "normal"
            },
        )
        .header("Topic", topic(&msg.tag))
        .body(body)
        .send()
        .await;
    match res {
        Ok(r) => {
            let code = i32::from(r.status().as_u16());
            match r.status().as_u16() {
                200..=299 => Sent::Ok(Some(code)),
                404 | 410 => Sent::Permanent {
                    error: "subscription expired or was removed".into(),
                    code: Some(code),
                },
                429 => Sent::Transient {
                    error: "push service is rate limiting".into(),
                    code: Some(code),
                    retry_after_ms: r
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<i64>().ok())
                        .map(|s| s * 1000),
                },
                400..=499 => Sent::Permanent {
                    error: format!("push service refused it ({code})"),
                    code: Some(code),
                },
                _ => Sent::Transient {
                    error: format!("push service error ({code})"),
                    code: Some(code),
                    retry_after_ms: None,
                },
            }
        }
        Err(e) => Sent::Transient {
            error: e.to_string(),
            code: None,
            retry_after_ms: None,
        },
    }
}

/// `Topic` must be at most 32 URL-safe characters; derive it from the tag.
fn topic(tag: &str) -> String {
    yasp_crypto::token::sha256_hex(tag.as_bytes())[..32].to_owned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use p256::ecdsa::VerifyingKey;
    use p256::ecdsa::signature::Verifier;

    fn b64(s: &str) -> Vec<u8> {
        BASE64URL_NOPAD.decode(s.as_bytes()).unwrap()
    }

    /// RFC 8291 §5: the worked example, byte for byte.
    #[test]
    fn matches_the_rfc_8291_example() {
        let plaintext = b"When I grow up, I want to be a watermelon";
        let ua_public = b64(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        );
        let auth = b64("BTBZMqHH6r4Tts7J_aSIgg");
        let as_secret =
            SecretKey::from_slice(&b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")).unwrap();
        let salt: [u8; 16] = b64("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
        let body = encrypt_with(plaintext, &ua_public, &auth, &as_secret, &salt).unwrap();
        assert_eq!(
            BASE64URL_NOPAD.encode(&body),
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        );
    }

    #[test]
    fn keys_round_trip_and_vapid_verifies() {
        let (v, private) = Vapid::generate("mailto:ops@example.com").unwrap();
        let again = Vapid::from_private(&private, "mailto:ops@example.com").unwrap();
        assert_eq!(v.public_key(), again.public_key());
        let public = b64(v.public_key());
        assert_eq!(public.len(), 65, "uncompressed point");
        let auth = v.authorization("https://push.example", 1_800_000_000);
        let (t, k) = auth
            .strip_prefix("vapid t=")
            .unwrap()
            .split_once(", k=")
            .unwrap();
        assert_eq!(k, v.public_key());
        let (input, sig) = t.rsplit_once('.').unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&b64(input.split_once('.').unwrap().1)).unwrap();
        assert_eq!(claims["aud"], "https://push.example");
        assert_eq!(claims["sub"], "mailto:ops@example.com");
        let vk = VerifyingKey::from_sec1_bytes(&public).unwrap();
        let sig = Signature::from_slice(&b64(sig)).unwrap();
        assert!(vk.verify(input.as_bytes(), &sig).is_ok());
        assert_eq!(topic("x").len(), 32);
    }
}
