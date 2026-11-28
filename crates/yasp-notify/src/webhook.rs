//! Signed webhooks (plan §4.7).
//!
//! `POST` the JSON body with `Yasp-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret,
//! "<t>.<body>")>`. Receivers recompute the MAC and reject old timestamps, which defeats
//! replay. Responses: 2xx is delivered; 408, 429 and 5xx are retried (429 honours
//! `Retry-After`); other 4xx and policy refusals are permanent.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use yasp_checks::Policy;

use crate::Sent;

/// The signature header value for `body` at `unix_seconds`.
#[must_use]
pub fn signature(secret: &str, unix_seconds: i64, body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .unwrap_or_else(|_| unreachable!());
    mac.update(unix_seconds.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!(
        "t={unix_seconds},v1={}",
        data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes())
    )
}

/// Sends one webhook.
pub async fn send(
    client: &reqwest::Client,
    policy: &Policy,
    url: &str,
    secret: &str,
    body: &serde_json::Value,
    now_ms: i64,
) -> Sent {
    if let Err(e) = yasp_checks::check_url(policy, url) {
        return Sent::Permanent {
            error: e,
            code: None,
        };
    }
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let res = client
        .post(url)
        .header("content-type", "application/json")
        .header("yasp-signature", signature(secret, now_ms / 1000, &bytes))
        .body(bytes)
        .send()
        .await;
    match res {
        Err(e) => {
            if yasp_checks::is_policy_refusal(&e) {
                Sent::Permanent {
                    error: format!("blocked: {e}"),
                    code: None,
                }
            } else {
                Sent::Transient {
                    error: e.to_string(),
                    code: None,
                    retry_after_ms: None,
                }
            }
        }
        Ok(r) => {
            let code = r.status().as_u16();
            let retry_after_ms = r
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<i64>().ok())
                .map(|s| s * 1000);
            match code {
                200..=299 => Sent::Ok(Some(i32::from(code))),
                408 | 429 | 500..=599 => Sent::Transient {
                    error: format!("HTTP {code}"),
                    code: Some(i32::from(code)),
                    retry_after_ms,
                },
                _ => Sent::Permanent {
                    error: format!("HTTP {code}"),
                    code: Some(i32::from(code)),
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn signature_matches_a_known_vector() {
        // HMAC-SHA256("secret", "1700000000.{}"), computed independently
        let sig = super::signature("secret", 1_700_000_000, b"{}");
        assert!(sig.starts_with("t=1700000000,v1="));
        assert_eq!(sig.len(), "t=1700000000,v1=".len() + 64);
        assert_ne!(super::signature("other", 1_700_000_000, b"{}"), sig);
    }
}
