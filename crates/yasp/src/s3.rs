//! Just enough of S3 to upload objects: `PUT` with AWS Signature Version 4, path-style or
//! virtual-hosted addressing. Works with AWS S3, Cloudflare R2, Backblaze B2 and MinIO.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

/// Where and as whom to upload.
#[derive(Clone, Debug)]
pub struct Bucket {
    /// `https://s3.eu-central-1.amazonaws.com`, `https://<account>.r2.cloudflarestorage.com`…
    pub endpoint: String,
    /// Signing region (`auto` for R2).
    pub region: String,
    /// Bucket name.
    pub bucket: String,
    /// `endpoint/bucket/key` instead of `bucket.endpoint/key`.
    pub path_style: bool,
    /// Access key id.
    pub access_key: String,
    /// Secret access key.
    pub secret_key: String,
}

fn hex(b: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(b)
}

fn sha256(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

fn hmac(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

/// Percent-encodes a key's path segments as S3 expects (RFC 3986 unreserved characters stay).
fn encode_path(key: &str) -> String {
    key.split('/')
        .map(|seg| {
            seg.bytes()
                .map(|b| match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                        (b as char).to_string()
                    }
                    _ => format!("%{b:02X}"),
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The URL, `Host` and signed headers for `PUT key`.
#[must_use]
pub fn sign_put(
    b: &Bucket,
    key: &str,
    body: &[u8],
    headers: &[(&str, &str)],
    amz_date: &str,
) -> (String, Vec<(String, String)>) {
    let base = url::Url::parse(&b.endpoint).ok();
    let scheme = base.as_ref().map_or("https", |u| u.scheme()).to_owned();
    let host_only = base
        .as_ref()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    let host_port = match base.as_ref().and_then(url::Url::port) {
        Some(p) => format!("{host_only}:{p}"),
        None => host_only,
    };
    let (host, path) = if b.path_style {
        (host_port, format!("/{}/{}", b.bucket, encode_path(key)))
    } else {
        (
            format!("{}.{host_port}", b.bucket),
            format!("/{}", encode_path(key)),
        )
    };
    let payload = sha256(body);
    let date = &amz_date[..8];
    let mut all: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_owned()))
        .chain([
            ("host".to_owned(), host.clone()),
            ("x-amz-content-sha256".to_owned(), payload.clone()),
            ("x-amz-date".to_owned(), amz_date.to_owned()),
        ])
        .collect();
    all.sort();
    let signed: Vec<&str> = all.iter().map(|(k, _)| k.as_str()).collect();
    let signed = signed.join(";");
    let canonical_headers: String = all.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let canonical = format!("PUT\n{path}\n\n{canonical_headers}\n{signed}\n{payload}");
    let scope = format!("{date}/{}/s3/aws4_request", b.region);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256(canonical.as_bytes())
    );
    let k = hmac(format!("AWS4{}", b.secret_key).as_bytes(), date.as_bytes());
    let k = hmac(&k, b.region.as_bytes());
    let k = hmac(&k, b"s3");
    let k = hmac(&k, b"aws4_request");
    let signature = hex(&hmac(&k, to_sign.as_bytes()));
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
        b.access_key
    );
    let mut out: Vec<(String, String)> = all.into_iter().filter(|(k, _)| k != "host").collect();
    out.push(("authorization".to_owned(), auth));
    (format!("{scheme}://{host}{path}"), out)
}

/// Uploads one object.
///
/// # Errors
/// A transport error or a non-2xx answer, as text.
pub async fn put(
    http: &reqwest::Client,
    b: &Bucket,
    key: &str,
    body: Vec<u8>,
    content_type: &str,
    cache_control: &str,
) -> Result<(), String> {
    let now = jiff::Timestamp::now();
    let amz_date = now.strftime("%Y%m%dT%H%M%SZ").to_string();
    let (url, headers) = sign_put(
        b,
        key,
        &body,
        &[
            ("content-type", content_type),
            ("cache-control", cache_control),
        ],
        &amz_date,
    );
    let mut rb = http.put(&url).body(body);
    for (k, v) in &headers {
        rb = rb.header(k.as_str(), v.as_str());
    }
    let res = rb
        .send()
        .await
        .map_err(|e| format!("couldn't reach the storage: {e}"))?;
    if res.status().is_success() {
        return Ok(());
    }
    let code = res.status().as_u16();
    let text: String = res
        .text()
        .await
        .unwrap_or_default()
        .chars()
        .take(300)
        .collect();
    let reason = text
        .split("<Message>")
        .nth(1)
        .and_then(|t| t.split("</Message>").next())
        .unwrap_or(&text)
        .trim()
        .to_owned();
    Err(format!("the storage answered {code}: {reason}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_match_the_aws_example() {
        // AWS's documented "PUT Object" example (Signature Version 4, header authentication):
        // examplebucket, test$file.text, "Welcome to Amazon S3.", us-east-1, 2013-05-24.
        let b = Bucket {
            endpoint: "https://s3.amazonaws.com".into(),
            region: "us-east-1".into(),
            bucket: "examplebucket".into(),
            path_style: false,
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
        };
        let (url, headers) = sign_put(
            &b,
            "test$file.text",
            b"Welcome to Amazon S3.",
            &[
                ("date", "Fri, 24 May 2013 00:00:00 GMT"),
                ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ],
            "20130524T000000Z",
        );
        assert_eq!(
            url,
            "https://examplebucket.s3.amazonaws.com/test%24file.text"
        );
        let auth = headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .map(|(_, v)| v.as_str());
        assert_eq!(
            auth,
            Some(
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
            )
        );
    }

    #[test]
    fn path_style_keeps_the_endpoint_host_and_port() {
        let b = Bucket {
            endpoint: "http://127.0.0.1:9000".into(),
            region: "us-east-1".into(),
            bucket: "status".into(),
            path_style: true,
            access_key: "k".into(),
            secret_key: "s".into(),
        };
        let (url, h) = sign_put(&b, "incidents/a b", b"x", &[], "20260101T000000Z");
        assert_eq!(url, "http://127.0.0.1:9000/status/incidents/a%20b");
        assert!(
            h.iter()
                .any(|(k, v)| k == "x-amz-content-sha256" && v.len() == 64)
        );
    }
}
