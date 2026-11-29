//! HTTPS client for the probe API (plan §3). Every request carries the protocol, version,
//! capability and clock headers. Every response's `yasp-server-time` feeds the clock
//! estimator. `HTTPS_PROXY` and friends are honoured.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use reqwest::{RequestBuilder, Response, StatusCode};
use yasp_proto::clock::{ClockEstimator, ClockSample};
use yasp_proto::{
    AssignmentSet, Capability, EnrollRequest, EnrollResponse, ErrorBody, ErrorCode, Incompatible,
    ResultAck, ResultBatch, header as h, path,
};
use zeroize::Zeroizing;

/// Why a request failed.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The probe was revoked: stop for good.
    #[error("this probe was revoked by an admin")]
    Revoked,
    /// The center doesn't speak our protocol version.
    #[error("incompatible with the center: {}", .0.message)]
    Incompatible(Incompatible),
    /// The center refused the request.
    #[error("the center refused the request ({status}): {code:?} {message}")]
    Rejected {
        /// HTTP status.
        status: StatusCode,
        /// Error code.
        code: ErrorCode,
        /// Detail.
        message: String,
    },
    /// Network or TLS failure; retry later.
    #[error("could not reach the center: {0}")]
    Network(String),
}

impl ClientError {
    /// Whether retrying can help.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Network(_) => true,
            Self::Rejected { status, .. } => {
                status.is_server_error() || *status == StatusCode::TOO_MANY_REQUESTS
            }
            Self::Revoked | Self::Incompatible(_) => false,
        }
    }
}

fn now_ms() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Talks to one command center.
pub struct CenterClient {
    base: String,
    http: reqwest::Client,
    credential: Option<Zeroizing<String>>,
    capabilities: Vec<Capability>,
    clock: Mutex<ClockEstimator>,
}

impl std::fmt::Debug for CenterClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CenterClient")
            .field("base", &self.base)
            .field("enrolled", &self.credential.is_some())
            .finish_non_exhaustive()
    }
}

impl CenterClient {
    /// A client for the center at `center` (e.g. `https://status.example.com`). `ca_file`
    /// adds a trusted CA for centers behind a private PKI.
    ///
    /// # Errors
    /// A malformed URL or CA file.
    pub fn new(
        center: &str,
        ca_file: Option<&Path>,
        capabilities: Vec<Capability>,
    ) -> anyhow::Result<Self> {
        yasp_checks::install_crypto_provider();
        let base = url::Url::parse(center)?;
        anyhow::ensure!(
            matches!(base.scheme(), "https" | "http"),
            "the center URL must be http(s)"
        );
        let mut b = reqwest::Client::builder()
            // Long-polls are held up to 25 s by the center.
            .timeout(yasp_proto::LONG_POLL + Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("yasp-probe/", env!("CARGO_PKG_VERSION")));
        if let Some(path) = ca_file {
            let pem = std::fs::read(path)?;
            b = b.tls_certs_merge([reqwest::Certificate::from_pem(&pem)?]);
        }
        Ok(Self {
            base: base.as_str().trim_end_matches('/').to_owned(),
            http: b.build()?,
            credential: None,
            capabilities,
            clock: Mutex::new(ClockEstimator::new()),
        })
    }

    /// Uses `credential` for authenticated requests.
    #[must_use]
    pub fn with_credential(mut self, credential: &str) -> Self {
        self.credential = Some(Zeroizing::new(credential.to_owned()));
        self
    }

    /// Current clock-offset estimate (center minus probe), ms.
    #[must_use]
    pub fn clock_offset_ms(&self) -> Option<i64> {
        self.clock.lock().ok()?.offset_ms()
    }

    async fn send(&self, req: RequestBuilder) -> Result<Response, ClientError> {
        let mut req = req
            .header(h::PROTOCOL, yasp_proto::PROTOCOL_VERSION.to_string())
            .header(h::VERSION, crate::VERSION)
            .header(
                h::CAPABILITIES,
                yasp_proto::format_capabilities(&self.capabilities),
            );
        let best = self.clock.lock().ok().and_then(|c| c.best());
        if let Some(s) = best {
            req = req
                .header(h::CLOCK_OFFSET, s.offset_ms().to_string())
                .header(h::RTT, s.rtt_ms().to_string());
        }
        if let Some(c) = &self.credential {
            req = req.bearer_auth(c.as_str());
        }
        let sent_at = now_ms();
        let res = req
            .send()
            .await
            .map_err(|e| ClientError::Network(error_chain(&e)))?;
        let received_at = now_ms();
        if let Some(server_time) = res
            .headers()
            .get(h::SERVER_TIME)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            && let Ok(mut clock) = self.clock.lock()
        {
            clock.push(ClockSample {
                sent_at,
                server_time,
                received_at,
            });
        }
        let status = res.status();
        if status.is_success() || status == StatusCode::NOT_MODIFIED {
            return Ok(res);
        }
        if status == StatusCode::UPGRADE_REQUIRED {
            let body = res.json::<Incompatible>().await.unwrap_or(Incompatible {
                min: 0,
                max: 0,
                message: "the center requires a different probe protocol".into(),
            });
            return Err(ClientError::Incompatible(body));
        }
        let body = res.json::<ErrorBody>().await.unwrap_or(ErrorBody {
            error: ErrorCode::Other,
            message: String::new(),
        });
        if body.error == ErrorCode::Revoked {
            return Err(ClientError::Revoked);
        }
        Err(ClientError::Rejected {
            status,
            code: body.error,
            message: body.message,
        })
    }

    /// Trades an enrollment token for a credential.
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn enroll(
        &self,
        token: &str,
        hostname: Option<String>,
    ) -> Result<EnrollResponse, ClientError> {
        let body = EnrollRequest {
            token: token.to_owned(),
            version: crate::VERSION.to_owned(),
            protocol: yasp_proto::PROTOCOL_VERSION,
            capabilities: self.capabilities.clone(),
            hostname,
        };
        let res = self
            .send(
                self.http
                    .post(format!("{}{}", self.base, path::ENROLL))
                    .json(&body),
            )
            .await?;
        res.json()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))
    }

    /// Fetches the assignment set; with `rev`, the center holds the request until it changes
    /// (returns `None` after the long-poll window if nothing did).
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn assignments(
        &self,
        rev: Option<u64>,
    ) -> Result<Option<AssignmentSet>, ClientError> {
        let mut url = format!("{}{}", self.base, path::ASSIGNMENTS);
        if let Some(r) = rev {
            url.push_str(&format!("?rev={r}"));
        }
        let res = self.send(self.http.get(url)).await?;
        if res.status() == StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        res.json()
            .await
            .map(Some)
            .map_err(|e| ClientError::Network(e.to_string()))
    }

    /// Uploads a batch of results.
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn post_results(&self, batch: &ResultBatch) -> Result<ResultAck, ClientError> {
        let res = self
            .send(
                self.http
                    .post(format!("{}{}", self.base, path::RESULTS))
                    .json(batch),
            )
            .await?;
        res.json()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))
    }
}

impl CenterClient {
    /// Reports how a one-off test went.
    ///
    /// # Errors
    /// Network, protocol or auth errors.
    pub async fn post_test(&self, result: &yasp_proto::TestResult) -> Result<(), ClientError> {
        self.send(
            self.http
                .post(format!("{}{}", self.base, path::TESTS))
                .json(result),
        )
        .await
        .map(|_| ())
    }
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}
