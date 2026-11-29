//! One attempt of a check, and error classification.

use std::error::Error as StdError;
use std::time::Duration;

use yasp_model::ErrorKind;

use crate::net::ResolveError;

/// The result of one attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Attempt {
    /// The check passed its assertions.
    pub ok: bool,
    /// Time the attempt took.
    pub elapsed: Duration,
    /// Failure kind.
    pub error_kind: Option<ErrorKind>,
    /// Failure detail.
    pub message: Option<String>,
    /// Final HTTP status.
    pub http_status: Option<u16>,
    /// The failure is on the probe's side (no route, no file descriptors), not the target's.
    pub local: bool,
    /// Expiry of the certificate the target presented.
    pub cert_expires_at: Option<yasp_model::UnixMs>,
    /// Passed, but with a reason to report `degraded` (e.g. a certificate close to expiry).
    pub warning: Option<(ErrorKind, String)>,
    /// Failed without saying anything about the target (a third party needed for the answer
    /// couldn't be asked): the run is inconclusive, not down.
    pub inconclusive: bool,
}

impl Attempt {
    pub(crate) fn pass(elapsed: Duration) -> Self {
        Self {
            ok: true,
            elapsed,
            error_kind: None,
            message: None,
            http_status: None,
            local: false,
            cert_expires_at: None,
            warning: None,
            inconclusive: false,
        }
    }

    /// The same attempt, timed as `elapsed`.
    pub(crate) fn with_elapsed(mut self, elapsed: Duration) -> Self {
        self.elapsed = elapsed;
        self
    }

    pub(crate) fn fail(elapsed: Duration, kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            elapsed,
            error_kind: Some(kind),
            message: Some(message.into()),
            http_status: None,
            local: false,
            cert_expires_at: None,
            warning: None,
            inconclusive: false,
        }
    }
}

/// Walks an error's causes. `io::Error::source` skips the error it wraps, so wrapped errors
/// are visited explicitly.
fn causes<'a>(e: &'a (dyn StdError + 'static)) -> Vec<&'a (dyn StdError + 'static)> {
    let mut out = Vec::new();
    let mut stack = vec![e];
    while let Some(err) = stack.pop() {
        out.push(err);
        if let Some(io) = err.downcast_ref::<std::io::Error>()
            && let Some(inner) = io.get_ref()
        {
            stack.push(inner);
        }
        if let Some(s) = err.source() {
            stack.push(s);
        }
        if out.len() > 16 {
            break;
        }
    }
    out
}

/// Maps an IO error kind to a check error kind. Returns `(kind, local)`.
pub(crate) fn classify_io(e: &std::io::Error) -> (ErrorKind, bool) {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::TimedOut => (ErrorKind::Timeout, false),
        K::NetworkUnreachable | K::NetworkDown | K::AddrNotAvailable => (ErrorKind::Connect, true),
        K::ConnectionRefused | K::ConnectionReset | K::ConnectionAborted | K::HostUnreachable => {
            (ErrorKind::Connect, false)
        }
        _ if e.raw_os_error() == Some(24) => (ErrorKind::Internal, true), // EMFILE
        _ => (ErrorKind::Connect, false),
    }
}

/// Classifies a failed request: `(kind, message, local)`.
pub(crate) fn classify(
    e: &(dyn StdError + 'static),
    is_timeout: bool,
) -> (ErrorKind, String, bool) {
    let chain = causes(e);
    for err in &chain {
        if let Some(r) = err.downcast_ref::<ResolveError>() {
            return match r {
                ResolveError::Dns(m) => (ErrorKind::Dns, m.clone(), false),
                ResolveError::Blocked(m) => (ErrorKind::Blocked, m.clone(), false),
            };
        }
    }
    for err in &chain {
        if let Some(t) = err.downcast_ref::<rustls::Error>() {
            let kind = match t {
                rustls::Error::InvalidCertificate(_) => ErrorKind::CertInvalid,
                _ => ErrorKind::Tls,
            };
            return (kind, format!("TLS: {t}"), false);
        }
    }
    if is_timeout {
        return (ErrorKind::Timeout, "timed out".into(), false);
    }
    for err in &chain {
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            let (kind, local) = classify_io(io);
            return (kind, io.to_string(), local);
        }
    }
    let root = chain
        .last()
        .map_or_else(|| e.to_string(), ToString::to_string);
    (ErrorKind::Connect, root, false)
}
