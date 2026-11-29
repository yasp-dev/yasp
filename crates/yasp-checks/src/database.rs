//! Database readiness checks, without credentials: each engine's own opening exchange shows
//! the server is accepting connections, not just that the port is open.
//!
//! - PostgreSQL: an `SSLRequest`; a server answers `S` or `N`.
//! - MySQL and MariaDB: the server's greeting packet (protocol 10 and its version), or the
//!   error it sends instead ("Too many connections", "Host is not allowed").
//! - Redis and Valkey: `PING`; `+PONG`, or an authentication error, means it's up. `LOADING`
//!   means it isn't ready yet.

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yasp_model::{DatabaseCheck, DbEngine, ErrorKind};

use crate::attempt::Attempt;
use crate::policy::Policy;

/// What the opening exchange told us: `Ok(detail)` when the server is ready.
pub(crate) fn postgres_answer(byte: u8) -> Result<(), String> {
    match byte {
        b'S' | b'N' => Ok(()),
        b'E' => Err("the server answered with an error".into()),
        other => Err(format!("not a PostgreSQL server (answered {other:#04x})")),
    }
}

/// Reads a MySQL greeting packet's payload.
pub(crate) fn mysql_answer(payload: &[u8]) -> Result<String, String> {
    match payload.first() {
        Some(10) => {
            let end = payload[1..]
                .iter()
                .position(|b| *b == 0)
                .unwrap_or(payload.len() - 1);
            Ok(String::from_utf8_lossy(&payload[1..=end])
                .trim_end_matches('\0')
                .to_owned())
        }
        Some(0xff) => {
            let code = payload
                .get(1..3)
                .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
            let text = payload.get(3..).unwrap_or_default();
            let text = text
                .strip_prefix(b"#")
                .map_or(text, |t| t.get(5..).unwrap_or_default());
            Err(format!(
                "refused connections: {} ({code})",
                String::from_utf8_lossy(text)
            ))
        }
        _ => Err("not a MySQL or MariaDB server".into()),
    }
}

/// Reads Redis's answer to `PING`.
pub(crate) fn redis_answer(line: &str) -> Result<(), String> {
    let l = line.trim_end();
    if l.starts_with("+PONG") || l.starts_with("-NOAUTH") || l.starts_with("-WRONGPASS") {
        return Ok(());
    }
    let upper = l.to_ascii_uppercase();
    if upper.starts_with("-ERR") && upper.contains("AUTH") {
        return Ok(());
    }
    if l.starts_with("-LOADING") {
        return Err("Redis is still loading its dataset".into());
    }
    if let Some(e) = l.strip_prefix('-') {
        return Err(format!("Redis answered an error: {e}"));
    }
    Err("not a Redis server".into())
}

/// One database attempt.
pub(crate) async fn attempt(c: &DatabaseCheck, timeout: Duration, policy: &Policy) -> Attempt {
    let start = Instant::now();
    let port = c.port.unwrap_or_else(|| c.engine.default_port());
    let (mut tcp, addr) = match crate::tcp::connect(
        &c.host,
        port,
        c.ip_version,
        c.resolver.as_deref(),
        policy,
        timeout,
        start,
    )
    .await
    {
        Ok(x) => x,
        Err(a) => return a,
    };
    let exchange = async {
        match c.engine {
            DbEngine::Postgres => {
                tcp.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f])
                    .await
                    .map_err(|e| e.to_string())?;
                let b = tcp.read_u8().await.map_err(|e| format!("no answer: {e}"))?;
                postgres_answer(b)
            }
            DbEngine::Mysql => {
                let mut head = [0u8; 4];
                tcp.read_exact(&mut head)
                    .await
                    .map_err(|e| format!("no greeting: {e}"))?;
                let len =
                    usize::from(head[0]) | usize::from(head[1]) << 8 | usize::from(head[2]) << 16;
                let mut payload = vec![0u8; len.min(4096)];
                tcp.read_exact(&mut payload)
                    .await
                    .map_err(|e| format!("short greeting: {e}"))?;
                mysql_answer(&payload).map(|_| ())
            }
            DbEngine::Redis => {
                tcp.write_all(b"PING\r\n")
                    .await
                    .map_err(|e| e.to_string())?;
                let mut buf = vec![0u8; 512];
                let n = tcp
                    .read(&mut buf)
                    .await
                    .map_err(|e| format!("no answer: {e}"))?;
                redis_answer(&String::from_utf8_lossy(&buf[..n]))
            }
        }
    };
    let left = timeout.saturating_sub(start.elapsed());
    match tokio::time::timeout(left, exchange).await {
        Err(_) => Attempt::fail(
            start.elapsed(),
            ErrorKind::Timeout,
            format!("{addr}: no answer in time"),
        ),
        Ok(Err(m)) => Attempt::fail(start.elapsed(), ErrorKind::Protocol, format!("{addr}: {m}")),
        Ok(Ok(())) => Attempt::pass(start.elapsed()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn answers() {
        assert!(postgres_answer(b'S').is_ok() && postgres_answer(b'N').is_ok());
        assert!(postgres_answer(b'H').is_err());
        let mut greet = vec![10];
        greet.extend_from_slice(b"8.0.36\0rest");
        assert_eq!(mysql_answer(&greet).as_deref(), Ok("8.0.36"));
        let mut err = vec![0xff, 0x10, 0x04];
        err.extend_from_slice(b"Too many connections");
        assert!(
            mysql_answer(&err)
                .unwrap_err()
                .contains("Too many connections (1040)")
        );
        assert!(redis_answer("+PONG\r\n").is_ok());
        assert!(redis_answer("-NOAUTH Authentication required.\r\n").is_ok());
        assert!(redis_answer("-LOADING Redis is loading the dataset in memory").is_err());
        assert!(redis_answer("HTTP/1.1 400").is_err());
    }
}
