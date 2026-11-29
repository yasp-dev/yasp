//! HTTP, TCP, TLS, DNS and ICMP checks against local servers, under the network policy.
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Redirect;
use axum::routing::get;
use yasp_checks::{Context, Policy, run};
use yasp_model::{CheckSpec, ErrorKind, HttpCheck, HttpHeader, Outcome, Schedule, TcpCheck};
use yasp_proto::{Canary, NetworkPolicy};

async fn server() -> SocketAddr {
    let flaky = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route("/ok", get(|| async { "all systems go" }))
        .route(
            "/teapot",
            get(|| async { (StatusCode::IM_A_TEAPOT, "short and stout") }),
        )
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(400)).await;
                "finally"
            }),
        )
        .route(
            "/hang",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                "never"
            }),
        )
        .route("/redirect", get(|| async { Redirect::temporary("/ok") }))
        .route(
            "/to-private",
            get(|| async { Redirect::temporary("http://10.255.255.1/") }),
        )
        .route("/loop", get(|| async { Redirect::temporary("/loop") }))
        .route(
            "/echo-auth",
            get(|h: HeaderMap| async move {
                h.get("authorization")
                    .map(|v| v.to_str().unwrap_or("").to_owned())
                    .unwrap_or_default()
            }),
        )
        .route(
            "/flaky",
            get(move || {
                let n = flaky.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        StatusCode::OK
                    }
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

/// Loopback is private: tests open exactly 127.0.0.1.
fn ctx() -> Context {
    Context {
        policy: Arc::new(Policy::from(&NetworkPolicy {
            deny_private: true,
            allow: vec!["127.0.0.1/32".into()],
        })),
        canaries: vec![],
    }
}

fn sched() -> Schedule {
    Schedule {
        interval_s: 60,
        timeout_ms: 2_000,
        retries: 0,
        retry_interval_s: 0,
        degraded_ms: None,
    }
}

fn http(addr: SocketAddr, path: &str) -> HttpCheck {
    HttpCheck::get(format!("http://{addr}{path}"))
}

async fn check(spec: HttpCheck) -> yasp_checks::RunOutput {
    run(&CheckSpec::Http(spec), &sched(), &ctx()).await
}

#[tokio::test]
async fn http_status_body_and_headers() {
    let a = server().await;
    let r = check(http(a, "/ok")).await;
    assert_eq!(
        (r.outcome, r.http_status, r.error_kind),
        (Outcome::Up, Some(200), None)
    );

    let r = check(http(a, "/teapot")).await;
    assert_eq!(
        (r.outcome, r.error_kind, r.http_status),
        (Outcome::Down, Some(ErrorKind::HttpStatus), Some(418))
    );
    let mut teapot_ok = http(a, "/teapot");
    teapot_ok.expect_status = "418".parse().unwrap();
    assert_eq!(check(teapot_ok).await.outcome, Outcome::Up);

    let mut body = http(a, "/ok");
    body.body_contains = Some("systems go".into());
    assert_eq!(check(body.clone()).await.outcome, Outcome::Up);
    body.body_contains = Some("on fire".into());
    assert_eq!(check(body).await.error_kind, Some(ErrorKind::BodyMismatch));

    let mut auth = http(a, "/echo-auth");
    auth.headers.push(HttpHeader {
        name: "Authorization".into(),
        value: "Bearer t0k".into(),
        sensitive: true,
    });
    auth.body_contains = Some("Bearer t0k".into());
    assert_eq!(check(auth).await.outcome, Outcome::Up, "headers are sent");
}

#[tokio::test]
async fn degraded_and_timeouts() {
    let a = server().await;
    let mut s = sched();
    s.degraded_ms = Some(100);
    let r = run(&CheckSpec::Http(http(a, "/slow")), &s, &ctx()).await;
    assert_eq!(r.outcome, Outcome::Degraded, "{r:?}");
    assert!(r.message.unwrap().contains("degraded above 100 ms"));

    let mut s = sched();
    s.timeout_ms = 200;
    let r = run(&CheckSpec::Http(http(a, "/hang")), &s, &ctx()).await;
    assert_eq!(
        (r.outcome, r.error_kind),
        (Outcome::Down, Some(ErrorKind::Timeout)),
        "{r:?}"
    );
    assert!(r.duration_ms < 1_500);
}

#[tokio::test]
async fn redirects() {
    let a = server().await;
    assert_eq!(check(http(a, "/redirect")).await.outcome, Outcome::Up);
    let mut no_follow = http(a, "/redirect");
    no_follow.follow_redirects = false;
    let r = check(no_follow).await;
    assert_eq!(
        (r.outcome, r.http_status),
        (Outcome::Up, Some(307)),
        "3xx accepted by the default 200-399"
    );

    let r = check(http(a, "/to-private")).await;
    assert_eq!(r.error_kind, Some(ErrorKind::Blocked), "{r:?}");
    let r = check(http(a, "/loop")).await;
    assert_eq!(r.outcome, Outcome::Down);
    assert!(r.message.unwrap().contains("redirects"));
}

#[tokio::test]
async fn network_policy_blocks_private_targets() {
    let a = server().await;
    let deny = Context {
        policy: Arc::new(Policy::default()),
        canaries: vec![],
    };
    let r = run(&CheckSpec::Http(http(a, "/ok")), &sched(), &deny).await;
    assert_eq!(
        (r.outcome, r.error_kind),
        (Outcome::Down, Some(ErrorKind::Blocked)),
        "IP literal"
    );
    let by_name = HttpCheck::get(format!("http://localhost:{}/ok", a.port()));
    let r = run(&CheckSpec::Http(by_name), &sched(), &deny).await;
    assert_eq!(
        r.error_kind,
        Some(ErrorKind::Blocked),
        "name resolving to loopback: {r:?}"
    );
    assert!(r.message.unwrap().contains("network policy"));
    let meta = HttpCheck::get("http://169.254.169.254/latest/meta-data/");
    assert_eq!(
        run(&CheckSpec::Http(meta), &sched(), &deny)
            .await
            .error_kind,
        Some(ErrorKind::Blocked)
    );
}

#[tokio::test]
async fn dns_and_connect_failures() {
    let r = check(HttpCheck::get("http://does-not-exist.invalid/")).await;
    assert_eq!(
        (r.outcome, r.error_kind),
        (Outcome::Down, Some(ErrorKind::Dns)),
        "{r:?}"
    );

    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap(); // dropped: port closed
    let r = check(http(closed, "/")).await;
    assert_eq!(
        (r.outcome, r.error_kind),
        (Outcome::Down, Some(ErrorKind::Connect)),
        "{r:?}"
    );
}

#[tokio::test]
async fn retries_absorb_a_blip() {
    let a = server().await;
    let mut s = sched();
    s.retries = 1;
    let r = run(&CheckSpec::Http(http(a, "/flaky")), &s, &ctx()).await;
    assert_eq!(
        r.outcome,
        Outcome::Up,
        "first attempt 503, retry 200: {r:?}"
    );
}

#[tokio::test]
async fn tcp_checks() {
    let a = server().await;
    let tcp = |port| {
        CheckSpec::Tcp(TcpCheck {
            host: "127.0.0.1".into(),
            port,
            ip_version: Default::default(),
            resolver: None,
        })
    };
    assert_eq!(
        run(&tcp(a.port()), &sched(), &ctx()).await.outcome,
        Outcome::Up
    );
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let r = run(&tcp(closed), &sched(), &ctx()).await;
    assert_eq!(
        (r.outcome, r.error_kind),
        (Outcome::Down, Some(ErrorKind::Connect))
    );
    let r = run(
        &tcp(a.port()),
        &sched(),
        &Context {
            policy: Arc::new(Policy::default()),
            canaries: vec![],
        },
    )
    .await;
    assert_eq!(r.error_kind, Some(ErrorKind::Blocked));
}

#[tokio::test]
async fn dead_canaries_make_failures_inconclusive() {
    let a = server().await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut c = ctx();
    c.canaries = vec![Canary {
        host: "127.0.0.1".into(),
        port: closed.port(),
    }];
    let r = run(&CheckSpec::Http(http(closed, "/")), &sched(), &c).await;
    assert_eq!(
        (r.outcome, r.error_kind),
        (Outcome::Inconclusive, Some(ErrorKind::ProbeNetwork)),
        "{r:?}"
    );
    // a live canary means the target really is down
    c.canaries = vec![Canary {
        host: "127.0.0.1".into(),
        port: a.port(),
    }];
    assert_eq!(
        run(&CheckSpec::Http(http(closed, "/")), &sched(), &c)
            .await
            .outcome,
        Outcome::Down
    );
    // a policy refusal is a config problem, never "the probe's network is down"
    c.canaries = vec![Canary {
        host: "127.0.0.1".into(),
        port: closed.port(),
    }];
    c.policy = Arc::new(Policy::default());
    assert_eq!(
        run(&CheckSpec::Http(http(a, "/ok")), &sched(), &c)
            .await
            .outcome,
        Outcome::Down
    );
}

#[tokio::test]
async fn checks_can_resolve_through_a_given_dns_server() {
    // the fake server answers 192.0.2.7: proof the name went through it, and the policy
    // still judges the answer
    let s = dns_server().await;
    let tcp = |resolver: &str| {
        CheckSpec::Tcp(yasp_model::TcpCheck {
            host: "app.private.test".into(),
            port: 443,
            ip_version: Default::default(),
            resolver: Some(resolver.into()),
        })
    };
    let r = run(&tcp(&s.to_string()), &sched(), &ctx()).await;
    assert_eq!(r.error_kind, Some(ErrorKind::Blocked), "{r:?}");
    assert!(
        r.message.as_deref().unwrap_or("").contains("192.0.2.7"),
        "{r:?}"
    );
    let mut h = HttpCheck::get("http://app.private.test/");
    h.resolver = Some(s.to_string());
    let r = check(h).await;
    assert_eq!(r.outcome, Outcome::Down, "{r:?}");
    // a DNS server outside the policy is refused
    let r = run(&tcp("10.0.0.53"), &sched(), &ctx()).await;
    assert_eq!(r.error_kind, Some(ErrorKind::Blocked), "{r:?}");
    assert!(r.message.unwrap().contains("DNS server 10.0.0.53"));
    // names that look private say so when the system resolver can't find them
    let r = run(
        &CheckSpec::Tcp(yasp_model::TcpCheck {
            host: "nas.netbird.cloud.invalid-test".into(),
            port: 22,
            ip_version: Default::default(),
            resolver: None,
        }),
        &sched(),
        &ctx(),
    )
    .await;
    assert_eq!(r.error_kind, Some(ErrorKind::Dns), "{r:?}");
}

#[tokio::test]
async fn tls_failures_are_classified() {
    // Speaking TLS to a plain-HTTP server exercises the rustls client (ring provider) and
    // the error classification without needing certificates.
    let a = server().await;
    let r = check(HttpCheck::get(format!("https://{a}/ok"))).await;
    assert_eq!(
        (r.outcome, r.error_kind),
        (Outcome::Down, Some(ErrorKind::Tls)),
        "{r:?}"
    );
}

// ------------------------------------------------------------------ TLS and HTTPS ---

const CA: &str = include_str!("fixtures/ca.pem");

/// A TLS server presenting `name`.pem; it answers any request with a tiny HTTP 200.
async fn tls_server(name: &str) -> SocketAddr {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    yasp_checks::install_crypto_provider();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(format!("{dir}{name}.pem"))
            .unwrap()
            .map(Result::unwrap)
            .collect();
    let key = PrivateKeyDer::from_pem_file(format!("{dir}{name}.key")).unwrap();
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = l.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut s) = acceptor.accept(sock).await {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });
    addr
}

fn tls(addr: SocketAddr, ca: bool) -> CheckSpec {
    CheckSpec::Tls(yasp_model::TlsCheck {
        host: "127.0.0.1".into(),
        port: addr.port(),
        sni: Some("localhost".into()),
        warn_days: 14,
        ca_pem: ca.then(|| CA.to_owned()),
        ip_version: Default::default(),
        resolver: None,
    })
}

/// 2054-01-01: the long-lived fixture expires after this.
const Y2054: i64 = 2_650_838_400_000;

#[tokio::test]
async fn tls_checks_report_certificate_expiry() {
    let good = tls_server("server").await;
    let r = run(&tls(good, true), &sched(), &ctx()).await;
    assert_eq!((r.outcome, r.error_kind), (Outcome::Up, None), "{r:?}");
    assert!(r.cert_expires_at.unwrap() > Y2054, "{r:?}");

    let r = run(&tls(good, false), &sched(), &ctx()).await;
    assert_eq!(
        (r.outcome, r.error_kind),
        (Outcome::Down, Some(ErrorKind::CertInvalid)),
        "untrusted CA: {r:?}"
    );

    let soon = tls_server("expiring").await;
    let r = run(&tls(soon, true), &sched(), &ctx()).await;
    assert!(
        (r.outcome, r.error_kind) == (Outcome::Degraded, Some(ErrorKind::CertExpiring))
            || (r.outcome, r.error_kind) == (Outcome::Down, Some(ErrorKind::CertInvalid)),
        "inside the warning window (or past expiry): {r:?}"
    );
}

#[tokio::test]
async fn https_checks_record_and_warn_on_expiry() {
    let https = |addr: SocketAddr, warn: u16| {
        let mut h = HttpCheck::get(format!("https://localhost:{}/", addr.port()));
        h.ca_pem = Some(CA.to_owned());
        h.cert_warn_days = warn;
        h
    };
    let good = tls_server("server").await;
    let r = check(https(good, 14)).await;
    assert_eq!(
        (r.outcome, r.http_status),
        (Outcome::Up, Some(200)),
        "{r:?}"
    );
    assert!(r.cert_expires_at.unwrap() > Y2054);

    let soon = tls_server("expiring").await;
    let r = check(https(soon, 14)).await;
    if r.outcome != Outcome::Down {
        assert_eq!(
            (r.outcome, r.error_kind),
            (Outcome::Degraded, Some(ErrorKind::CertExpiring)),
            "{r:?}"
        );
        assert!(r.message.unwrap().contains("expires"));
        let r = check(https(soon, 0)).await;
        assert_eq!(r.outcome, Outcome::Up, "warning turned off");
        assert!(r.cert_expires_at.is_some(), "expiry recorded anyway");
    }
}

// ---------------------------------------------------------------------------- DNS ---

/// A DNS server on UDP that answers A queries with 192.0.2.7 and anything else with an
/// empty answer.
async fn dns_server() -> SocketAddr {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let q = &buf[..n];
            // header (12) then QNAME labels, QTYPE, QCLASS
            let mut i = 12;
            while i < n && q[i] != 0 {
                i += usize::from(q[i]) + 1;
            }
            let qend = i + 5;
            if qend > n {
                continue;
            }
            let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
            let mut r = Vec::with_capacity(64);
            r.extend_from_slice(&q[..2]); // id
            r.extend_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(qtype == 1), 0, 0, 0, 0]);
            r.extend_from_slice(&q[12..qend]);
            if qtype == 1 {
                r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
            }
            let _ = sock.send_to(&r, peer).await;
        }
    });
    addr
}

fn dns(server: SocketAddr, rt: yasp_model::DnsRecordType, expect: &[&str]) -> CheckSpec {
    CheckSpec::Dns(yasp_model::DnsCheck {
        name: "status.example.test".into(),
        record_type: rt,
        resolver: Some(server.to_string()),
        expect: expect.iter().map(|s| (*s).to_owned()).collect(),
    })
}

#[tokio::test]
async fn dns_checks_query_and_compare() {
    use yasp_model::DnsRecordType as T;
    let s = dns_server().await;
    let r = run(&dns(s, T::A, &[]), &sched(), &ctx()).await;
    assert_eq!((r.outcome, r.error_kind), (Outcome::Up, None), "{r:?}");
    let r = run(&dns(s, T::A, &["192.0.2.7"]), &sched(), &ctx()).await;
    assert_eq!(r.outcome, Outcome::Up, "{r:?}");
    let r = run(&dns(s, T::A, &["192.0.2.8"]), &sched(), &ctx()).await;
    assert_eq!(
        (r.outcome, r.error_kind),
        (Outcome::Down, Some(ErrorKind::DnsMismatch)),
        "{r:?}"
    );
    assert!(
        r.message.unwrap().contains("192.0.2.7"),
        "shows what it got"
    );
    let r = run(&dns(s, T::Aaaa, &[]), &sched(), &ctx()).await;
    assert_eq!(
        (r.outcome, r.error_kind),
        (Outcome::Down, Some(ErrorKind::Dns)),
        "no AAAA: {r:?}"
    );

    // a resolver outside the policy is refused before any packet is sent
    let r = run(
        &dns("10.0.0.53:53".parse().unwrap(), T::A, &[]),
        &sched(),
        &ctx(),
    )
    .await;
    assert_eq!(r.error_kind, Some(ErrorKind::Blocked), "{r:?}");
}

// --------------------------------------------------------------------------- ICMP ---

#[tokio::test]
async fn icmp_pings_loopback_or_explains_why_not() {
    let spec = CheckSpec::Icmp(yasp_model::IcmpCheck {
        host: "127.0.0.1".into(),
        count: 2,
        ip_version: Default::default(),
        resolver: None,
    });
    let r = run(&spec, &sched(), &ctx()).await;
    // CI and the Docker check set this where ping sockets are known to work
    let must = std::env::var_os("YASP_EXPECT_ICMP").is_some();
    if must || yasp_checks::capabilities().contains(&yasp_proto::Capability::Icmp) {
        assert_eq!(r.outcome, Outcome::Up, "{r:?}");
        assert!(
            r.duration_ms < 1000,
            "average round trip on loopback: {r:?}"
        );
        eprintln!("icmp: up, {} ms average round trip", r.duration_ms);
    } else {
        assert_eq!(
            (r.outcome, r.error_kind),
            (Outcome::Inconclusive, Some(ErrorKind::Unsupported)),
            "{r:?}"
        );
        assert!(r.message.unwrap().contains("ping_group_range"));
    }
    let blocked = CheckSpec::Icmp(yasp_model::IcmpCheck {
        host: "10.1.2.3".into(),
        count: 1,
        ip_version: Default::default(),
        resolver: None,
    });
    assert_eq!(
        run(&blocked, &sched(), &ctx()).await.error_kind,
        Some(ErrorKind::Blocked)
    );
}

// ------------------------------------------------------------- mail and databases ---

/// A one-connection-at-a-time TCP server that answers with `script`: for each line it
/// receives (after the greeting), the next canned reply.
async fn scripted(greeting: &'static [u8], replies: Vec<&'static [u8]>) -> SocketAddr {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            let replies = replies.clone();
            tokio::spawn(async move {
                let (r, mut w) = s.into_split();
                let mut r = BufReader::new(r);
                if !greeting.is_empty() {
                    let _ = w.write_all(greeting).await;
                }
                for rep in replies {
                    let mut line = String::new();
                    if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let _ = w.write_all(rep).await;
                }
            });
        }
    });
    addr
}

fn smtp(a: SocketAddr, tls: yasp_model::SmtpTls) -> CheckSpec {
    CheckSpec::Smtp(yasp_model::SmtpCheck {
        host: "127.0.0.1".into(),
        port: a.port(),
        tls,
        warn_days: 14,
        ip_version: Default::default(),
        resolver: None,
    })
}

#[tokio::test]
async fn smtp_checks_greeting_ehlo_and_starttls() {
    use yasp_model::SmtpTls;
    let ok = scripted(
        b"220 mail.test ESMTP\r\n",
        vec![
            b"250-mail.test\r\n250-PIPELINING\r\n250 SIZE 1000\r\n",
            b"221 bye\r\n",
        ],
    )
    .await;
    let r = run(&smtp(ok, SmtpTls::None), &sched(), &ctx()).await;
    assert_eq!(r.outcome, Outcome::Up, "{r:?}");
    // STARTTLS wanted but not offered
    let r = run(&smtp(ok, SmtpTls::Starttls), &sched(), &ctx()).await;
    assert_eq!(
        (r.outcome, r.error_kind),
        (Outcome::Down, Some(ErrorKind::Tls)),
        "{r:?}"
    );
    assert!(r.message.unwrap().contains("doesn't offer STARTTLS"));
    // a server refusing service
    let busy = scripted(b"554 no service\r\n", vec![]).await;
    let r = run(&smtp(busy, SmtpTls::None), &sched(), &ctx()).await;
    assert_eq!(r.error_kind, Some(ErrorKind::Protocol), "{r:?}");
    assert!(r.message.unwrap().contains("554"));
    // not SMTP at all
    let web = scripted(b"HTTP/1.1 400 Bad Request\r\n", vec![]).await;
    let r = run(&smtp(web, SmtpTls::None), &sched(), &ctx()).await;
    assert_eq!(r.error_kind, Some(ErrorKind::Protocol), "{r:?}");
}

/// A server that reads up to 8 bytes, then writes `answer`.
async fn answers(answer: &'static [u8], read_first: bool) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                if read_first {
                    let mut buf = [0u8; 8];
                    let _ = s.read(&mut buf).await;
                }
                let _ = s.write_all(answer).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            });
        }
    });
    addr
}

fn db(engine: yasp_model::DbEngine, a: SocketAddr) -> CheckSpec {
    CheckSpec::Database(yasp_model::DatabaseCheck {
        engine,
        host: "127.0.0.1".into(),
        port: Some(a.port()),
        ip_version: Default::default(),
        resolver: None,
    })
}

#[tokio::test]
async fn databases_answer_their_opening_exchange() {
    use yasp_model::DbEngine as E;
    let pg = answers(b"N", true).await;
    assert_eq!(
        run(&db(E::Postgres, pg), &sched(), &ctx()).await.outcome,
        Outcome::Up
    );
    let redis = answers(b"+PONG\r\n", true).await;
    assert_eq!(
        run(&db(E::Redis, redis), &sched(), &ctx()).await.outcome,
        Outcome::Up
    );
    let locked = answers(b"-NOAUTH Authentication required.\r\n", true).await;
    assert_eq!(
        run(&db(E::Redis, locked), &sched(), &ctx()).await.outcome,
        Outcome::Up
    );
    let greeting: &'static [u8] = b"\x0a\x00\x00\x00\x0a8.0.36\x00ab";
    let mysql = answers(greeting, false).await;
    assert_eq!(
        run(&db(E::Mysql, mysql), &sched(), &ctx()).await.outcome,
        Outcome::Up
    );
    let full: &'static [u8] = b"\x17\x00\x00\x00\xff\x10\x04Too many connections";
    let r = run(&db(E::Mysql, answers(full, false).await), &sched(), &ctx()).await;
    assert_eq!(r.error_kind, Some(ErrorKind::Protocol), "{r:?}");
    assert!(r.message.unwrap().contains("Too many connections"));
    // a Redis port answering something else
    let r = run(&db(E::Postgres, redis), &sched(), &ctx()).await;
    assert_eq!(r.error_kind, Some(ErrorKind::Protocol), "{r:?}");
}
