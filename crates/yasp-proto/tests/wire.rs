//! Golden tests: the exact JSON of protocol v1. A failure here means a wire-format change.
//! Under the v1 compatibility rule, only new optional fields are allowed.
#![allow(clippy::unwrap_used)]

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use uuid::Uuid;
use yasp_model::{
    CheckSpec, ErrorKind, HttpCheck, MonitorId, Outcome, ProbeId, Schedule, TcpCheck,
};
use yasp_proto::*;

fn golden<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(value: &T, json: Value) {
    assert_eq!(serde_json::to_value(value).unwrap(), json, "serialize");
    let back: T = serde_json::from_value(json).unwrap();
    assert_eq!(&back, value, "deserialize");
}

const MON: &str = "01937a5e-0000-7000-8000-000000000001";
const PRB: &str = "01937a5e-0000-7000-8000-0000000000aa";

fn mon() -> MonitorId {
    MonitorId::from(Uuid::parse_str(MON).unwrap())
}

#[test]
fn enroll() {
    golden(
        &EnrollRequest {
            token: "yasp_enr_ABC".into(),
            version: "0.1.0".into(),
            protocol: 1,
            capabilities: vec![Capability::Http, Capability::Tcp, Capability::Icmp],
            hostname: Some("probe-fra-1".into()),
        },
        json!({"token":"yasp_enr_ABC","version":"0.1.0","protocol":1,
               "capabilities":["http","tcp","icmp"],"hostname":"probe-fra-1"}),
    );
    golden(
        &EnrollResponse {
            probe_id: ProbeId::from(Uuid::parse_str(PRB).unwrap()),
            credential: "yasp_prb_x_y".into(),
        },
        json!({"probe_id": PRB, "credential": "yasp_prb_x_y"}),
    );
}

#[test]
fn assignment_set() {
    let set = AssignmentSet {
        rev: 42,
        network_policy: NetworkPolicy {
            deny_private: true,
            allow: vec!["10.1.0.0/16".into()],
        },
        canaries: vec![Canary {
            host: "status.example.com".into(),
            port: 443,
        }],
        assignments: vec![
            Assignment {
                monitor_id: mon(),
                check: CheckSpec::Http(HttpCheck::get("https://example.com/")),
                schedule: Schedule::default(),
            },
            Assignment {
                monitor_id: mon(),
                check: CheckSpec::Tcp(TcpCheck {
                    host: "db".into(),
                    port: 5432,
                    ip_version: Default::default(),
                    resolver: None,
                }),
                schedule: Schedule {
                    interval_s: 30,
                    timeout_ms: 2_000,
                    retries: 0,
                    retry_interval_s: 5,
                    degraded_ms: Some(500),
                },
            },
        ],
        rotate_credential: false,
        tests: Vec::new(),
    };
    golden(
        &set,
        json!({
            "rev": 42,
            "network_policy": {"deny_private": true, "allow": ["10.1.0.0/16"]},
            "canaries": [{"host": "status.example.com", "port": 443}],
            "assignments": [
                {"monitor_id": MON,
                 "check": {"kind":"http","url":"https://example.com/","method":"GET","expect_status":"200-399"},
                 "interval_s": 60, "timeout_ms": 10000, "retries": 1, "retry_interval_s": 5},
                {"monitor_id": MON,
                 "check": {"kind":"tcp","host":"db","port":5432},
                 "interval_s": 30, "timeout_ms": 2000, "retries": 0, "retry_interval_s": 5,
                 "degraded_ms": 500}
            ]
        }),
    );
}

#[test]
fn minimal_assignment_set_defaults_to_deny_private() {
    let set: AssignmentSet = serde_json::from_value(json!({"rev": 1, "assignments": []})).unwrap();
    assert!(set.network_policy.deny_private);
    assert!(set.canaries.is_empty() && !set.rotate_credential);
}

#[test]
fn results_and_ack() {
    let batch = ResultBatch {
        results: vec![
            CheckResult {
                monitor_id: mon(),
                assignment_rev: 42,
                seq: 7,
                started_at: 1_764_288_000_000,
                duration_ms: 123,
                outcome: Outcome::Up,
                error_kind: None,
                message: None,
                http_status: Some(200),
                cert_expires_at: Some(1_790_000_000_000),
            },
            CheckResult {
                monitor_id: mon(),
                assignment_rev: 42,
                seq: 8,
                started_at: 1_764_288_060_000,
                duration_ms: 10_004,
                outcome: Outcome::Down,
                error_kind: Some(ErrorKind::Timeout),
                message: Some("timed out after 10s".into()),
                http_status: None,
                cert_expires_at: None,
            },
        ],
        gaps: vec![Gap {
            first_seq: 3,
            last_seq: 5,
        }],
    };
    golden(
        &batch,
        json!({
            "results": [
                {"monitor_id": MON, "assignment_rev": 42, "seq": 7, "started_at": 1764288000000_i64,
                 "duration_ms": 123, "outcome": "up", "http_status": 200,
                 "cert_expires_at": 1790000000000_i64},
                {"monitor_id": MON, "assignment_rev": 42, "seq": 8, "started_at": 1764288060000_i64,
                 "duration_ms": 10004, "outcome": "down", "error_kind": "timeout",
                 "message": "timed out after 10s"}
            ],
            "gaps": [{"first_seq": 3, "last_seq": 5}]
        }),
    );
    assert!(batch.validate().is_ok());
    golden(&ResultAck { acked_seq: 8 }, json!({"acked_seq": 8}));
}

#[test]
fn errors() {
    golden(
        &ErrorBody {
            error: ErrorCode::Revoked,
            message: "probe revoked by an admin".into(),
        },
        json!({"error": "revoked", "message": "probe revoked by an admin"}),
    );
    golden(
        &Incompatible {
            min: 1,
            max: 1,
            message: "upgrade yasp-probe".into(),
        },
        json!({"min": 1, "max": 1, "message": "upgrade yasp-probe"}),
    );
    let unknown: ErrorBody = serde_json::from_value(json!({"error": "brand_new"})).unwrap();
    assert_eq!(unknown.error, ErrorCode::Other);
}

#[test]
fn newer_peers_extra_fields_and_values_are_tolerated() {
    let r: CheckResult = serde_json::from_value(json!({
        "monitor_id": MON, "assignment_rev": 1, "seq": 1, "started_at": 0, "duration_ms": 1,
        "outcome": "down", "error_kind": "added_later", "new_field": {"x": 1}
    }))
    .unwrap();
    assert_eq!(r.error_kind, Some(ErrorKind::Other));
    let caps: Vec<Capability> = serde_json::from_value(json!(["http", "grpc"])).unwrap();
    assert_eq!(caps, vec![Capability::Http, Capability::Other]);
}

#[test]
fn batch_limits() {
    let r = |seq: u64, msg: Option<String>| CheckResult {
        monitor_id: mon(),
        assignment_rev: 1,
        seq,
        started_at: 0,
        duration_ms: 0,
        outcome: Outcome::Up,
        error_kind: None,
        message: msg,
        http_status: None,
        cert_expires_at: None,
    };
    let batch = |results| ResultBatch {
        results,
        gaps: vec![],
    };
    assert_eq!(
        batch((0..=MAX_BATCH as u64).map(|s| r(s, None)).collect()).validate(),
        Err(BatchError::TooLarge(MAX_BATCH + 1))
    );
    assert_eq!(
        batch(vec![r(2, None), r(2, None)]).validate(),
        Err(BatchError::OutOfOrder { seq: 2 })
    );
    assert_eq!(
        batch(vec![r(1, Some("é".repeat(MAX_MESSAGE_CHARS + 1)))]).validate(),
        Err(BatchError::MessageTooLong { seq: 1 })
    );
    assert!(
        batch(vec![r(1, Some("é".repeat(MAX_MESSAGE_CHARS)))])
            .validate()
            .is_ok()
    );
}

#[test]
fn truncation_respects_char_boundaries() {
    assert_eq!(truncate_message("short"), "short");
    let long = "é".repeat(MAX_MESSAGE_CHARS + 10);
    let t = truncate_message(&long);
    assert_eq!(t.chars().count(), MAX_MESSAGE_CHARS);
    assert!(t.ends_with('…'));
    let exact = "a".repeat(MAX_MESSAGE_CHARS);
    assert_eq!(truncate_message(&exact), exact);
}

#[test]
fn secrets_are_redacted_from_debug() {
    let req = EnrollRequest {
        token: "yasp_enr_SECRET".into(),
        version: "0".into(),
        protocol: 1,
        capabilities: vec![],
        hostname: None,
    };
    let resp = EnrollResponse {
        probe_id: ProbeId::new(),
        credential: "yasp_prb_SECRET".into(),
    };
    let rot = RotateResponse {
        credential: "yasp_prb_SECRET".into(),
    };
    for dbg in [format!("{req:?}"), format!("{resp:?}"), format!("{rot:?}")] {
        assert!(!dbg.contains("SECRET"), "{dbg}");
    }
}

#[test]
fn capabilities_map_from_kinds() {
    use yasp_model::MonitorKind;
    assert_eq!(
        Capability::for_kind(MonitorKind::Icmp),
        Some(Capability::Icmp)
    );
    assert_eq!(Capability::for_kind(MonitorKind::Heartbeat), None);
    assert!(is_supported(PROTOCOL_VERSION) && !is_supported(2) && !is_supported(0));
}

#[test]
fn capability_header_and_credential_shape() {
    let caps = vec![Capability::Http, Capability::Tcp, Capability::Icmp];
    assert_eq!(format_capabilities(&caps), "http,tcp,icmp");
    assert_eq!(
        parse_capabilities(" http, tcp ,quic,"),
        vec![Capability::Http, Capability::Tcp, Capability::Other]
    );
    assert!(parse_capabilities("").is_empty());
    let id = ProbeId::new();
    assert_eq!(
        credential_probe_id(&format!("yasp_prb_{id}_secretpart")),
        Some(id)
    );
    for bad in [
        "yasp_prb_",
        "yasp_prb_notauuid_x",
        &format!("yasp_prb_{id}_"),
        &format!("yasp_enr_{id}_x"),
        "garbage",
    ] {
        assert_eq!(credential_probe_id(bad), None, "{bad}");
    }
}
