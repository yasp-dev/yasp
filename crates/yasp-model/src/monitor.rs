//! Monitor-level settings: kind, run schedule, damping thresholds and multi-probe quorum.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::check::SpecError;

str_enum! {
    /// What a monitor checks. Heartbeat monitors are passive and never run on a probe.
    pub enum MonitorKind {
        /// HTTP(S) request.
        Http => "http",
        /// TCP connect.
        Tcp => "tcp",
        /// DNS query.
        Dns => "dns",
        /// ICMP echo.
        Icmp => "icmp",
        /// TLS handshake and certificate expiry.
        Tls => "tls",
        /// Another company's status page (Statuspage, status.io, or a cloud provider's feed).
        Statuspage => "statuspage",
        /// Domain registration expiry (RDAP).
        Domain => "domain",
        /// A process on the probe's own host.
        Process => "process",
        /// A mail server (SMTP).
        Smtp => "smtp",
        /// A database answering connections (Postgres, MySQL, Redis).
        Database => "database",
        /// Push-based: something pings yasp.
        Heartbeat => "heartbeat",
        /// Push-based: a monitoring tool (Prometheus Alertmanager, Grafana, Datadog, New Relic,
        /// CloudWatch) sends its alerts to yasp.
        Alerts => "alerts",
    }
}

impl MonitorKind {
    /// Passive kinds: something sends yasp results, no probe runs a check.
    #[must_use]
    pub const fn is_push(self) -> bool {
        matches!(self, Self::Heartbeat | Self::Alerts)
    }
}

/// How often and how patiently a probe runs a check (plan §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    /// Seconds between runs.
    pub interval_s: u32,
    /// Timeout for one attempt, in milliseconds.
    pub timeout_ms: u32,
    /// Extra attempts within one run after a failure.
    pub retries: u8,
    /// Seconds between attempts within a run.
    pub retry_interval_s: u16,
    /// A successful run slower than this is `degraded`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded_ms: Option<u32>,
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            interval_s: 60,
            timeout_ms: 10_000,
            retries: 1,
            retry_interval_s: 5,
            degraded_ms: None,
        }
    }
}

impl Schedule {
    /// Shortest allowed interval.
    pub const MIN_INTERVAL_S: u32 = 10;
    /// Longest allowed interval (one day).
    pub const MAX_INTERVAL_S: u32 = 86_400;
    /// Longest heartbeat period: a week, for weekly jobs such as backups.
    pub const MAX_HEARTBEAT_S: u32 = 7 * 86_400;
    /// Longest allowed attempt timeout.
    pub const MAX_TIMEOUT_MS: u32 = 60_000;

    /// Checks the bounds the scheduler relies on.
    ///
    /// # Errors
    /// Returns the first field that is out of range.
    pub fn validate(&self) -> Result<(), SpecError> {
        if !(Self::MIN_INTERVAL_S..=Self::MAX_INTERVAL_S).contains(&self.interval_s) {
            return Err(SpecError::new(
                "interval_s",
                format!(
                    "must be between {} and {}",
                    Self::MIN_INTERVAL_S,
                    Self::MAX_INTERVAL_S
                ),
            ));
        }
        if self.timeout_ms == 0 || self.timeout_ms > Self::MAX_TIMEOUT_MS {
            return Err(SpecError::new(
                "timeout_ms",
                format!("must be between 1 and {}", Self::MAX_TIMEOUT_MS),
            ));
        }
        if u64::from(self.timeout_ms) >= u64::from(self.interval_s) * 1000 {
            return Err(SpecError::new(
                "timeout_ms",
                "must be shorter than the interval",
            ));
        }
        if self.retries > 5 {
            return Err(SpecError::new("retries", "must be at most 5"));
        }
        if self
            .degraded_ms
            .is_some_and(|d| d == 0 || d >= self.timeout_ms)
        {
            return Err(SpecError::new(
                "degraded_ms",
                "must be between 1 and the timeout",
            ));
        }
        Ok(())
    }
}

/// Damping thresholds: how many consecutive outcomes it takes to change state (plan §7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thresholds {
    /// Consecutive `down` outcomes to go down.
    pub down_after: u16,
    /// Consecutive non-down outcomes to recover from down, or `up` outcomes to leave
    /// degraded.
    pub up_after: u16,
    /// Consecutive `degraded` outcomes to go from up to degraded.
    pub degraded_after: u16,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            down_after: 2,
            up_after: 2,
            degraded_after: 3,
        }
    }
}

impl Thresholds {
    /// Defaults for heartbeat monitors: one missed window is already a strong signal.
    pub const HEARTBEAT: Self = Self {
        down_after: 1,
        up_after: 1,
        degraded_after: 1,
    };

    /// Checks that every threshold is between 1 and 20.
    ///
    /// # Errors
    /// Returns the first field that is out of range.
    pub fn validate(&self) -> Result<(), SpecError> {
        for (field, v) in [
            ("down_after", self.down_after),
            ("up_after", self.up_after),
            ("degraded_after", self.degraded_after),
        ] {
            if !(1..=20).contains(&v) {
                return Err(SpecError::new(field, "must be between 1 and 20"));
            }
        }
        Ok(())
    }
}

/// How many reporting probes must agree before a monitor changes state (plan §7.3).
///
/// String form: `majority`, `any`, `all`, or `n:<k>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Quorum {
    /// More than half of the reporting probes.
    #[default]
    Majority,
    /// One probe is enough.
    Any,
    /// Every reporting probe.
    All,
    /// At least `k` probes. With fewer than `k` reporting, the monitor keeps its previous
    /// state (marked stale) instead of trusting fewer probes.
    AtLeast(u16),
}

impl Quorum {
    /// How many of `reporting` probes must agree, or `None` when there aren't enough
    /// reporting probes to decide anything.
    #[must_use]
    pub const fn required(self, reporting: usize) -> Option<usize> {
        if reporting == 0 {
            return None;
        }
        match self {
            Self::Majority => Some(reporting / 2 + 1),
            Self::Any => Some(1),
            Self::All => Some(reporting),
            Self::AtLeast(k) => {
                let k = k as usize;
                if reporting < k { None } else { Some(k) }
            }
        }
    }
}

impl fmt::Display for Quorum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Majority => f.write_str("majority"),
            Self::Any => f.write_str("any"),
            Self::All => f.write_str("all"),
            Self::AtLeast(k) => write!(f, "n:{k}"),
        }
    }
}

impl FromStr for Quorum {
    type Err = crate::ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || crate::ParseEnumError {
            kind: "Quorum",
            value: s.to_owned(),
        };
        match s {
            "majority" => Ok(Self::Majority),
            "any" => Ok(Self::Any),
            "all" => Ok(Self::All),
            _ => {
                let k: u16 = s
                    .strip_prefix("n:")
                    .and_then(|k| k.parse().ok())
                    .ok_or_else(err)?;
                if k == 0 {
                    Err(err())
                } else {
                    Ok(Self::AtLeast(k))
                }
            }
        }
    }
}

impl Serialize for Quorum {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Quorum {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quorum_required() {
        assert_eq!(Quorum::Majority.required(0), None);
        assert_eq!(Quorum::Majority.required(1), Some(1));
        assert_eq!(Quorum::Majority.required(2), Some(2));
        assert_eq!(Quorum::Majority.required(3), Some(2));
        assert_eq!(Quorum::Majority.required(4), Some(3));
        assert_eq!(Quorum::Any.required(5), Some(1));
        assert_eq!(Quorum::All.required(5), Some(5));
        assert_eq!(Quorum::AtLeast(2).required(1), None);
        assert_eq!(Quorum::AtLeast(2).required(3), Some(2));
    }

    #[test]
    fn quorum_string_form() {
        for q in [
            Quorum::Majority,
            Quorum::Any,
            Quorum::All,
            Quorum::AtLeast(3),
        ] {
            assert_eq!(q.to_string().parse::<Quorum>().ok(), Some(q));
            let json = serde_json::to_string(&q).unwrap_or_default();
            assert_eq!(serde_json::from_str::<Quorum>(&json).ok(), Some(q));
        }
        assert_eq!(
            serde_json::to_string(&Quorum::AtLeast(2)).ok().as_deref(),
            Some("\"n:2\"")
        );
        for bad in ["n:0", "n:", "n:x", "most", ""] {
            assert!(bad.parse::<Quorum>().is_err(), "{bad}");
        }
    }

    #[test]
    fn schedule_validation() {
        assert!(Schedule::default().validate().is_ok());
        let bad = |f: fn(&mut Schedule)| {
            let mut s = Schedule::default();
            f(&mut s);
            s.validate().err().map(|e| e.field)
        };
        assert_eq!(bad(|s| s.interval_s = 5), Some("interval_s"));
        assert_eq!(bad(|s| s.timeout_ms = 60_000), Some("timeout_ms"));
        assert_eq!(bad(|s| s.timeout_ms = 0), Some("timeout_ms"));
        assert_eq!(bad(|s| s.retries = 9), Some("retries"));
        assert_eq!(bad(|s| s.degraded_ms = Some(20_000)), Some("degraded_ms"));
    }

    #[test]
    fn threshold_validation() {
        assert!(Thresholds::default().validate().is_ok());
        assert!(Thresholds::HEARTBEAT.validate().is_ok());
        let t = Thresholds {
            down_after: 0,
            ..Thresholds::default()
        };
        assert_eq!(t.validate().err().map(|e| e.field), Some("down_after"));
    }
}
