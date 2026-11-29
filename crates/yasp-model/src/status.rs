//! The status vocabulary. String forms of public-facing enums match the Statuspage API so the
//! compatible endpoints can emit them unchanged.

str_enum! {
    /// The result of one check run on a probe (after its in-run retries).
    pub enum Outcome {
        /// Succeeded within thresholds.
        Up => "up",
        /// Succeeded, but slow or with a certificate close to expiry.
        Degraded => "degraded",
        /// Every attempt failed.
        Down => "down",
        /// The probe could not tell (its own network failed). Ignored by damping.
        Inconclusive => "inconclusive",
    }
}

str_enum! {
    /// The damped state of a monitor, or of one probe's view of a monitor.
    #[derive(Default)]
    pub enum MonitorState {
        /// No usable data: never checked, paused, or no probe reporting.
        #[default]
        Unknown => "unknown",
        /// Healthy.
        Up => "up",
        /// Healthy but slow.
        Degraded => "degraded",
        /// Failing.
        Down => "down",
    }
}

str_enum! {
    /// Public component status (Statuspage-compatible strings).
    pub enum ComponentStatus {
        /// Working normally.
        Operational => "operational",
        /// Working, but slow.
        DegradedPerformance => "degraded_performance",
        /// Partly unavailable.
        PartialOutage => "partial_outage",
        /// Unavailable.
        MajorOutage => "major_outage",
        /// In a maintenance window.
        UnderMaintenance => "under_maintenance",
    }
}

impl ComponentStatus {
    /// Rank for "worst of" comparisons: operational < maintenance < degraded < partial <
    /// major. Maintenance ranks below every problem so a real outage during a window still
    /// shows as the outage.
    #[must_use]
    pub const fn severity(self) -> u8 {
        match self {
            Self::Operational => 0,
            Self::UnderMaintenance => 1,
            Self::DegradedPerformance => 2,
            Self::PartialOutage => 3,
            Self::MajorOutage => 4,
        }
    }

    /// The more severe of two statuses.
    #[must_use]
    pub const fn worst(self, other: Self) -> Self {
        if other.severity() > self.severity() {
            other
        } else {
            self
        }
    }

    /// Whether this status counts as an outage (partial or major).
    #[must_use]
    pub const fn is_outage(self) -> bool {
        matches!(self, Self::PartialOutage | Self::MajorOutage)
    }
}

str_enum! {
    /// Which rule decided a component's current status (plan §7.4).
    pub enum StatusSource {
        /// The monitors.
        Auto => "auto",
        /// A manual override.
        Override => "override",
        /// An incident's component status.
        Incident => "incident",
        /// An active maintenance window.
        Maintenance => "maintenance",
    }
}

str_enum! {
    /// How a component combines the states of its monitors.
    #[derive(Default)]
    pub enum Combine {
        /// The worst monitor decides.
        #[default]
        Worst => "worst",
        /// The best monitor decides (replicas where one healthy is enough).
        Best => "best",
        /// All down is a major outage; some down is a partial outage.
        Redundant => "redundant",
    }
}

str_enum! {
    /// What a down monitor means for its component.
    #[derive(Default)]
    pub enum DownAs {
        /// The component is fully out.
        #[default]
        MajorOutage => "major_outage",
        /// The component is partly out.
        PartialOutage => "partial_outage",
    }
}

impl DownAs {
    /// The component status a down monitor maps to.
    #[must_use]
    pub const fn status(self) -> ComponentStatus {
        match self {
            Self::MajorOutage => ComponentStatus::MajorOutage,
            Self::PartialOutage => ComponentStatus::PartialOutage,
        }
    }
}

str_enum! {
    /// What happens when a component's monitors report an outage.
    #[derive(Default)]
    pub enum AutoIncident {
        /// Nothing.
        Off => "off",
        /// Create an unpublished draft and alert operators (owner decision: the default).
        #[default]
        Draft => "draft",
        /// Publish immediately (subscribers are notified after the hold).
        Publish => "publish",
    }
}

str_enum! {
    /// Incidents and maintenance share a table.
    pub enum IncidentKind {
        /// An unplanned incident.
        Incident => "incident",
        /// A maintenance window.
        Maintenance => "maintenance",
    }
}

str_enum! {
    /// Incident lifecycle (Statuspage-compatible).
    pub enum IncidentStatus {
        /// Looking into it.
        Investigating => "investigating",
        /// Cause found.
        Identified => "identified",
        /// Fix applied, watching.
        Monitoring => "monitoring",
        /// Over.
        Resolved => "resolved",
    }
}

str_enum! {
    /// Maintenance lifecycle (Statuspage-compatible, plus `cancelled`).
    pub enum MaintenanceStatus {
        /// Announced, not started.
        Scheduled => "scheduled",
        /// Running.
        InProgress => "in_progress",
        /// Work done, checking.
        Verifying => "verifying",
        /// Over.
        Completed => "completed",
        /// Called off before it started.
        Cancelled => "cancelled",
    }
}

str_enum! {
    /// Incident impact (Statuspage-compatible). Ordered from least to most severe.
    #[derive(PartialOrd, Ord)]
    pub enum Impact {
        /// No visible impact.
        None => "none",
        /// Minor.
        Minor => "minor",
        /// Major.
        Major => "major",
        /// Critical.
        Critical => "critical",
    }
}

str_enum! {
    /// Overall page indicator in the Statuspage `status.json`.
    pub enum Indicator {
        /// All good.
        None => "none",
        /// Minor problem.
        Minor => "minor",
        /// Major problem.
        Major => "major",
        /// Critical problem.
        Critical => "critical",
        /// Maintenance in progress.
        Maintenance => "maintenance",
    }
}

str_enum! {
    /// Dashboard role. Ordered: viewer < editor < admin.
    #[derive(PartialOrd, Ord)]
    pub enum Role {
        /// Read the dashboard.
        Viewer => "viewer",
        /// Run incidents, maintenance, monitors and components.
        Editor => "editor",
        /// Everything, including settings, probes and users.
        Admin => "admin",
    }
}

str_enum! {
    /// Why a check run failed or was inconclusive. Internal only, never shown publicly.
    ///
    /// Newer probes may send kinds an older center doesn't know; those become `Other`.
    pub enum ErrorKind {
        /// The check timed out.
        Timeout => "timeout",
        /// Name resolution failed.
        Dns => "dns",
        /// TCP connect failed or was refused.
        Connect => "connect",
        /// TLS handshake failed.
        Tls => "tls",
        /// The certificate is expired or untrusted.
        CertInvalid => "cert_invalid",
        /// The certificate expires within the warning window.
        CertExpiring => "cert_expiring",
        /// The domain registration expires within the warning window, or has expired.
        DomainExpiring => "domain_expiring",
        /// Unexpected HTTP status code.
        HttpStatus => "http_status",
        /// The response body did not match.
        BodyMismatch => "body_mismatch",
        /// DNS answers did not match the expectation.
        DnsMismatch => "dns_mismatch",
        /// ICMP echo replies were lost.
        PacketLoss => "packet_loss",
        /// A third-party service reports a problem on its own status page.
        ThirdParty => "third_party",
        /// The probe's own network is broken (canaries failed). Makes the run inconclusive.
        ProbeNetwork => "probe_network",
        /// This probe can't run this kind of check.
        Unsupported => "unsupported",
        /// The network policy refused the destination (e.g. a private address).
        Blocked => "blocked",
        /// A bug or resource problem on the probe.
        Internal => "internal",
        /// The server answered, but not in the protocol expected (SMTP, a database).
        Protocol => "protocol",
        /// Too few (or too many) matching processes run on the probe's host.
        Process => "process",
        /// A kind this build doesn't know.
        #[serde(other)]
        Other => "other",
    }
}

str_enum! {
    /// Lifecycle of a probe.
    pub enum ProbeStatus {
        /// Created, waiting for its enrollment token to be used.
        Pending => "pending",
        /// Enrolled and allowed to report.
        Active => "active",
        /// Revoked by an admin; every request gets 401.
        Revoked => "revoked",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins every stored or wire string. Changing one is a schema and protocol break.
    #[test]
    fn string_forms_are_stable() {
        let all = [
            Outcome::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(","),
            MonitorState::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(","),
            ComponentStatus::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(","),
            StatusSource::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(","),
            Combine::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(","),
            DownAs::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(","),
            AutoIncident::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(","),
            IncidentStatus::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(","),
            MaintenanceStatus::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(","),
            Impact::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(","),
            Indicator::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(","),
            Role::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(","),
        ];
        assert_eq!(
            all,
            [
                "up,degraded,down,inconclusive",
                "unknown,up,degraded,down",
                "operational,degraded_performance,partial_outage,major_outage,under_maintenance",
                "auto,override,incident,maintenance",
                "worst,best,redundant",
                "major_outage,partial_outage",
                "off,draft,publish",
                "investigating,identified,monitoring,resolved",
                "scheduled,in_progress,verifying,completed,cancelled",
                "none,minor,major,critical",
                "none,minor,major,critical,maintenance",
                "viewer,editor,admin",
            ]
        );
    }

    #[test]
    fn as_str_from_str_and_serde_agree() {
        for v in ComponentStatus::ALL {
            assert_eq!(v.as_str().parse::<ComponentStatus>().ok(), Some(*v));
            assert_eq!(
                serde_json::to_string(v).ok(),
                Some(format!("\"{}\"", v.as_str()))
            );
        }
        for v in ErrorKind::ALL {
            assert_eq!(v.as_str().parse::<ErrorKind>().ok(), Some(*v));
            let back: Option<ErrorKind> = serde_json::from_str(&format!("\"{}\"", v.as_str())).ok();
            assert_eq!(back, Some(*v));
        }
        let err = "sideways".parse::<Outcome>();
        assert_eq!(
            err.map_err(|e| e.to_string()),
            Err("unknown Outcome \"sideways\"".to_owned())
        );
    }

    #[test]
    fn probe_status_strings_are_stable() {
        let s: Vec<_> = ProbeStatus::ALL.iter().map(|v| v.as_str()).collect();
        assert_eq!(s, ["pending", "active", "revoked"]);
    }

    #[test]
    fn unknown_error_kinds_from_newer_probes_become_other() {
        let k: Option<ErrorKind> = serde_json::from_str("\"quantum_decoherence\"").ok();
        assert_eq!(k, Some(ErrorKind::Other));
    }

    #[test]
    fn defaults_follow_the_plan() {
        assert_eq!(AutoIncident::default(), AutoIncident::Draft);
        assert_eq!(Combine::default(), Combine::Worst);
        assert_eq!(DownAs::default(), DownAs::MajorOutage);
        assert_eq!(MonitorState::default(), MonitorState::Unknown);
    }

    #[test]
    fn severity_puts_maintenance_below_problems() {
        use ComponentStatus::*;
        assert_eq!(
            UnderMaintenance.worst(DegradedPerformance),
            DegradedPerformance
        );
        assert_eq!(Operational.worst(UnderMaintenance), UnderMaintenance);
        assert_eq!(MajorOutage.worst(PartialOutage), MajorOutage);
        assert!(Role::Admin > Role::Editor && Role::Editor > Role::Viewer);
        assert!(Impact::Critical > Impact::Major);
    }
}
