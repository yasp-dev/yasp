//! The page banner and Statuspage indicator (plan §7.7).

use yasp_model::{ComponentStatus, Impact, Indicator};

/// Page headline. Ordered from best to worst.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Banner {
    /// "All systems operational".
    Operational,
    /// "Under maintenance".
    Maintenance,
    /// "Degraded performance".
    Degraded,
    /// "Partial outage".
    PartialOutage,
    /// "Major outage".
    MajorOutage,
}

impl Banner {
    /// Computes the banner for a page.
    ///
    /// - `components`: statuses of the page's visible components.
    /// - `maintenance_in_progress`: a maintenance window on this page is in progress.
    /// - `impacts`: impacts of active, published incidents on this page.
    ///
    /// Major outage on half or more of the components gives a major outage; any outage
    /// short of that gives a partial outage; then degraded; then maintenance. Finally the
    /// banner is raised to at least what the worst incident impact implies (minor → degraded,
    /// major → partial, critical → major), so a posted incident is never contradicted by a
    /// green banner.
    #[must_use]
    pub fn compute(
        components: &[ComponentStatus],
        maintenance_in_progress: bool,
        impacts: &[Impact],
    ) -> Self {
        let majors = components
            .iter()
            .filter(|s| **s == ComponentStatus::MajorOutage)
            .count();
        let any = |s: ComponentStatus| components.contains(&s);
        let from_components = if majors > 0 && majors * 2 >= components.len() {
            Self::MajorOutage
        } else if majors > 0 || any(ComponentStatus::PartialOutage) {
            Self::PartialOutage
        } else if any(ComponentStatus::DegradedPerformance) {
            Self::Degraded
        } else if maintenance_in_progress || any(ComponentStatus::UnderMaintenance) {
            Self::Maintenance
        } else {
            Self::Operational
        };
        let from_incidents = impacts
            .iter()
            .map(|i| match i {
                Impact::None => Self::Operational,
                Impact::Minor => Self::Degraded,
                Impact::Major => Self::PartialOutage,
                Impact::Critical => Self::MajorOutage,
            })
            .max()
            .unwrap_or(Self::Operational);
        from_components.max(from_incidents)
    }

    /// The Statuspage `status.indicator` value.
    #[must_use]
    pub const fn indicator(self) -> Indicator {
        match self {
            Self::Operational => Indicator::None,
            Self::Maintenance => Indicator::Maintenance,
            Self::Degraded => Indicator::Minor,
            Self::PartialOutage => Indicator::Major,
            Self::MajorOutage => Indicator::Critical,
        }
    }

    /// Stable key, used for CSS classes and translation ids.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operational => "operational",
            Self::Maintenance => "maintenance",
            Self::Degraded => "degraded",
            Self::PartialOutage => "partial_outage",
            Self::MajorOutage => "major_outage",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ComponentStatus::*;

    #[test]
    fn golden() {
        let cases: &[(&[ComponentStatus], bool, &[Impact], Banner)] = &[
            (&[], false, &[], Banner::Operational),
            (&[Operational, Operational], false, &[], Banner::Operational),
            (&[Operational], true, &[], Banner::Maintenance),
            (
                &[UnderMaintenance, Operational],
                false,
                &[],
                Banner::Maintenance,
            ),
            (
                &[DegradedPerformance, UnderMaintenance],
                true,
                &[],
                Banner::Degraded,
            ),
            (
                &[PartialOutage, Operational],
                false,
                &[],
                Banner::PartialOutage,
            ),
            (
                &[MajorOutage, Operational, Operational],
                false,
                &[],
                Banner::PartialOutage,
            ),
            (&[MajorOutage, Operational], false, &[], Banner::MajorOutage),
            (
                &[MajorOutage, MajorOutage, PartialOutage],
                false,
                &[],
                Banner::MajorOutage,
            ),
            (&[Operational], false, &[Impact::None], Banner::Operational),
            (&[Operational], false, &[Impact::Minor], Banner::Degraded),
            (&[Operational], true, &[Impact::Minor], Banner::Degraded),
            (
                &[Operational],
                false,
                &[Impact::Minor, Impact::Critical],
                Banner::MajorOutage,
            ),
            (
                &[PartialOutage],
                false,
                &[Impact::Minor],
                Banner::PartialOutage,
            ),
        ];
        for (components, maint, impacts, want) in cases {
            assert_eq!(
                Banner::compute(components, *maint, impacts),
                *want,
                "{components:?} maint={maint} {impacts:?}"
            );
        }
    }

    #[test]
    fn indicator_mapping() {
        assert_eq!(Banner::Operational.indicator(), Indicator::None);
        assert_eq!(Banner::Maintenance.indicator(), Indicator::Maintenance);
        assert_eq!(Banner::Degraded.indicator(), Indicator::Minor);
        assert_eq!(Banner::PartialOutage.indicator(), Indicator::Major);
        assert_eq!(Banner::MajorOutage.indicator(), Indicator::Critical);
    }
}
