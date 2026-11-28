//! Typed ids. All are UUIDv7: time-ordered, safe in public URLs, and they need no sequence
//! fix-up when data moves between databases.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! id_type {
    ($( $(#[$meta:meta])* $name:ident ),+ $(,)?) => {$(
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            /// A fresh time-ordered (v7) id.
            #[must_use]
            #[allow(clippy::new_without_default)] // a random Default would be surprising
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }

            /// The underlying UUID.
            #[must_use]
            pub const fn uuid(self) -> Uuid {
                self.0
            }
        }

        impl From<Uuid> for $name {
            fn from(u: Uuid) -> Self {
                Self(u)
            }
        }

        impl From<$name> for Uuid {
            fn from(id: $name) -> Self {
                id.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl FromStr for $name {
            type Err = uuid::Error;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s).map(Self)
            }
        }
    )+};
}

id_type!(
    /// A monitor (one check definition, run by one or more probes).
    MonitorId,
    /// A probe: a remote `yasp-probe`, or the embedded local probe.
    ProbeId,
    /// A component shown on status pages.
    ComponentId,
    /// An incident or a maintenance window (they share a table).
    IncidentId,
    /// A status page.
    PageId,
    /// A dashboard user (identified by OIDC issuer and subject).
    UserId,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_transparent_in_json_and_parse_back() {
        let id = MonitorId::new();
        let json = serde_json::to_string(&id).unwrap_or_default();
        assert_eq!(json, format!("\"{id}\""));
        assert_eq!(
            json.parse::<serde_json::Value>().ok(),
            Some(id.to_string().into())
        );
        assert_eq!(id.to_string().parse::<MonitorId>().ok(), Some(id));
        assert!(format!("{id:?}").starts_with("MonitorId("));
    }

    #[test]
    fn new_ids_are_time_ordered() {
        let a = ProbeId::new();
        let b = ProbeId::new();
        assert!(a < b);
    }
}
