//! Mapping IdP claims to yasp roles (plan §9.2, §9.3). Pure, so every rule is unit-tested.

use std::collections::BTreeMap;

use yasp_model::Role;

/// Role-mapping settings from config.
#[derive(Clone, Debug, Default)]
pub struct RoleMapping {
    /// ID-token claim holding groups or roles (string or array of strings).
    pub claim: String,
    /// Claim values that grant each role.
    pub map: BTreeMap<Role, Vec<String>>,
    /// Verified emails that are always admin.
    pub bootstrap_emails: Vec<String>,
    /// A claim value that is always admin.
    pub bootstrap_claim: Option<String>,
}

/// The identity facts a login provides.
#[derive(Clone, Debug, Default)]
pub struct Identity<'a> {
    /// Values of the role claim.
    pub claim_values: &'a [String],
    /// Email.
    pub email: Option<&'a str>,
    /// Whether the IdP says the email is verified.
    pub email_verified: bool,
}

impl RoleMapping {
    /// The highest role the claims grant, or `None`. Bootstrap admins need a *verified* email
    /// so an attacker can't claim an admin's address at a lax IdP.
    #[must_use]
    pub fn role_for(&self, id: &Identity<'_>) -> Option<Role> {
        let bootstrap_email = id.email_verified
            && id.email.is_some_and(|e| {
                self.bootstrap_emails
                    .iter()
                    .any(|b| b.eq_ignore_ascii_case(e))
            });
        let bootstrap_claim = self
            .bootstrap_claim
            .as_ref()
            .is_some_and(|c| id.claim_values.contains(c));
        if bootstrap_email || bootstrap_claim {
            return Some(Role::Admin);
        }
        self.map
            .iter()
            .filter(|(_, values)| values.iter().any(|v| id.claim_values.contains(v)))
            .map(|(role, _)| *role)
            .max()
    }
}

/// Reads the role claim from an ID-token payload: a string, or an array of strings. Other
/// shapes yield nothing.
#[must_use]
pub fn claim_values(payload: &serde_json::Value, claim: &str) -> Vec<String> {
    match payload.get(claim) {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mapping() -> RoleMapping {
        RoleMapping {
            claim: "groups".into(),
            map: BTreeMap::from([
                (Role::Admin, vec!["ops-leads".into()]),
                (Role::Editor, vec!["ops".into(), "support".into()]),
                (Role::Viewer, vec!["staff".into()]),
            ]),
            bootstrap_emails: vec!["Founder@Example.com".into()],
            bootstrap_claim: Some("break-glass".into()),
        }
    }

    fn role(groups: &[&str], email: Option<&str>, verified: bool) -> Option<Role> {
        let values: Vec<String> = groups.iter().map(|s| (*s).to_owned()).collect();
        mapping().role_for(&Identity {
            claim_values: &values,
            email,
            email_verified: verified,
        })
    }

    #[test]
    fn rules() {
        assert_eq!(role(&[], None, false), None, "no mapping: denied");
        assert_eq!(role(&["unrelated"], None, false), None);
        assert_eq!(role(&["staff"], None, false), Some(Role::Viewer));
        assert_eq!(
            role(&["staff", "support"], None, false),
            Some(Role::Editor),
            "highest wins"
        );
        assert_eq!(
            role(&["ops-leads", "staff"], None, false),
            Some(Role::Admin)
        );
        assert_eq!(
            role(&[], Some("founder@example.com"), true),
            Some(Role::Admin)
        );
        assert_eq!(
            role(&[], Some("founder@example.com"), false),
            None,
            "unverified email never bootstraps"
        );
        assert_eq!(role(&["break-glass"], None, false), Some(Role::Admin));
    }

    #[test]
    fn claim_shapes() {
        let p = json!({"groups": ["a", "b", 3], "role": "admin", "n": 1});
        assert_eq!(claim_values(&p, "groups"), vec!["a", "b"]);
        assert_eq!(claim_values(&p, "role"), vec!["admin"]);
        assert!(claim_values(&p, "n").is_empty());
        assert!(claim_values(&p, "missing").is_empty());
    }
}
