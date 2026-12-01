//! Repositories: domain-typed reads and writes. Every function takes any
//! [`ConnectionTrait`](sea_orm::ConnectionTrait), so callers can compose several in one
//! transaction (the engine writes state, intervals and events atomically).

pub mod alerts;
pub mod assets;
pub mod audit;
pub mod channels;
pub mod components;
pub mod config;
pub mod deliveries;
pub mod email_logins;
pub mod events;
pub mod firing;
pub mod groups;
pub mod incidents;
pub mod meta;
pub mod metrics;
pub mod monitors;
pub mod oncall;
pub mod page_views;
pub mod pages;
pub mod postmortems;
pub mod probe_tests;
pub mod probes;
pub mod results;
pub mod retention;
pub mod schedules;
pub mod scim;
pub mod secrets;
pub mod sessions;
pub mod settings;
pub mod state;
pub mod static_copy;
pub mod subscribers;
pub mod templates;
pub mod themes;
pub mod tokens;
pub mod used_once;
pub mod users;

use std::str::FromStr;

use sea_orm::{ConnectionTrait, DatabaseTransaction, TransactionTrait};

use crate::{Error, Result};

/// A connection or transaction that repositories can open a (nested) write transaction on.
/// Implemented by `DatabaseConnection` and `DatabaseTransaction`.
pub trait Db: ConnectionTrait + TransactionTrait<Transaction = DatabaseTransaction> {}
impl<T: ConnectionTrait + TransactionTrait<Transaction = DatabaseTransaction>> Db for T {}

/// Checks a slug: 1–64 characters of `a-z`, `0-9` and `-`, not starting or ending with `-`.
/// Slugs key config export/import, so they must be stable and boring.
///
/// # Errors
/// [`Error::Invalid`] naming the field `slug`.
pub fn validate_slug(slug: &str) -> Result<()> {
    let ok = (1..=64).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-')
        && !slug.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid {
            field: "slug",
            reason: "use 1-64 lowercase letters, digits and dashes".into(),
        })
    }
}

pub(crate) fn validate_name(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.chars().count() > 200 {
        return Err(Error::Invalid {
            field: "name",
            reason: "must be 1-200 characters".into(),
        });
    }
    Ok(())
}

/// Decodes an enum stored as TEXT.
pub(crate) fn parse<T: FromStr>(table: &'static str, column: &'static str, v: &str) -> Result<T> {
    v.parse().map_err(|_| Error::Corrupt {
        table,
        column,
        value: v.to_owned(),
    })
}

/// Decodes a JSON column.
pub(crate) fn from_json<T: serde::de::DeserializeOwned>(
    table: &'static str,
    column: &'static str,
    v: serde_json::Value,
) -> Result<T> {
    serde_json::from_value(v).map_err(|e| Error::Corrupt {
        table,
        column,
        value: e.to_string(),
    })
}

pub(crate) fn to_json<T: serde::Serialize>(
    field: &'static str,
    v: &T,
) -> Result<serde_json::Value> {
    serde_json::to_value(v).map_err(|e| Error::Invalid {
        field,
        reason: e.to_string(),
    })
}

/// Narrows an unsigned domain value to a signed column type.
pub(crate) fn narrow<T: TryFrom<U>, U: Copy + std::fmt::Display>(
    field: &'static str,
    v: U,
) -> Result<T> {
    T::try_from(v).map_err(|_| Error::Invalid {
        field,
        reason: format!("{v} is out of range"),
    })
}

/// Widens a signed column value to an unsigned domain type.
pub(crate) fn widen<T: TryFrom<U>, U: Copy + std::fmt::Display>(
    table: &'static str,
    column: &'static str,
    v: U,
) -> Result<T> {
    T::try_from(v).map_err(|_| Error::Corrupt {
        table,
        column,
        value: v.to_string(),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn slugs() {
        for ok in ["api", "eu-west-1", "a", &"x".repeat(64)] {
            assert!(super::validate_slug(ok).is_ok(), "{ok}");
        }
        for bad in ["", "API", "a_b", "-a", "a-", "a b", "é", &"x".repeat(65)] {
            assert!(super::validate_slug(bad).is_err(), "{bad}");
        }
    }
}

/// A slug made from a display name: lowercase ASCII letters and digits joined by single dashes,
/// at most 48 characters. Returns `"item"` if nothing usable remains.
#[must_use]
pub fn slugify(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 48 {
            break;
        }
    }
    let s = out.trim_matches('-').to_owned();
    if s.is_empty() { "item".into() } else { s }
}

#[cfg(test)]
mod slug_tests {
    #[test]
    fn slugify() {
        assert_eq!(super::slugify("Checkout API (EU)"), "checkout-api-eu");
        assert_eq!(super::slugify("  --Ünïcode__ & stuff  "), "n-code-stuff");
        assert_eq!(super::slugify("!!!"), "item");
        assert!(super::validate_slug(&super::slugify(&"x".repeat(100))).is_ok());
    }
}
