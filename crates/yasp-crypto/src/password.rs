//! Password hashing for shared page passwords: Argon2id with a random salt, stored as a PHC
//! string (`$argon2id$v=19$…`), so the parameters travel with the hash.

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};

/// Hashes a password.
///
/// # Errors
/// The random number generator failed.
pub fn hash(password: &str) -> Result<String, crate::Error> {
    let salt = crate::token::random_bytes::<16>()?;
    Argon2::default()
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| crate::Error::Random(e.to_string()))
}

/// Whether `password` matches a hash made by [`hash`]. A malformed hash matches nothing.
#[must_use]
pub fn verify(password: &str, phc: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn hashes_verify_and_differ() {
        let a = super::hash("correct horse").unwrap_or_default();
        let b = super::hash("correct horse").unwrap_or_default();
        assert!(a.starts_with("$argon2id$"));
        assert_ne!(a, b, "salted");
        assert!(super::verify("correct horse", &a));
        assert!(!super::verify("wrong", &a));
        assert!(!super::verify("correct horse", "not a hash"));
    }
}
