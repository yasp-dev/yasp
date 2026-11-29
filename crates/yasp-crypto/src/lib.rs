//! yasp key management and encryption at rest (plan §9.5).
//!
//! - A [`Keyring`] of 32-byte master keys from config. The first is primary; older keys stay
//!   to decrypt existing data until `yasp keys rotate` has re-encrypted everything.
//! - Per-purpose subkeys via HKDF-SHA256, so a key used for token MACs is never also an
//!   encryption key.
//! - [`Keyring::seal`] / [`Keyring::open`]: XChaCha20-Poly1305 with 24-byte random nonces
//!   (no nonce bookkeeping) and associated data that binds the purpose, the key id and a
//!   caller context such as the secret's row id. A ciphertext copied to another row fails to
//!   decrypt.
//! - [`Keyring::key_check`]: an encrypted known value stored in the database, so startup can
//!   refuse a wrong or missing key instead of failing later on every secret.
//! - [`token`]: random tokens, SHA-256 hashing for stored credentials, constant-time
//!   comparison.

mod keyring;
pub mod password;
pub mod token;

pub use keyring::{KEY_LEN, Keyring, MasterKey, Purpose, Sealed, Tag};
pub use secrecy::{ExposeSecret, SecretBox, SecretString};

/// Errors from key handling and decryption. Messages never contain key material.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A configured key is malformed.
    #[error("invalid encryption key {id:?}: {reason}")]
    InvalidKey {
        /// Key id from config.
        id: String,
        /// What is wrong.
        reason: String,
    },
    /// Data was sealed with a key that isn't in the keyring.
    #[error("data is encrypted with key {0:?}, which is not in encryption.keys")]
    UnknownKey(String),
    /// Authentication failed: wrong key, wrong context, or tampered data.
    #[error("decryption failed (wrong key or tampered data)")]
    Decrypt,
    /// The key-check value doesn't decrypt with the configured keys.
    #[error(
        "the configured encryption key does not match this database; \
         use the key the database was created with"
    )]
    WrongKey,
    /// An encoded value is malformed.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// The OS random source failed.
    #[error("random number generator failed: {0}")]
    Random(String),
}

/// Result alias.
pub type Result<T, E = Error> = std::result::Result<T, E>;
