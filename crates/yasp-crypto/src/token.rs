//! Random tokens, hashing of stored credentials, and constant-time comparison.
//!
//! Credentials (probe credentials, enrollment tokens, session ids, heartbeat tokens) are 32
//! random bytes. The database keeps only their SHA-256, so a database leak reveals nothing
//! usable. A slow password hash isn't needed because the input already has 256 bits of
//! entropy.

use data_encoding::{BASE32_NOPAD, HEXLOWER};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{Error, Result};

/// `N` bytes from the OS random source.
///
/// # Errors
/// [`Error::Random`] if the OS source fails.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| Error::Random(e.to_string()))?;
    Ok(buf)
}

/// A new token: `prefix` followed by 32 random bytes in lowercase base32 (52 characters).
/// Prefixes such as `yasp_enr_` make leaked tokens easy to spot in logs and secret scanners.
///
/// # Errors
/// [`Error::Random`] if the OS source fails.
pub fn random_token(prefix: &str) -> Result<Zeroizing<String>> {
    let bytes = Zeroizing::new(random_bytes::<32>()?);
    let mut s = Zeroizing::new(String::with_capacity(prefix.len() + 52));
    s.push_str(prefix);
    s.push_str(&BASE32_NOPAD.encode(bytes.as_slice()).to_ascii_lowercase());
    Ok(s)
}

/// SHA-256 of `data`, lowercase hex. This is the stored form of a credential.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    HEXLOWER.encode(&Sha256::digest(data))
}

/// Constant-time equality, for comparing hashes and MACs.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Checks a presented credential against a stored [`sha256_hex`] in constant time.
#[must_use]
pub fn verify_hashed(presented: &str, stored_hex: &str) -> bool {
    ct_eq(
        sha256_hex(presented.as_bytes()).as_bytes(),
        stored_hex.as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_have_prefix_length_and_alphabet() {
        let t = random_token("yasp_enr_").unwrap_or_else(|e| panic!("{e}"));
        let body = t.strip_prefix("yasp_enr_").unwrap_or_default();
        assert_eq!(body.len(), 52);
        assert!(
            body.bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        );
        let u = random_token("yasp_enr_").unwrap_or_else(|e| panic!("{e}"));
        assert_ne!(*t, *u);
    }

    #[test]
    fn hashing_and_verification() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let stored = sha256_hex(b"yasp_prb_x_secret");
        assert!(verify_hashed("yasp_prb_x_secret", &stored));
        assert!(!verify_hashed("yasp_prb_x_secreT", &stored));
        assert!(!ct_eq(b"a", b"ab"));
    }
}
