//! Master keys, the keyring, envelope encryption and MACs.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::token::random_bytes;
use crate::{Error, Result};

/// Master key length in bytes.
pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const SALT: &[u8] = b"yasp/v1/hkdf-salt";
const KEY_CHECK_PLAINTEXT: &[u8] = b"yasp key check v1";

/// What a derived subkey is for. Each purpose gets an independent key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// Secrets at rest (SMTP passwords, webhook secrets, sensitive check headers).
    Secrets,
    /// MACs for confirm, unsubscribe and manage links.
    Tokens,
    /// The VAPID private key.
    Vapid,
    /// Session CSRF tokens.
    Sessions,
    /// The key-check value.
    KeyCheck,
}

impl Purpose {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Secrets => b"secrets",
            Self::Tokens => b"tokens",
            Self::Vapid => b"vapid",
            Self::Sessions => b"sessions",
            Self::KeyCheck => b"key-check",
        }
    }
}

/// One master key with its id. `Debug` never shows the key.
#[derive(Clone)]
pub struct MasterKey {
    id: String,
    bytes: Zeroizing<[u8; KEY_LEN]>,
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKey")
            .field("id", &self.id)
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl MasterKey {
    /// A fresh random key.
    ///
    /// # Errors
    /// Bad id, or the OS random source failed.
    pub fn generate(id: &str) -> Result<Self> {
        validate_id(id)?;
        Ok(Self {
            id: id.to_owned(),
            bytes: Zeroizing::new(random_bytes::<KEY_LEN>()?),
        })
    }

    /// Parses a key from config: `base64:<44 characters>`.
    ///
    /// # Errors
    /// [`Error::InvalidKey`] (the message never echoes the key).
    pub fn parse(id: &str, encoded: &str) -> Result<Self> {
        validate_id(id)?;
        let bad = |reason: &str| Error::InvalidKey {
            id: id.to_owned(),
            reason: reason.to_owned(),
        };
        let b64 = encoded.trim().strip_prefix("base64:").ok_or_else(|| {
            bad("must start with \"base64:\" (generate one with `yasp keys generate`)")
        })?;
        let raw = Zeroizing::new(
            BASE64
                .decode(b64.as_bytes())
                .map_err(|_| bad("not valid base64"))?,
        );
        let bytes: [u8; KEY_LEN] = raw
            .as_slice()
            .try_into()
            .map_err(|_| bad("must decode to exactly 32 bytes"))?;
        Ok(Self {
            id: id.to_owned(),
            bytes: Zeroizing::new(bytes),
        })
    }

    /// The config form, `base64:…`. Only `yasp keys generate` should print this.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("base64:{}", BASE64.encode(self.bytes.as_slice())))
    }

    /// Key id.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    fn subkey(&self, purpose: Purpose) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(Some(SALT), self.bytes.as_slice());
        let mut okm = Zeroizing::new([0u8; 32]);
        let mut info = b"yasp/v1/".to_vec();
        info.extend_from_slice(purpose.label());
        // 32 bytes is far below HKDF-SHA256's 8160-byte output limit, so expand can't fail.
        let _ = hk.expand(&info, okm.as_mut_slice());
        okm
    }
}

fn validate_id(id: &str) -> Result<()> {
    let ok = (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidKey {
            id: id.to_owned(),
            reason: "key ids are 1-32 characters of a-z, 0-9, - and _".into(),
        })
    }
}

/// A sealed value: which key, the nonce, and ciphertext with its tag.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    /// Id of the master key it was sealed under.
    pub key_id: String,
    /// Random 24-byte nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext followed by the 16-byte Poly1305 tag.
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealed")
            .field("key_id", &self.key_id)
            .field("len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl Sealed {
    /// One-line text form: `v1.<key_id>.<nonce>.<ciphertext>` (base64url).
    #[must_use]
    pub fn to_compact(&self) -> String {
        format!(
            "v1.{}.{}.{}",
            self.key_id,
            BASE64URL_NOPAD.encode(&self.nonce),
            BASE64URL_NOPAD.encode(&self.ciphertext)
        )
    }

    /// Parses [`Sealed::to_compact`] output.
    ///
    /// # Errors
    /// [`Error::Malformed`].
    pub fn from_compact(s: &str) -> Result<Self> {
        let bad = || Error::Malformed("sealed value");
        let mut parts = s.split('.');
        if parts.next() != Some("v1") {
            return Err(bad());
        }
        let (Some(key_id), Some(nonce), Some(ct), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad());
        };
        validate_id(key_id).map_err(|_| bad())?;
        let nonce: [u8; NONCE_LEN] = BASE64URL_NOPAD
            .decode(nonce.as_bytes())
            .map_err(|_| bad())?
            .try_into()
            .map_err(|_| bad())?;
        let ciphertext = BASE64URL_NOPAD.decode(ct.as_bytes()).map_err(|_| bad())?;
        Ok(Self {
            key_id: key_id.to_owned(),
            nonce,
            ciphertext,
        })
    }
}

/// A MAC with the id of the key that made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tag {
    /// Master key id.
    pub key_id: String,
    /// HMAC-SHA256 output.
    pub mac: [u8; 32],
}

/// The configured master keys. The first is primary: new data is sealed and MAC'd with it.
#[derive(Clone, Debug)]
pub struct Keyring {
    keys: Vec<MasterKey>,
}

impl Keyring {
    /// Builds a keyring. Needs at least one key, with unique ids.
    ///
    /// # Errors
    /// [`Error::InvalidKey`].
    pub fn new(keys: Vec<MasterKey>) -> Result<Self> {
        if keys.is_empty() {
            return Err(Error::InvalidKey {
                id: String::new(),
                reason: "encryption.keys is empty; generate one with `yasp keys generate`".into(),
            });
        }
        for (i, k) in keys.iter().enumerate() {
            if keys[..i].iter().any(|o| o.id == k.id) {
                return Err(Error::InvalidKey {
                    id: k.id.clone(),
                    reason: "duplicate key id".into(),
                });
            }
        }
        Ok(Self { keys })
    }

    /// The primary key's id.
    #[must_use]
    pub fn primary_id(&self) -> &str {
        &self.primary().id
    }

    /// Ids of every key, primary first.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.keys.iter().map(|k| k.id.as_str())
    }

    fn primary(&self) -> &MasterKey {
        // `new` guarantees at least one key.
        &self.keys[0]
    }

    fn key(&self, id: &str) -> Result<&MasterKey> {
        self.keys
            .iter()
            .find(|k| k.id == id)
            .ok_or_else(|| Error::UnknownKey(id.to_owned()))
    }

    fn aad(purpose: Purpose, key_id: &str, context: &[u8]) -> Vec<u8> {
        // Purpose labels and key ids can't contain NUL, and the context comes last, so the
        // encoding is unambiguous.
        let mut aad = b"yasp/v1\0".to_vec();
        aad.extend_from_slice(purpose.label());
        aad.push(0);
        aad.extend_from_slice(key_id.as_bytes());
        aad.push(0);
        aad.extend_from_slice(context);
        aad
    }

    /// Encrypts `plaintext` under the primary key. `context` (such as the owning row's id)
    /// must be given again to open it.
    ///
    /// # Errors
    /// The OS random source failed.
    pub fn seal(&self, purpose: Purpose, context: &[u8], plaintext: &[u8]) -> Result<Sealed> {
        let key = self.primary();
        let nonce = random_bytes::<NONCE_LEN>()?;
        let sub = key.subkey(purpose);
        let cipher =
            XChaCha20Poly1305::new_from_slice(sub.as_slice()).map_err(|_| Error::Decrypt)?;
        let aad = Self::aad(purpose, &key.id, context);
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Decrypt)?;
        Ok(Sealed {
            key_id: key.id.clone(),
            nonce,
            ciphertext,
        })
    }

    /// Decrypts a sealed value with whichever keyring key sealed it.
    ///
    /// # Errors
    /// [`Error::UnknownKey`] or [`Error::Decrypt`].
    pub fn open(
        &self,
        purpose: Purpose,
        context: &[u8],
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let key = self.key(&sealed.key_id)?;
        let sub = key.subkey(purpose);
        let cipher =
            XChaCha20Poly1305::new_from_slice(sub.as_slice()).map_err(|_| Error::Decrypt)?;
        let aad = Self::aad(purpose, &key.id, context);
        cipher
            .decrypt(
                &XNonce::from(sealed.nonce),
                Payload {
                    msg: &sealed.ciphertext,
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Error::Decrypt)
    }

    /// Whether `sealed` was sealed under an older key and should be re-sealed by
    /// `yasp keys rotate`.
    #[must_use]
    pub fn needs_rotation(&self, sealed: &Sealed) -> bool {
        sealed.key_id != self.primary().id
    }

    /// A fresh key-check value to store in `meta.key_check`.
    ///
    /// # Errors
    /// The OS random source failed.
    pub fn key_check(&self) -> Result<String> {
        Ok(self
            .seal(Purpose::KeyCheck, b"", KEY_CHECK_PLAINTEXT)?
            .to_compact())
    }

    /// Verifies a stored key-check value. Run at startup before touching any secret.
    ///
    /// # Errors
    /// [`Error::UnknownKey`] if the database used a key that isn't configured, or
    /// [`Error::WrongKey`] if a key with that id is configured but holds different bytes.
    pub fn verify_key_check(&self, stored: &str) -> Result<()> {
        let sealed = Sealed::from_compact(stored)?;
        match self.open(Purpose::KeyCheck, b"", &sealed) {
            Ok(p) if p.as_slice() == KEY_CHECK_PLAINTEXT => Ok(()),
            Ok(_) | Err(Error::Decrypt) => Err(Error::WrongKey),
            Err(e) => Err(e),
        }
    }

    /// HMAC-SHA256 of `data` under the primary key's `purpose` subkey.
    #[must_use]
    pub fn mac(&self, purpose: Purpose, data: &[u8]) -> Tag {
        let key = self.primary();
        Tag {
            key_id: key.id.clone(),
            mac: hmac(&key.subkey(purpose), data),
        }
    }

    /// Checks a MAC in constant time, with the key named in the tag. Unknown keys fail.
    #[must_use]
    pub fn verify_mac(&self, purpose: Purpose, data: &[u8], tag: &Tag) -> bool {
        self.verify_mac_prefix(purpose, data, &tag.key_id, &tag.mac)
    }

    /// Checks a truncated MAC (the first `mac.len()` bytes, at least 16) in constant time.
    /// Emailed links carry 16-byte MACs to stay short.
    #[must_use]
    pub fn verify_mac_prefix(
        &self,
        purpose: Purpose,
        data: &[u8],
        key_id: &str,
        mac: &[u8],
    ) -> bool {
        let Ok(key) = self.key(key_id) else {
            return false;
        };
        if !(16..=32).contains(&mac.len()) {
            return false;
        }
        let want = hmac(&key.subkey(purpose), data);
        bool::from(want[..mac.len()].ct_eq(mac))
    }
}

fn hmac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    // HMAC accepts keys of any length, so this can't fail.
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    m.update(data);
    m.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring(ids: &[&str]) -> Keyring {
        Keyring::new(
            ids.iter()
                .map(|id| MasterKey::generate(id).unwrap_or_else(|e| panic!("{e}")))
                .collect(),
        )
        .unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn seal_open_round_trip_and_bindings() {
        let r = ring(&["k1"]);
        let s = r
            .seal(Purpose::Secrets, b"row-1", b"hunter2")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.ciphertext.len(), 7 + 16);
        assert_eq!(
            r.open(Purpose::Secrets, b"row-1", &s)
                .ok()
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"hunter2"[..])
        );
        assert!(
            matches!(r.open(Purpose::Secrets, b"row-2", &s), Err(Error::Decrypt)),
            "context is bound"
        );
        assert!(
            matches!(r.open(Purpose::Vapid, b"row-1", &s), Err(Error::Decrypt)),
            "purpose is bound"
        );
        let mut tampered = s.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(matches!(
            r.open(Purpose::Secrets, b"row-1", &tampered),
            Err(Error::Decrypt)
        ));
        let mut relabeled = s;
        relabeled.key_id = "k2".into();
        assert!(matches!(
            r.open(Purpose::Secrets, b"row-1", &relabeled),
            Err(Error::UnknownKey(_))
        ));
    }

    #[test]
    fn nonces_are_fresh() {
        let r = ring(&["k1"]);
        let a = r
            .seal(Purpose::Secrets, b"", b"x")
            .unwrap_or_else(|e| panic!("{e}"));
        let b = r
            .seal(Purpose::Secrets, b"", b"x")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn rotation_keeps_old_data_readable() {
        let k1 = MasterKey::generate("k1").unwrap_or_else(|e| panic!("{e}"));
        let k2 = MasterKey::generate("k2").unwrap_or_else(|e| panic!("{e}"));
        let old = Keyring::new(vec![k1.clone()]).unwrap_or_else(|e| panic!("{e}"));
        let sealed = old
            .seal(Purpose::Secrets, b"c", b"v")
            .unwrap_or_else(|e| panic!("{e}"));
        let tag = old.mac(Purpose::Tokens, b"t");

        let rotated = Keyring::new(vec![k2, k1]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(rotated.primary_id(), "k2");
        assert!(rotated.needs_rotation(&sealed));
        assert!(rotated.open(Purpose::Secrets, b"c", &sealed).is_ok());
        assert!(rotated.verify_mac(Purpose::Tokens, b"t", &tag));
        let resealed = rotated
            .seal(Purpose::Secrets, b"c", b"v")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!rotated.needs_rotation(&resealed));
    }

    #[test]
    fn key_check_detects_wrong_and_missing_keys() {
        let r = ring(&["k1"]);
        let check = r.key_check().unwrap_or_else(|e| panic!("{e}"));
        assert!(r.verify_key_check(&check).is_ok());
        assert!(
            matches!(ring(&["k1"]).verify_key_check(&check), Err(Error::WrongKey)),
            "same id, other bytes"
        );
        assert!(
            matches!(ring(&["k9"]).verify_key_check(&check), Err(Error::UnknownKey(id)) if id == "k1")
        );
        assert!(matches!(
            r.verify_key_check("garbage"),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn macs() {
        let r = ring(&["k1"]);
        let t = r.mac(Purpose::Tokens, b"subscriber-42");
        assert!(r.verify_mac(Purpose::Tokens, b"subscriber-42", &t));
        assert!(!r.verify_mac(Purpose::Tokens, b"subscriber-43", &t));
        assert!(
            !r.verify_mac(Purpose::Sessions, b"subscriber-42", &t),
            "purposes use different keys"
        );
        assert!(r.verify_mac_prefix(Purpose::Tokens, b"subscriber-42", "k1", &t.mac[..16]));
        assert!(
            !r.verify_mac_prefix(Purpose::Tokens, b"subscriber-42", "k1", &t.mac[..15]),
            "too short"
        );
        assert!(!r.verify_mac_prefix(Purpose::Tokens, b"subscriber-42", "nope", &t.mac));
    }

    #[test]
    fn parse_encode_and_validation() {
        let k = MasterKey::generate("main").unwrap_or_else(|e| panic!("{e}"));
        let enc = k.encode();
        let back = MasterKey::parse("main", &enc).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(back.bytes.as_slice(), k.bytes.as_slice());
        for bad in ["", "abc", "base64:", "base64:!!!", "base64:AAAA"] {
            let err = MasterKey::parse("main", bad)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(
                err.contains("invalid encryption key \"main\""),
                "{bad}: {err}"
            );
            assert!(!err.contains(bad.trim_start_matches("base64:")) || bad.len() < 8);
        }
        assert!(MasterKey::generate("Bad Id").is_err());
        assert!(Keyring::new(vec![]).is_err());
        assert!(
            Keyring::new(vec![k.clone(), back]).is_err(),
            "duplicate ids"
        );
    }

    #[test]
    fn debug_never_shows_key_material() {
        let k = MasterKey::generate("k1").unwrap_or_else(|e| panic!("{e}"));
        let enc = k.encode();
        let b64 = enc.trim_start_matches("base64:");
        let r = Keyring::new(vec![k]).unwrap_or_else(|e| panic!("{e}"));
        for dbg in [
            format!("{r:?}"),
            format!("{:?}", r.seal(Purpose::Secrets, b"", b"secret").ok()),
        ] {
            assert!(!dbg.contains(b64) && !dbg.contains("secret\""), "{dbg}");
        }
    }

    #[test]
    fn compact_form_round_trips() {
        let r = ring(&["k_1"]);
        let s = r
            .seal(Purpose::Secrets, b"", b"payload")
            .unwrap_or_else(|e| panic!("{e}"));
        let c = s.to_compact();
        assert!(c.starts_with("v1.k_1."));
        assert_eq!(Sealed::from_compact(&c).ok(), Some(s));
        for bad in [
            "v2.k.a.b",
            "v1.k.a",
            "v1.k.a.b.c",
            "v1.K.AAAA.AAAA",
            "v1.k.AAAA.AAAA",
        ] {
            assert!(Sealed::from_compact(bad).is_err(), "{bad}");
        }
    }
}
