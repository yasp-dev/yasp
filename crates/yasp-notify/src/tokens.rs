//! Links in subscriber emails (plan §4.5): stateless MACs, so nothing is stored and links in
//! old emails keep working.
//!
//! `base64url( v1 | purpose | subscriber id (16) | issued day (u32) | key id len | key id |
//! HMAC-SHA256(tokens subkey, all of the above)[..16] )`. Confirm links expire after two
//! days; manage and unsubscribe links last as long as the subscriber does.

use data_encoding::BASE64URL_NOPAD;
use uuid::Uuid;
use yasp_crypto::{Keyring, Purpose as KeyPurpose};
use yasp_model::UnixMs;

const VERSION: u8 = 1;
const MAC_LEN: usize = 16;
const DAY_MS: i64 = 86_400_000;

/// What a link does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// Confirm a new subscription (expires).
    Confirm,
    /// Manage or unsubscribe.
    Manage,
}

impl Purpose {
    const fn byte(self) -> u8 {
        match self {
            Self::Confirm => 1,
            Self::Manage => 2,
        }
    }
    const fn max_age_days(self) -> Option<i64> {
        match self {
            Self::Confirm => Some(2),
            Self::Manage => None,
        }
    }
}

fn day(now: UnixMs) -> u32 {
    u32::try_from(now.div_euclid(DAY_MS)).unwrap_or(0)
}

/// A token for `purpose` on subscriber `id`.
#[must_use]
pub fn make(keyring: &Keyring, purpose: Purpose, id: Uuid, now: UnixMs) -> String {
    let key_id = keyring.primary_id().as_bytes();
    let mut data = Vec::with_capacity(24 + key_id.len() + MAC_LEN);
    data.push(VERSION);
    data.push(purpose.byte());
    data.extend_from_slice(id.as_bytes());
    data.extend_from_slice(&day(now).to_be_bytes());
    data.push(u8::try_from(key_id.len()).unwrap_or(u8::MAX));
    data.extend_from_slice(key_id);
    let tag = keyring.mac(KeyPurpose::Tokens, &data);
    data.extend_from_slice(&tag.mac[..MAC_LEN]);
    BASE64URL_NOPAD.encode(&data)
}

/// The subscriber id in a valid, unexpired token for `purpose`.
#[must_use]
pub fn verify(keyring: &Keyring, token: &str, purpose: Purpose, now: UnixMs) -> Option<Uuid> {
    if token.len() > 200 {
        return None;
    }
    let raw = BASE64URL_NOPAD.decode(token.as_bytes()).ok()?;
    if raw.len() < 23 + MAC_LEN || raw[0] != VERSION || raw[1] != purpose.byte() {
        return None;
    }
    let (data, mac) = raw.split_at(raw.len() - MAC_LEN);
    let id = Uuid::from_slice(&data[2..18]).ok()?;
    let issued = u32::from_be_bytes(data[18..22].try_into().ok()?);
    let key_len = usize::from(data[22]);
    let key_id = std::str::from_utf8(data.get(23..23 + key_len)?).ok()?;
    if data.len() != 23 + key_len {
        return None;
    }
    if !keyring.verify_mac_prefix(KeyPurpose::Tokens, data, key_id, mac) {
        return None;
    }
    if let Some(max) = purpose.max_age_days()
        && i64::from(day(now)) - i64::from(issued) > max
    {
        return None;
    }
    Some(id)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use yasp_crypto::MasterKey;

    #[test]
    fn round_trip_purpose_and_expiry() {
        let k = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
        let id = Uuid::now_v7();
        let now = 1_800_000_000_000;
        let t = make(&k, Purpose::Confirm, id, now);
        assert_eq!(verify(&k, &t, Purpose::Confirm, now), Some(id));
        assert_eq!(
            verify(&k, &t, Purpose::Manage, now),
            None,
            "purpose is bound"
        );
        assert_eq!(
            verify(&k, &t, Purpose::Confirm, now + 3 * DAY_MS),
            None,
            "confirm expires"
        );
        let m = make(&k, Purpose::Manage, id, now);
        assert_eq!(
            verify(&k, &m, Purpose::Manage, now + 900 * DAY_MS),
            Some(id)
        );
        let mut bad = t.clone().into_bytes();
        let last = bad.len() - 2;
        bad[last] = if bad[last] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            verify(&k, &String::from_utf8(bad).unwrap(), Purpose::Confirm, now),
            None
        );
        let other = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
        assert_eq!(
            verify(&other, &t, Purpose::Confirm, now),
            None,
            "another key fails"
        );
    }
}
