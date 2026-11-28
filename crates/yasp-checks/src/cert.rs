//! Reads a certificate's expiry (`notAfter`) straight from its DER encoding. A full X.509
//! parser would be a large dependency for the probe; this walks just far enough into the
//! structure to find the validity period.

use yasp_model::UnixMs;

/// One DER element: (tag, contents, rest of input).
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&first, b) = b.split_first()?;
    let (len, b) = if first < 0x80 {
        (usize::from(first), b)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || b.len() < n {
            return None;
        }
        let len = b[..n]
            .iter()
            .fold(0usize, |a, &x| (a << 8) | usize::from(x));
        (len, &b[n..])
    };
    (b.len() >= len).then(|| (tag, &b[..len], &b[len..]))
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parses an ASN.1 UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`).
fn time(tag: u8, v: &[u8]) -> Option<UnixMs> {
    let s = std::str::from_utf8(v).ok()?.strip_suffix('Z')?;
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (year, rest) = match tag {
        0x17 if s.len() == 12 => {
            let yy = num(0..2)?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
        }
        0x18 if s.len() == 14 => (num(0..4)?, 4),
        _ => return None,
    };
    let (mo, d, h, mi, se) = (
        num(rest..rest + 2)?,
        num(rest + 2..rest + 4)?,
        num(rest + 4..rest + 6)?,
        num(rest + 6..rest + 8)?,
        num(rest + 8..rest + 10)?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let secs = days_from_civil(year, mo, d) * 86_400 + h * 3_600 + mi * 60 + se;
    Some(secs * 1000)
}

/// The `notAfter` of a DER certificate, or `None` if it can't be read.
pub fn not_after(der: &[u8]) -> Option<UnixMs> {
    let (0x30, cert, _) = tlv(der)? else {
        return None;
    };
    let (0x30, tbs, _) = tlv(cert)? else {
        return None;
    };
    let mut rest = tbs;
    // optional explicit [0] version
    if rest.first() == Some(&0xa0) {
        rest = tlv(rest)?.2;
    }
    // serial, signature algorithm, issuer
    for _ in 0..3 {
        rest = tlv(rest)?.2;
    }
    let (0x30, validity, _) = tlv(rest)? else {
        return None;
    };
    let (_, _, after) = tlv(validity)?; // skip notBefore
    let (tag, v, _) = tlv(after)?;
    time(tag, v)
}

/// Whole days from `now` until `expires`, rounded down (negative once expired).
pub(crate) fn days_left(expires: UnixMs, now: UnixMs) -> i64 {
    (expires - now).div_euclid(86_400_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_utctime_and_generalizedtime() {
        // fixtures made with `openssl req -x509 -days 90|10000`; expected from `openssl x509 -enddate`
        let utc = include_bytes!("../tests/fixtures/utctime.der");
        let gt = include_bytes!("../tests/fixtures/generalizedtime.der");
        assert_eq!(not_after(utc), Some(1_803_646_677_000)); // 2027-02-26 12:57:57Z
        assert_eq!(not_after(gt), Some(2_659_870_677_000)); // 2054-04-15 12:57:57Z
    }

    #[test]
    fn garbage_is_none() {
        assert_eq!(not_after(&[]), None);
        assert_eq!(not_after(&[0x30, 0x82, 0xff]), None);
        assert_eq!(not_after(b"not a certificate at all"), None);
        assert_eq!(time(0x17, b"991332000000Z"), None, "month 13");
    }

    #[test]
    fn civil_dates_and_days_left() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(
            time(0x17, b"491231235959Z"),
            Some((days_from_civil(2049, 12, 31) * 86_400 + 86_399) * 1000)
        );
        assert_eq!(days_left(10 * 86_400_000 + 5, 0), 10);
        assert_eq!(days_left(0, 1), -1);
    }
}
