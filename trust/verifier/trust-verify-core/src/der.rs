//! A deliberately tiny DER reader, just enough to read an AMD certificate.
//!
//! Why hand-written: the checker needs about ten fields from three certificates
//! whose shape is fixed by AMD, and a small reader we can read end to end is
//! easier to audit (and keeps the WebAssembly module small) than a general
//! X.509 stack. Anything unexpected is an error, never a guess.

/// One decoded tag-length-value item.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    /// The content bytes (without tag and length).
    pub value: &'a [u8],
    /// The whole item including tag and length, as signed or fingerprinted.
    pub raw: &'a [u8],
}

pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
/// `[0]` constructed: the explicit version in a certificate.
pub const CTX_0: u8 = 0xA0;
/// `[3]` constructed: the explicit extensions list.
pub const CTX_3: u8 = 0xA3;

/// Reads the first item of `input` and returns it with the bytes after it.
/// Only single-byte tags and definite lengths up to 4 bytes are accepted; that
/// covers every certificate AMD issues and rejects anything exotic.
pub fn read(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), String> {
    let tag = *input.first().ok_or("DER: unexpected end of data")?;
    if tag & 0x1F == 0x1F {
        return Err("DER: multi-byte tags are not supported".into());
    }
    let first = *input.get(1).ok_or("DER: unexpected end of data")?;
    let (len, header) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7F) as usize;
        if n == 0 || n > 4 {
            return Err("DER: unsupported length encoding".into());
        }
        let bytes = input.get(2..2 + n).ok_or("DER: unexpected end of data")?;
        (bytes.iter().fold(0usize, |a, b| (a << 8) | *b as usize), 2 + n)
    };
    let end = header.checked_add(len).ok_or("DER: length overflow")?;
    if end > input.len() {
        return Err("DER: item is longer than the data".into());
    }
    Ok((Tlv { tag, value: &input[header..end], raw: &input[..end] }, &input[end..]))
}

/// Encodes one definite-length DER item (the inverse of [`read`]); used to rebuild a signed structure.
pub fn encode(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = value.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes = n.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(value);
    out
}

/// Reads the first item and requires it to have `tag`.
pub fn expect(input: &[u8], tag: u8) -> Result<(Tlv<'_>, &[u8]), String> {
    let (t, rest) = read(input)?;
    if t.tag != tag {
        return Err(format!("DER: expected tag 0x{tag:02x}, found 0x{:02x}", t.tag));
    }
    Ok((t, rest))
}

/// Reads a BIT STRING that has no unused bits and returns its bytes.
pub fn bit_string_bytes<'a>(t: &Tlv<'a>) -> Result<&'a [u8], String> {
    match t.value.split_first() {
        Some((0, rest)) if t.tag == BIT_STRING => Ok(rest),
        _ => Err("DER: expected a whole-byte BIT STRING".into()),
    }
}

/// Reads an unsigned INTEGER of up to 8 bytes (TCB numbers in AMD extensions).
pub fn small_uint(t: &Tlv<'_>) -> Result<u64, String> {
    if t.tag != INTEGER || t.value.is_empty() || t.value[0] & 0x80 != 0 {
        return Err("DER: expected a non-negative INTEGER".into());
    }
    let v = if t.value[0] == 0 { &t.value[1..] } else { t.value };
    if v.len() > 8 {
        return Err("DER: INTEGER is too large".into());
    }
    Ok(v.iter().fold(0u64, |a, b| (a << 8) | *b as u64))
}

/// Strips the leading zero byte DER adds to a positive INTEGER, giving the
/// big-endian magnitude (RSA modulus and exponent).
pub fn integer_magnitude<'a>(t: &Tlv<'a>) -> Result<&'a [u8], String> {
    if t.tag != INTEGER || t.value.is_empty() || t.value[0] & 0x80 != 0 {
        return Err("DER: expected a positive INTEGER".into());
    }
    Ok(if t.value.len() > 1 && t.value[0] == 0 { &t.value[1..] } else { t.value })
}

/// Seconds since 1970-01-01 UTC for a UTCTime or GeneralizedTime in `Z` form.
pub fn time_to_unix(t: &Tlv<'_>) -> Result<i64, String> {
    let s = core::str::from_utf8(t.value).map_err(|_| "DER: time is not text")?;
    let digits = s.strip_suffix('Z').ok_or("DER: time is not in UTC (Z) form")?;
    let (year, rest) = match t.tag {
        UTC_TIME if digits.len() == 12 => {
            let yy: i64 = digits[..2].parse().map_err(|_| "DER: bad year")?;
            // RFC 5280 4.1.2.5.1: YY >= 50 means 19YY, otherwise 20YY.
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &digits[2..])
        }
        GENERALIZED_TIME if digits.len() == 14 => {
            (digits[..4].parse::<i64>().map_err(|_| "DER: bad year")?, &digits[4..])
        }
        _ => return Err("DER: unsupported time format".into()),
    };
    let f = |i: usize| rest[i..i + 2].parse::<i64>().map_err(|_| "DER: bad time digit".to_string());
    let (mo, d, h, mi, se) = (f(0)?, f(2)?, f(4)?, f(6)?, f(8)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return Err("DER: time field out of range".into());
    }
    Ok(civil_to_unix(year, mo, d, h, mi, se))
}

/// Seconds since 1970-01-01 UTC for a proleptic-Gregorian date and time
/// (Howard Hinnant's days-from-civil algorithm). Shared by the certificate
/// and Sigstore trusted-root date readers, so both agree on what a date means.
pub fn civil_to_unix(year: i64, mo: i64, d: i64, h: i64, mi: i64, se: i64) -> i64 {
    let y = if mo <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + h * 3600 + mi * 60 + se
}
