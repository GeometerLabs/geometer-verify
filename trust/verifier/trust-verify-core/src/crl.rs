//! AMD's certificate revocation list (Deferred D15): parse it, check it is AMD's, and say whether
//! a certificate in the chain is on it.
//!
//! What AMD serves: `https://kdsintf.amd.com/vcek/v1/{Milan,Genoa,Turin}/crl`, a DER X.509 CRL
//! (RFC 5280 section 5.1) whose issuer is the product line's ARK and whose signature is
//! RSASSA-PSS with SHA-384 made by the ARK. A CRL speaks only for the certificates its issuer
//! signed. The ARK signs the ASK, so this list is authoritative for the ASK. It does not name
//! VCEKs, because the ASK (not the ARK) signs those and KDS publishes no CRL from the ASK.
//! [`check`] therefore compares every certificate whose issuer is the CRL's issuer (in practice the
//! ASK) and says in plain words which certificates the list could and could not speak for.
//!
//! The list is an INPUT (the SDK or the command line fetches it); this code reads no clock and no
//! network. Time is also an input, and a list past its `nextUpdate` (RFC 5280 5.1.2.5: the date by
//! which the next list will be issued) proves nothing about today, so it is `NotChecked`, never a pass.

use crate::der;
use crate::x509::Cert;

/// What the revocation check found. Three honest outcomes, never a silent pass.
#[derive(Debug, PartialEq, Eq)]
pub enum Finding {
    /// The list is AMD's, current, and names none of the certificates it can speak for.
    Clear(String),
    /// The list is AMD's and a certificate in the chain is on it, or the list is forged or broken.
    Fail(String),
    /// The list could not be used (no time, stale, no `nextUpdate`); nothing is claimed.
    NotChecked(String),
}

/// A parsed CRL (RFC 5280 5.1: TBSCertList, signatureAlgorithm, signatureValue).
pub struct Crl<'a> {
    tbs_raw: &'a [u8],
    outer_alg: &'a [u8],
    inner_alg: &'a [u8],
    signature: &'a [u8],
    issuer_raw: &'a [u8],
    pub this_update: i64,
    pub next_update: Option<i64>,
    /// Serial numbers (big-endian magnitudes) of the revoked certificates.
    revoked: Vec<&'a [u8]>,
}

impl<'a> Crl<'a> {
    /// Parses one DER CRL and requires nothing to follow it.
    pub fn parse(raw: &'a [u8]) -> Result<Crl<'a>, String> {
        let (list, rest) = der::expect(raw, der::SEQUENCE).map_err(|e| format!("the revocation list is not DER: {e}"))?;
        if !rest.is_empty() {
            return Err("the revocation list has trailing bytes".into());
        }
        let (tbs, after) = der::expect(list.value, der::SEQUENCE)?;
        let (outer_alg, after) = der::expect(after, der::SEQUENCE)?;
        let (sig_bits, after) = der::expect(after, der::BIT_STRING)?;
        if !after.is_empty() {
            return Err("the revocation list has trailing fields".into());
        }
        let signature = der::bit_string_bytes(&sig_bits)?;

        let mut cur = tbs.value;
        // version is optional; AMD writes v2 (INTEGER 1).
        if cur.first() == Some(&der::INTEGER) {
            cur = der::read(cur)?.1;
        }
        let (inner_alg, cur) = der::expect(cur, der::SEQUENCE)?;
        let (issuer, cur) = der::expect(cur, der::SEQUENCE)?;
        let (this, mut cur) = der::read(cur)?;
        let this_update = der::time_to_unix(&this)?;
        // nextUpdate is OPTIONAL in the RFC: when it is absent we cannot say the list is current.
        let mut next_update = None;
        if matches!(cur.first(), Some(&der::UTC_TIME) | Some(&der::GENERALIZED_TIME)) {
            let (next, rest) = der::read(cur)?;
            next_update = Some(der::time_to_unix(&next)?);
            cur = rest;
        }
        // revokedCertificates is OPTIONAL (an empty list omits it): SEQUENCE OF SEQUENCE { serial, date, ... }.
        let mut revoked = Vec::new();
        if cur.first() == Some(&der::SEQUENCE) {
            let (entries, _rest) = der::read(cur)?;
            let mut e = entries.value;
            while !e.is_empty() {
                let (entry, rest) = der::expect(e, der::SEQUENCE)?;
                e = rest;
                let (serial, _) = der::expect(entry.value, der::INTEGER)?;
                revoked.push(der::integer_magnitude(&serial)?);
            }
        }
        // Any [0] extensions (authority key identifier, CRL number) are not needed: the issuer name
        // plus a signature that verifies under the pinned ARK is what ties the list to AMD.
        Ok(Crl {
            tbs_raw: tbs.raw,
            outer_alg: outer_alg.raw,
            inner_alg: inner_alg.raw,
            signature,
            issuer_raw: issuer.raw,
            this_update,
            next_update,
            revoked,
        })
    }

    /// True when the issuer named in the list is `issuer` and `issuer`'s key made the signature.
    pub fn verify_signed_by(&self, issuer: &Cert<'_>) -> Result<(), String> {
        if self.issuer_raw != issuer.subject_raw {
            return Err("the revocation list was issued by someone other than AMD's pinned root for this chip".into());
        }
        issuer
            .verify_pss_sha384_over(self.tbs_raw, self.outer_alg, self.inner_alg, self.signature)
            .map_err(|e| format!("the revocation list's signature does not verify under AMD's pinned root ({e})"))
    }

    /// True when `serial` (big-endian magnitude) is on the list.
    pub fn is_revoked(&self, serial: &[u8]) -> bool {
        self.revoked.iter().any(|s| *s == serial)
    }

    /// How many certificates the list names.
    pub fn len(&self) -> usize {
        self.revoked.len()
    }

    pub fn is_empty(&self) -> bool {
        self.revoked.is_empty()
    }
}

/// Decides the revocation check.
///
/// `ark` is AMD's pinned root for the chain's product line (the caller got it from `amd_chain`),
/// `certs` are the ASK and the VCEK as `(label, der)`, and `now` is unix seconds, if known.
/// Order: shape and signature first (a forged list is a failure at any time), then time
/// (a genuine but stale list is not a failure and not a pass), then the serial look-up.
pub fn check(crl_der: &[u8], ark: &Cert<'_>, certs: &[(&str, &[u8])], now: Option<i64>) -> Finding {
    let crl = match Crl::parse(crl_der) {
        Ok(c) => c,
        Err(e) => return Finding::Fail(e),
    };
    if let Err(e) = crl.verify_signed_by(ark) {
        return Finding::Fail(e);
    }
    judge(&crl, certs, now)
}

/// The part of [`check`] after the signature: time, then the serial look-up. Public so a test can
/// give it a list naming a real serial (a real AMD list cannot be edited without breaking its
/// signature, and we do not hold AMD's key).
pub fn judge(crl: &Crl<'_>, certs: &[(&str, &[u8])], now: Option<i64>) -> Finding {
    let Some(now) = now else {
        return Finding::NotChecked("no current time was supplied, so the revocation list's age cannot be judged".into());
    };
    let Some(next) = crl.next_update else {
        return Finding::NotChecked("the revocation list has no next-update date, so it cannot be shown to be current".into());
    };
    if now > next {
        return Finding::NotChecked("the revocation list is past its next-update date at the supplied time, so it may be out of date; fetch a fresh one".into());
    }
    if now < crl.this_update {
        return Finding::NotChecked("the revocation list is dated after the supplied time".into());
    }

    let mut covered = Vec::new();
    let mut uncovered = Vec::new();
    for (label, der) in certs {
        match Cert::parse(der) {
            Ok(c) if c.issuer_raw == crl.issuer_raw => {
                if crl.is_revoked(c.serial) {
                    return Finding::Fail(format!("the {label} is on AMD's revocation list"));
                }
                covered.push(*label);
            }
            Ok(_) => uncovered.push(*label),
            Err(e) => return Finding::Fail(format!("{label}: {e}")),
        }
    }
    let note = if uncovered.is_empty() {
        String::new()
    } else {
        format!("; AMD publishes no list for the {} (it is signed below the root), so that was not looked up", uncovered.join(" and "))
    };
    Finding::Clear(format!(
        "AMD's signed revocation list ({} entries, issued {}) is current and does not name the {}{note}",
        crl.len(),
        date(crl.this_update),
        if covered.is_empty() { "chain".to_string() } else { covered.join(" or ") }
    ))
}

/// `YYYY-MM-DD` of a unix time, for the plain-words detail.
fn date(t: i64) -> String {
    let days = t.div_euclid(86_400);
    // Inverse of der::civil_to_unix (Howard Hinnant's civil-from-days).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DER TLV with a short or long length, for building small test lists.
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if body.len() < 128 {
            v.push(body.len() as u8);
        } else {
            v.extend_from_slice(&[0x82, (body.len() >> 8) as u8, body.len() as u8]);
        }
        v.extend_from_slice(body);
        v
    }

    /// An unsigned CRL (signature bytes are junk) with the given revoked serials and dates.
    fn list(serials: &[&[u8]], this: &str, next: Option<&str>) -> Vec<u8> {
        list_by(&tlv(0x30, b"issuer"), serials, this, next)
    }

    /// Same, naming `issuer_raw` (a whole DER Name) as the issuer.
    fn list_by(issuer_raw: &[u8], serials: &[&[u8]], this: &str, next: Option<&str>) -> Vec<u8> {
        let mut tbs = tlv(0x02, &[1]); // version v2
        tbs.extend(tlv(0x30, &[0x06, 0x01, 0x2a])); // algorithm (not checked here)
        tbs.extend_from_slice(issuer_raw);
        tbs.extend(tlv(0x17, this.as_bytes()));
        if let Some(n) = next {
            tbs.extend(tlv(0x17, n.as_bytes()));
        }
        if !serials.is_empty() {
            let mut entries = Vec::new();
            for s in serials {
                let mut e = tlv(0x02, s);
                e.extend(tlv(0x17, b"221031170000Z"));
                entries.extend(tlv(0x30, &e));
            }
            tbs.extend(tlv(0x30, &entries));
        }
        let mut body = tlv(0x30, &tbs);
        body.extend(tlv(0x30, &[0x06, 0x01, 0x2a]));
        body.extend(tlv(0x03, &[0, 1, 2, 3]));
        tlv(0x30, &body)
    }

    fn unix(date: &str) -> i64 {
        // YYMMDDHHMMSSZ for 20YY
        let n = |r: std::ops::Range<usize>| date[r].parse::<i64>().unwrap();
        der::civil_to_unix(2000 + n(0..2), n(2..4), n(4..6), n(6..8), n(8..10), n(10..12))
    }

    #[test]
    fn reads_dates_and_serials() {
        let raw = list(&[&[2, 0, 1], &[0x7f]], "261124035604Z", Some("270109010000Z"));
        let c = Crl::parse(&raw).unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c.this_update, unix("261124035604Z"));
        assert_eq!(c.next_update, Some(unix("270109010000Z")));
        assert!(c.is_revoked(&[2, 0, 1]) && c.is_revoked(&[0x7f]) && !c.is_revoked(&[3]));
    }

    #[test]
    fn a_list_with_no_entries_and_no_next_update_still_parses() {
        let raw = list(&[], "261124035604Z", None);
        let c = Crl::parse(&raw).unwrap();
        assert!(c.is_empty());
        assert_eq!(c.next_update, None);
        // No next-update date: cannot be shown current, so not a pass.
        assert!(matches!(judge(&c, &[], Some(unix("261201000000Z"))), Finding::NotChecked(_)));
    }

    #[test]
    fn stale_list_is_not_checked_and_current_list_is_clear() {
        let raw = list(&[&[9]], "261124035604Z", Some("270109010000Z"));
        let c = Crl::parse(&raw).unwrap();
        assert!(matches!(judge(&c, &[], Some(unix("270109010001Z"))), Finding::NotChecked(m) if m.contains("past its next-update")));
        assert!(matches!(judge(&c, &[], None), Finding::NotChecked(_)));
        assert!(matches!(judge(&c, &[], Some(unix("261201000000Z"))), Finding::Clear(_)));
        // The exact next-update second is still inside the window.
        assert!(matches!(judge(&c, &[], Some(unix("270109010000Z"))), Finding::Clear(_)));
    }

    #[test]
    fn garbage_is_a_failure_not_a_pass() {
        assert!(Crl::parse(b"not der").is_err());
        let mut raw = list(&[], "261124035604Z", Some("270109010000Z"));
        raw.push(0);
        assert!(Crl::parse(&raw).is_err());
    }

    /// The real Genoa ASK and VCEK from the test fixtures.
    fn genoa() -> (Vec<u8>, Vec<u8>) {
        let pem = std::str::from_utf8(include_bytes!("../tests/fixtures/genoa-certs/cert_chain.pem")).unwrap();
        let ask = crate::pem::certificates(pem).unwrap().into_iter().find(|d| !crate::amd_chain::ARKS.iter().any(|a| a.der == d.as_slice())).unwrap();
        (ask, include_bytes!("../tests/fixtures/genoa-certs/vcek.der").to_vec())
    }

    #[test]
    fn a_list_naming_the_real_ask_serial_fails() {
        let (ask, vcek) = genoa();
        let a = Cert::parse(&ask).unwrap();
        // A list the ARK would issue (issuer = the ASK's issuer) that names the real ASK's serial.
        let raw = list_by(a.issuer_raw, &[a.serial], "261124035604Z", Some("270109010000Z"));
        let c = Crl::parse(&raw).unwrap();
        let now = Some(unix("261127120000Z"));
        let certs: [(&str, &[u8]); 2] = [("ASK", &ask), ("VCEK", &vcek)];
        assert_eq!(judge(&c, &certs, now), Finding::Fail("the ASK is on AMD's revocation list".into()));
        // The same list without the serial is clear, and says the VCEK was not covered.
        let other = list_by(a.issuer_raw, &[&[0x02, 0x00, 0x01]], "261124035604Z", Some("270109010000Z"));
        let c = Crl::parse(&other).unwrap();
        match judge(&c, &certs, now) {
            Finding::Clear(d) => assert!(d.contains("does not name the ASK") && d.contains("no list for the VCEK"), "{d}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_list_from_the_asks_own_name_covers_and_refuses_a_revoked_vcek() {
        let (ask, vcek) = genoa();
        let (a, v) = (Cert::parse(&ask).unwrap(), Cert::parse(&vcek).unwrap());
        // A list the ASK would issue (issuer = the VCEK's issuer): it covers the VCEK.
        let raw = list_by(v.issuer_raw, &[v.serial], "261124035604Z", Some("270109010000Z"));
        let c = Crl::parse(&raw).unwrap();
        let certs: [(&str, &[u8]); 2] = [("ASK", &ask), ("VCEK", &vcek)];
        assert_eq!(judge(&c, &certs, Some(unix("261127120000Z"))), Finding::Fail("the VCEK is on AMD's revocation list".into()));
        // A serial from a different issuer is never matched: the ASK (issued by the ARK) is untouched.
        assert!(a.issuer_raw != v.issuer_raw);
    }

    #[test]
    fn date_formats_back() {
        assert_eq!(date(unix("261124035604Z")), "2026-11-24");
        assert_eq!(date(0), "1970-01-01");
    }
}
