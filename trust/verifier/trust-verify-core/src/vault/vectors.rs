//! The runner for the shared Vault vectors in `vectors/vault/*.json` (test-vectors.md section 3).
//!
//! One runner serves both the `trust-verify vault-vectors DIR` command (the D64 check) and
//! `tests/vault_vectors.rs`, so what the command prints is what the test asserts. It takes file text, not
//! paths: like the rest of this crate it reads no files.
//!
//! Every accepted case must reproduce byte for byte (every intermediate value the vector lists is
//! compared, not only the final string); every refused case must give the named error at the named stage
//! (record: the error from `record::open`; key file: `decode`, `unwrap_slot` or `finish_unlock` as the
//! vector's `when` says). A case this reader cannot evaluate is reported as `NotRun` with its reason and
//! counted apart from passes: JavaScript-only inputs (a bigint, a cycle, a lone surrogate, a number id) and
//! the blocklist case when no blocklist file was given. Strictness: an object key the runner does not know,
//! an unresolved reference, a rule it has no construction for, an unknown file or a file with no cases is a
//! failure, never a skip, so a vector change cannot slip past unread.

use super::error::VaultError;
use super::keyfile::{self, SlotKind, Unlock};
use super::note::{self, DeviceNote, LineageState};
use super::passphrase;
use super::recovery;
use super::record::{self, Context, Keys, ValueType};
use super::search;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

/// The files of `vectors/vault/`, in the order they are run.
pub const FILES: [&str; 5] = ["record-v1.json", "search-v1.json", "recovery-code-v1.json", "passphrase-v1.json", "key-file-v1.json"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail(String),
    /// Not evaluated, with the reason. Never a pass.
    NotRun(String),
}

#[derive(Clone, Debug)]
pub struct CaseResult {
    pub file: String,
    /// `case`, `refused`, `rule` or `device-note`.
    pub section: &'static str,
    pub name: String,
    pub status: Status,
}

/// Inputs the vectors cannot carry: the password blocklist (zxcvbn list, one entry a line), which this crate
/// does not bundle.
#[derive(Default)]
pub struct Options {
    pub blocklist: Option<HashSet<String>>,
}

type R = Result<(), String>;

// ---- small readers over serde_json::Value: every failure is a message, never a panic.

fn get<'a>(v: &'a Value, k: &str) -> Result<&'a Value, String> {
    v.get(k).ok_or_else(|| format!("missing key {k:?}"))
}
fn gs<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    get(v, k)?.as_str().ok_or_else(|| format!("{k:?} is not a string"))
}
fn ga<'a>(v: &'a Value, k: &str) -> Result<&'a Vec<Value>, String> {
    get(v, k)?.as_array().ok_or_else(|| format!("{k:?} is not a list"))
}
fn unhex(s: &str) -> Result<Vec<u8>, String> {
    hex::decode(s).map_err(|e| format!("bad hex {s:?}: {e}"))
}
fn gh<const N: usize>(v: &Value, k: &str) -> Result<[u8; N], String> {
    let b = unhex(gs(v, k)?)?;
    <[u8; N]>::try_from(b.as_slice()).map_err(|_| format!("{k:?} is {} bytes, expected {N}", b.len()))
}
fn hex_list<const N: usize>(v: &Value, k: &str) -> Result<Vec<[u8; N]>, String> {
    ga(v, k)?
        .iter()
        .map(|x| {
            let b = unhex(x.as_str().ok_or("not a string")?)?;
            <[u8; N]>::try_from(b.as_slice()).map_err(|_| format!("{k:?} entry is {} bytes, expected {N}", b.len()))
        })
        .collect()
}
/// Every key of the object must be one the runner knows.
fn only(v: &Value, what: &str, allowed: &[&str]) -> R {
    let o = v.as_object().ok_or_else(|| format!("{what} is not an object"))?;
    for k in o.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{what}: key {k:?} is not known to this runner"));
        }
    }
    Ok(())
}
fn eq_hex(what: &str, got: &[u8], want_hex: &str) -> R {
    if hex::encode(got) == want_hex { Ok(()) } else { Err(format!("{what}: got {}, vector says {want_hex}", hex::encode(got))) }
}
fn eq_str(what: &str, got: &str, want: &str) -> R {
    if got == want { Ok(()) } else { Err(format!("{what}: got {got:?}, vector says {want:?}")) }
}
/// A refused case: the error must be the named code (and message kind, where the vector names one).
fn expect_error<T>(got: Result<T, VaultError>, want_code: &str, want_kind: Option<&str>) -> R {
    match got {
        Ok(_) => Err(format!("accepted, vector says {want_code}")),
        Err(e) if e.code.as_str() != want_code => Err(format!("got {} ({}), vector says {want_code}", e.code.as_str(), e.detail)),
        Err(e) if want_kind.is_some() && e.message_kind != want_kind => Err(format!("got message kind {:?}, vector says {want_kind:?}", e.message_kind)),
        Err(_) => Ok(()),
    }
}
fn ok_or_refused<T>(got: Result<T, VaultError>) -> Result<T, String> {
    got.map_err(|e| format!("refused: {e}"))
}

struct Out<'a> {
    file: &'a str,
    results: Vec<CaseResult>,
}

impl Out<'_> {
    fn push(&mut self, section: &'static str, name: &str, r: Result<Status, String>) {
        let status = r.unwrap_or_else(Status::Fail);
        self.results.push(CaseResult { file: self.file.to_string(), section, name: name.to_string(), status });
    }
    fn run(&mut self, section: &'static str, v: &Value, f: impl FnOnce(&str) -> R) {
        let name = v.get("name").and_then(Value::as_str).unwrap_or("(no name)").to_string();
        self.push(section, &name, f(&name).map(|_| Status::Pass));
    }
    fn skip(&mut self, section: &'static str, name: &str, why: &str) {
        self.push(section, name, Ok(Status::NotRun(why.to_string())));
    }
    fn fail(&mut self, name: &str, why: &str) {
        self.push("file", name, Err(why.to_string()));
    }
}

fn section<'a>(v: &'a Value, k: &str) -> Result<&'a Vec<Value>, String> {
    ga(v, k)
}

fn ctx5<'a>(c: &'a Value) -> Result<Context<'a>, String> {
    only(c, "context", &["app", "user", "table", "id", "field"])?;
    Ok(Context { app: gs(c, "app")?, user: gs(c, "user")?, table: gs(c, "table")?, id: gs(c, "id")?, field: gs(c, "field")? })
}

/// Master key lists of a refused record case or a "previous key" case.
fn keys_of(k: &Value) -> Result<(Vec<[u8; 32]>, Vec<[u8; 16]>, [u8; 32]), String> {
    only(k, "keys", &["current_hex", "previous_hex", "retired_kids_hex"])?;
    Ok((hex_list::<32>(k, "previous_hex")?, hex_list::<16>(k, "retired_kids_hex")?, gh::<32>(k, "current_hex")?))
}

const JS_ONLY: &str = "JavaScript-only input: Rust has no bigint, cycle, lone surrogate or number id to pass";

// ---- record-v1.json (ADR 0003)

fn run_record(v: &Value, out: &mut Out) {
    for c in section(v, "cases").unwrap_or(&vec![]) {
        out.run("case", c, |_| {
            only(c, "case", &["name", "master_hex", "context", "type", "salt_hex", "plaintext", "json_text", "id_equivalents", "expect"])?;
            let master = gh::<32>(c, "master_hex")?;
            let ctx = ctx5(get(c, "context")?)?;
            let (t, pt) = match gs(c, "type")? {
                "text" => (ValueType::Text, gs(c, "plaintext")?),
                "json" => (ValueType::Json, gs(c, "json_text")?),
                other => return Err(format!("unknown type {other:?}")),
            };
            let r = gh::<32>(c, "salt_hex")?;
            let e = get(c, "expect")?;
            only(e, "expect", &["kid_hex", "rr_hex", "ctx_hex", "info_hex", "okm_hex", "key_hex", "nonce_hex", "check_hex", "header_hex", "aad_hex", "sealed_hex", "stored", "length", "needs_reencrypt_with_keys"])?;
            // Encrypt with the vector's random value and compare every intermediate it lists.
            let tr = ok_or_refused(record::seal(&master, t, &r, &ctx, pt.as_bytes()))?;
            for (k, got) in [("kid_hex", &tr.kid[..]), ("rr_hex", &tr.rr[..]), ("ctx_hex", &tr.ctx), ("info_hex", &tr.info), ("okm_hex", &tr.okm), ("key_hex", &tr.okm[..32]), ("nonce_hex", &tr.okm[32..44]), ("check_hex", &tr.okm[44..48]), ("header_hex", &tr.header), ("aad_hex", &tr.aad), ("sealed_hex", &tr.sealed)] {
                if let Some(want) = e.get(k) {
                    eq_hex(k, got, want.as_str().ok_or("not a string")?)?;
                }
            }
            eq_str("stored", &tr.stored, gs(e, "stored")?)?;
            if let Some(n) = e.get("length") {
                if n.as_u64() != Some(tr.stored.chars().count() as u64) {
                    return Err(format!("length: got {}, vector says {n}", tr.stored.chars().count()));
                }
            }
            // And open it again.
            let none: [[u8; 32]; 0] = [];
            let keys = Keys { current: &master, previous: &none, retired_kids: &[] };
            let o = ok_or_refused(record::open(&tr.stored, &keys, &ctx, t))?;
            eq_str("round trip", &o.plaintext, pt)?;
            if o.needs_reencrypt {
                return Err("a value under the current key says needsReencrypt".into());
            }
            // A value under a previous key opens with the key lists the vector gives, and is stale.
            if let Some(k) = e.get("needs_reencrypt_with_keys") {
                let (prev, ret, cur) = keys_of(k)?;
                let keys = Keys { current: &cur, previous: &prev, retired_kids: &ret };
                let o = ok_or_refused(record::open(&tr.stored, &keys, &ctx, t))?;
                eq_str("previous-key plaintext", &o.plaintext, pt)?;
                if !o.needs_reencrypt {
                    return Err("needsReencrypt should be true under a previous key".into());
                }
                eq_hex("kid", &o.kid, gs(e, "kid_hex")?)?;
            }
            Ok(())
        });
    }
    for c in section(v, "refused").unwrap_or(&vec![]) {
        out.run("refused", c, |_| {
            only(c, "refused case", &["name", "stored", "method", "context", "keys", "error", "check_for_drafts_hex"])?;
            let want_type = match gs(c, "method")? {
                "decrypt" => ValueType::Text,
                "decryptJSON" => ValueType::Json,
                other => return Err(format!("unknown method {other:?}")),
            };
            let (prev, ret, cur) = keys_of(get(c, "keys")?)?;
            let keys = Keys { current: &cur, previous: &prev, retired_kids: &ret };
            let ctx = ctx5(get(c, "context")?)?;
            // The check value a wrong context gives (test-vectors.md section 3.1, "table drafts"), where listed.
            if let Some(h) = c.get("check_for_drafts_hex") {
                let p = ok_or_refused(record::parse(gs(c, "stored")?))?;
                eq_hex("check for the drafts table", &ok_or_refused(record::check_for(&cur, &p, &ctx))?, h.as_str().ok_or("not a string")?)?;
            }
            expect_error(record::open(gs(c, "stored")?, &keys, &ctx, want_type), gs(c, "error")?, None)
        });
    }
    // Rules: cases described by construction. Built here where Rust can express them.
    let base = Context { app: "my-notes", user: "user-123", table: "notes", id: "note-1", field: "body" };
    let master: [u8; 32] = std::array::from_fn(|i| i as u8);
    for c in section(v, "rules").unwrap_or(&vec![]) {
        let name = c.get("name").and_then(Value::as_str).unwrap_or("(no name)").to_string();
        let r: Result<Option<R>, String> = (|| {
            only(c, "rule", &["name", "generate", "encrypt", "encryptJSON", "method", "error"])?;
            let want = gs(c, "error")?;
            Ok(match name.as_str() {
                "too long" => {
                    // "gtv1. followed by 699,145 characters of A (total 699,150)", one over the limit.
                    let s = format!("gtv1.{}", "A".repeat(699_145));
                    let keys = Keys { current: &master, previous: &[], retired_kids: &[] };
                    Some(expect_error(record::open(&s, &keys, &base, ValueType::Text), want, None))
                }
                "empty table" => Some(expect_error(record::seal(&master, ValueType::Text, &[0; 32], &Context { table: "", ..base }, b"x"), want, None)),
                "table of 513 bytes" => {
                    let t = "x".repeat(513);
                    Some(expect_error(record::seal(&master, ValueType::Text, &[0; 32], &Context { table: &t, ..base }, b"x"), want, None))
                }
                "plaintext of 524,289 bytes" => Some(expect_error(record::seal(&master, ValueType::Text, &[0; 32], &base, &vec![b'a'; 524_289]), want, None)),
                // The rest are inputs only JavaScript has.
                "lone surrogate in field" | "id 1.5" | "id NaN" | "id 2**53 (not a safe integer)" | "encryptJSON with a bigint inside (exact rule 5)" | "encryptJSON with a cycle (exact rule 5)" | "encryptJSON(undefined)" => None,
                other => return Err(format!("rule {other:?} has no construction in this runner")),
            })
        })();
        match r {
            Ok(Some(res)) => out.push("rule", &name, res.map(|_| Status::Pass)),
            Ok(None) => out.skip("rule", &name, JS_ONLY),
            Err(e) => out.push("rule", &name, Err(e)),
        }
    }
    // The boundary the other way: the longest and shortest legal values are legal (ADR 0003 sections 1, 5).
    let keys = Keys { current: &master, previous: &[], retired_kids: &[] };
    out.run("rule", &serde_json::json!({"name": "control: a 524,288-byte plaintext seals and opens, 699,149 characters"}), |_| {
        let big = vec![b'a'; 524_288];
        let tr = ok_or_refused(record::seal(&master, ValueType::Text, &[7; 32], &base, &big))?;
        if tr.stored.chars().count() != 699_149 {
            return Err(format!("the largest stored value is {} characters, the ADR says 699,149", tr.stored.chars().count()));
        }
        let o = ok_or_refused(record::open(&tr.stored, &keys, &base, ValueType::Text))?;
        if o.plaintext.len() != 524_288 { Err("round trip lost bytes".into()) } else { Ok(()) }
    });
}

// ---- search-v1.json (ADR 0004 section 12)

fn run_search(v: &Value, out: &mut Out) {
    let mut main_key: Option<String> = None;
    for c in section(v, "cases").unwrap_or(&vec![]) {
        out.run("case", c, |_| {
            only(c, "case", &["name", "master_hex", "sk_hex", "context", "value", "expect"])?;
            let cx = get(c, "context")?;
            only(cx, "context", &["app", "user", "table", "field"])?;
            let tr = ok_or_refused(search::search_key(&gh::<32>(c, "master_hex")?, gs(cx, "app")?, gs(cx, "user")?, gs(cx, "table")?, gs(cx, "field")?, gs(c, "value")?))?;
            let e = get(c, "expect")?;
            only(e, "expect", &["msg_hex", "hmac_hex", "search_key", "differs_from_main"])?;
            if let Some(h) = c.get("sk_hex") {
                eq_hex("sk", &tr.sk, h.as_str().ok_or("not a string")?)?;
            }
            if let Some(h) = e.get("msg_hex") {
                eq_hex("msg", &tr.msg, h.as_str().ok_or("not a string")?)?;
            }
            if let Some(h) = e.get("hmac_hex") {
                eq_hex("hmac", &tr.hmac, h.as_str().ok_or("not a string")?)?;
            }
            eq_str("search key", &tr.key, gs(e, "search_key")?)?;
            if tr.key.len() != 27 {
                return Err(format!("a search key is 27 characters, got {}", tr.key.len()));
            }
            match (e.get("differs_from_main"), &main_key) {
                (Some(Value::Bool(true)), Some(m)) if *m == tr.key => return Err("should differ from the main key".into()),
                (Some(_), None) => return Err("differs_from_main before the main case".into()),
                _ => {}
            }
            if main_key.is_none() {
                main_key = Some(tr.key);
            }
            Ok(())
        });
    }
    for c in section(v, "refused").unwrap_or(&vec![]) {
        out.run("refused", c, |_| {
            only(c, "refused case", &["name", "context", "value", "error"])?;
            let cx = get(c, "context")?;
            let master = [0u8; 32];
            expect_error(search::search_key(&master, gs(cx, "app")?, gs(cx, "user")?, gs(cx, "table")?, gs(cx, "field")?, gs(c, "value")?), gs(c, "error")?, None)
        });
    }
    for c in section(v, "rules").unwrap_or(&vec![]) {
        let name = c.get("name").and_then(Value::as_str).unwrap_or("(no name)");
        if name == "lone surrogate in value" {
            out.skip("rule", name, JS_ONLY);
        } else {
            out.fail(name, "rule has no construction in this runner");
        }
    }
}

// ---- recovery-code-v1.json (ADR 0004 section 8)

fn run_recovery(v: &Value, files: &BTreeMap<String, String>, out: &mut Out) {
    for c in section(v, "cases").unwrap_or(&vec![]) {
        out.run("case", c, |_| {
            only(c, "case", &["name", "entropy_hex", "input", "expect"])?;
            let e = get(c, "expect")?;
            only(e, "expect", &["check_hex", "code", "entropy_hex"])?;
            if let Some(h) = c.get("entropy_hex") {
                let ent: [u8; 16] = <[u8; 16]>::try_from(unhex(h.as_str().ok_or("not a string")?)?.as_slice()).map_err(|_| "entropy is 16 bytes")?;
                if let Some(ch) = e.get("check_hex") {
                    eq_hex("check", &recovery::check_of(&ent), ch.as_str().ok_or("not a string")?)?;
                }
                if let Some(code) = e.get("code") {
                    eq_str("code", &recovery::encode(&ent), code.as_str().ok_or("not a string")?)?;
                }
            }
            if let Some(input) = c.get("input") {
                let got = ok_or_refused(recovery::parse_input(input.as_str().ok_or("not a string")?))?;
                eq_hex("entropy", &got, gs(e, "entropy_hex")?)?;
            }
            Ok(())
        });
    }
    for c in section(v, "refused").unwrap_or(&vec![]) {
        out.run("refused", c, |_| {
            only(c, "refused case", &["name", "input", "error", "message_kind", "with_key_file"])?;
            let input = gs(c, "input")?;
            let kind = c.get("message_kind").and_then(Value::as_str);
            let got = match c.get("with_key_file").map(|k| k.as_str().ok_or("not a string")) {
                None => recovery::parse_input(input).map(|_| ()),
                Some(k) => {
                    // A code that reads well but opens no slot of the named key file (`main`).
                    if k? != "main" {
                        return Err("with_key_file other than main".into());
                    }
                    let text = files.get("key-file-v1.json").ok_or("key-file-v1.json is needed for this case")?;
                    let kf: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
                    let main = ga(&kf, "cases")?.iter().find(|c| c["name"] == "main").ok_or("no main key file")?;
                    let caller = get(main, "caller")?;
                    let f = ok_or_refused(keyfile::decode(gs(main, "key_file")?, gs(caller, "app")?, gs(caller, "user")?))?;
                    keyfile::unwrap_slot(&f, &Unlock::RecoveryCode(input)).map(|_| ())
                }
            };
            expect_error(got, gs(c, "error")?, kind)
        });
    }
}

// ---- passphrase-v1.json (ADR 0004 section 7)

fn run_passphrase(v: &Value, opts: &Options, out: &mut Out) {
    for c in section(v, "cases").unwrap_or(&vec![]) {
        out.run("case", c, |_| {
            only(c, "case", &["name", "passphrase", "context", "result", "argon2id_hex_with_salt_22", "note"])?;
            let cx = get(c, "context")?;
            only(cx, "context", &["app", "user"])?;
            if gs(c, "result")? != "accept" {
                return Err("an accepted case must say result accept".into());
            }
            let pw = gs(c, "passphrase")?;
            ok_or_refused(passphrase::check_set(pw, gs(cx, "app")?, gs(cx, "user")?, opts.blocklist.as_ref()))?;
            if let Some(h) = c.get("argon2id_hex_with_salt_22") {
                // Trust's parameter set: 64 MiB, 3 passes, 4 lanes, version 19, a 32-byte tag.
                let params = keyfile::Argon2Params { m: 65_536, t: 3, p: 4, v: 19 };
                let (a, _) = ok_or_refused(keyfile::passphrase_wrap_key(pw, &[0x22; 16], &params))?;
                eq_hex("Argon2id", &a, h.as_str().ok_or("not a string")?)?;
            }
            Ok(())
        });
    }
    for c in section(v, "refused").unwrap_or(&vec![]) {
        let name = c.get("name").and_then(Value::as_str).unwrap_or("(no name)").to_string();
        let r: Result<Option<R>, String> = (|| {
            only(c, "refused case", &["name", "passphrase", "context", "result", "when"])?;
            let cx = get(c, "context")?;
            only(cx, "context", &["app", "user"])?;
            if let Some(w) = c.get("when") {
                if w != "set" {
                    return Err("when other than set".into());
                }
            }
            let got = passphrase::check_set(gs(c, "passphrase")?, gs(cx, "app")?, gs(cx, "user")?, opts.blocklist.as_ref());
            // The blocklist case cannot be judged without the blocklist file.
            if got.is_ok() && opts.blocklist.is_none() && name.contains("blocklist") {
                return Ok(None);
            }
            Ok(Some(expect_error(got, gs(c, "result")?, None)))
        })();
        match r {
            Ok(Some(res)) => out.push("refused", &name, res.map(|_| Status::Pass)),
            Ok(None) => out.skip("refused", &name, "needs the blocklist file (--blocklist FILE); this crate does not bundle it"),
            Err(e) => out.push("refused", &name, Err(e)),
        }
    }
    for c in section(v, "rules").unwrap_or(&vec![]) {
        let name = c.get("name").and_then(Value::as_str).unwrap_or("(no name)");
        match name {
            "lone surrogate" => out.skip("rule", name, JS_ONLY),
            "over 1,024 bytes" => out.push(
                "rule",
                name,
                expect_error(passphrase::check_set(&"a".repeat(1025), "my-notes", "user-123", None), "vault/weak-passphrase", None).map(|_| Status::Pass),
            ),
            other => out.fail(other, "rule has no construction in this runner"),
        }
    }
}

// ---- key-file-v1.json (ADR 0004 sections 4 to 10)

/// The `secrets` of a case as unlock attempts, in a fixed order.
struct Secrets<'a> {
    passphrase: Option<&'a str>,
    recovery_code: Option<&'a str>,
    passkey: Option<(Vec<u8>, Vec<u8>)>,
}

fn secrets_of(s: &Value) -> Result<Secrets<'_>, String> {
    only(s, "secrets", &["passphrase", "recovery_code", "prf_output_hex", "prf_credential_hex"])?;
    let passkey = match (s.get("prf_credential_hex"), s.get("prf_output_hex")) {
        (Some(c), Some(o)) => Some((unhex(c.as_str().ok_or("not a string")?)?, unhex(o.as_str().ok_or("not a string")?)?)),
        (None, None) => None,
        _ => return Err("prf_credential_hex and prf_output_hex go together".into()),
    };
    Ok(Secrets { passphrase: s.get("passphrase").and_then(Value::as_str), recovery_code: s.get("recovery_code").and_then(Value::as_str), passkey })
}

fn decode_case(c: &Value) -> Result<(keyfile::KeyFile, String), String> {
    let text = gs(c, "key_file")?.to_string();
    let caller = get(c, "caller")?;
    only(caller, "caller", &["app", "user"])?;
    let f = ok_or_refused(keyfile::decode(&text, gs(caller, "app")?, gs(caller, "user")?))?;
    if let Some(n) = c.get("length") {
        if n.as_u64() != Some(text.len() as u64) {
            return Err(format!("length: file is {} bytes, vector says {n}", text.len()));
        }
    }
    Ok((f, text))
}

fn run_key_file(v: &Value, out: &mut Out) {
    let cases = section(v, "cases").cloned().unwrap_or_default();
    for c in &cases {
        out.run("case", c, |_| {
            only(c, "case", &["name", "key_file", "length", "caller", "secrets", "expect"])?;
            let (f, text) = decode_case(c)?;
            let sec = secrets_of(get(c, "secrets")?)?;
            let e = get(c, "expect")?;
            only(
                e,
                "expect",
                &["master_hex", "kid_hex", "vault_id_hex", "epoch", "revision", "passkey_wrap_key_hex", "argon2id_hex", "passphrase_wrap_key_hex", "recovery_wrap_key_hex", "ring_key_hex", "previous", "mac_key_hex", "mac_input", "wrap_aad_passphrase_hex", "ring_aad_hex", "reencode_equals_input", "pending_code_key_hex", "pending_code_aad_hex", "on_recovery_code", "both_codes_open", "after_confirm"],
            )?;
            // Every secret the case lists opens the same master key. `pending` lists two recovery codes.
            let mut unlocked = Vec::new();
            if let Some(p) = sec.passphrase {
                unlocked.push(("passphrase", ok_or_refused(keyfile::unlock(&f, &Unlock::Passphrase(p)))?));
            }
            if let Some(r) = sec.recovery_code {
                unlocked.push(("recovery code", ok_or_refused(keyfile::unlock(&f, &Unlock::RecoveryCode(r)))?));
            }
            if let Some((cred, prf)) = &sec.passkey {
                unlocked.push(("passkey", ok_or_refused(keyfile::unlock(&f, &Unlock::Passkey { credential: cred, prf_output: prf }))?));
            }
            if unlocked.is_empty() {
                return Err("the case has no secret".into());
            }
            let first = &unlocked[0].1;
            for (how, u) in &unlocked {
                if u != first {
                    return Err(format!("{how} gave another master key or ring than {}", unlocked[0].0));
                }
            }
            let m = first.master;
            if let Some(h) = e.get("master_hex") {
                eq_hex("master", &m, h.as_str().ok_or("not a string")?)?;
            }
            if let Some(h) = e.get("kid_hex") {
                eq_hex("kid", &f.kid, h.as_str().ok_or("not a string")?)?;
            }
            if let Some(h) = e.get("vault_id_hex") {
                eq_hex("vault_id", &f.vault_id, h.as_str().ok_or("not a string")?)?;
            }
            if let Some(h) = e.get("epoch") {
                eq_str("epoch", &f.epoch.to_string(), h.as_str().ok_or("not a string")?)?;
            }
            if let Some(h) = e.get("revision") {
                eq_str("revision", &f.revision.to_string(), h.as_str().ok_or("not a string")?)?;
            }
            // The keys between the secrets and `M`.
            if let (Some(h), Some((_, prf))) = (e.get("passkey_wrap_key_hex"), &sec.passkey) {
                eq_hex("passkey wrap key", &keyfile::passkey_wrap_key(prf), h.as_str().ok_or("not a string")?)?;
            }
            if e.get("argon2id_hex").is_some() || e.get("passphrase_wrap_key_hex").is_some() || e.get("wrap_aad_passphrase_hex").is_some() {
                let slot = f.slots.iter().find(|s| matches!(s.kind, SlotKind::Passphrase { .. })).ok_or("no passphrase slot")?;
                let SlotKind::Passphrase { salt, argon2 } = &slot.kind else { unreachable!() };
                let (a, wk) = ok_or_refused(keyfile::passphrase_wrap_key(sec.passphrase.ok_or("no passphrase in the case")?, salt, argon2))?;
                if let Some(h) = e.get("argon2id_hex") {
                    eq_hex("Argon2id", &a, h.as_str().ok_or("not a string")?)?;
                }
                if let Some(h) = e.get("passphrase_wrap_key_hex") {
                    eq_hex("passphrase wrap key", &wk, h.as_str().ok_or("not a string")?)?;
                }
                if let Some(h) = e.get("wrap_aad_passphrase_hex") {
                    eq_hex("passphrase slot aad", &keyfile::wrap_aad(&f, 0x02, &slot.id), h.as_str().ok_or("not a string")?)?;
                }
            }
            if let Some(h) = e.get("recovery_wrap_key_hex") {
                let code = sec.recovery_code.ok_or("no recovery code in the case")?;
                let ent = ok_or_refused(recovery::parse_input(code))?;
                let slot = f.slots.iter().find(|s| matches!(&s.kind, SlotKind::Recovery { pending: None, .. })).ok_or("no confirmed recovery slot")?;
                let SlotKind::Recovery { salt, .. } = &slot.kind else { unreachable!() };
                eq_hex("recovery wrap key", &recovery::wrap_key(&ent, salt), h.as_str().ok_or("not a string")?)?;
            }
            if let Some(h) = e.get("ring_key_hex") {
                eq_hex("ring key", &keyfile::ring_key(&m), h.as_str().ok_or("not a string")?)?;
            }
            if let Some(h) = e.get("mac_key_hex") {
                eq_hex("MAC key", &keyfile::mac_key(&m), h.as_str().ok_or("not a string")?)?;
            }
            if let Some(h) = e.get("mac_input") {
                eq_str("MAC input", std::str::from_utf8(&f.mac_input).map_err(|e| e.to_string())?, h.as_str().ok_or("not a string")?)?;
            }
            if let Some(b) = e.get("reencode_equals_input") {
                let same = f.canonical == text.as_bytes();
                if Some(same) != b.as_bool() {
                    return Err(format!("re-encoding equals the input: got {same}, vector says {b}"));
                }
            }
            if let Some(prev) = e.get("previous") {
                let list = prev.as_array().ok_or("previous is not a list")?;
                if list.len() != first.previous.len() {
                    return Err(format!("{} previous keys, vector says {}", first.previous.len(), list.len()));
                }
                for (p, (kid, key)) in list.iter().zip(&first.previous) {
                    only(p, "previous", &["kid_hex", "master_hex"])?;
                    eq_hex("previous kid", kid, gs(p, "kid_hex")?)?;
                    eq_hex("previous master", key, gs(p, "master_hex")?)?;
                }
                if let Some(first_prev) = f.previous.first() {
                    if let Some(h) = e.get("ring_aad_hex") {
                        eq_hex("ring aad", &keyfile::ring_aad(&f, &first_prev.kid), h.as_str().ok_or("not a string")?)?;
                    }
                }
            } else if e.get("ring_aad_hex").is_some() {
                return Err("ring_aad_hex without previous".into());
            }
            // The pending recovery slot (review F6).
            if let Some(h) = e.get("pending_code_key_hex") {
                eq_hex("pending-code key", &keyfile::pending_key(&m), h.as_str().ok_or("not a string")?)?;
            }
            if let Some(h) = e.get("pending_code_aad_hex") {
                let slot = f.slots.iter().find(|s| matches!(&s.kind, SlotKind::Recovery { pending: Some(_), .. })).ok_or("no pending slot")?;
                eq_hex("pending-code aad", &keyfile::pending_aad(&f, &slot.id), h.as_str().ok_or("not a string")?)?;
            }
            if let Some(h) = e.get("on_recovery_code") {
                only(h, "on_recovery_code", &["code", "replacesPrevious", "reason"])?;
                let shown = ok_or_refused(keyfile::pending_code(&f, &m))?.ok_or("no pending code to show")?;
                eq_str("pending code", &shown, gs(h, "code")?)?;
                // `replacesPrevious` is true when a confirmed code in the file stops working once this is confirmed.
                let confirmed = f.slots.iter().any(|s| matches!(&s.kind, SlotKind::Recovery { pending: None, .. }));
                if h["replacesPrevious"].as_bool() != Some(confirmed) {
                    return Err("replacesPrevious does not match the presence of a confirmed recovery slot".into());
                }
                // `reason` is the SDK's flow (which call showed the code); the file does not carry it.
            }
            if let Some(b) = e.get("both_codes_open") {
                for code in b.as_array().ok_or("not a list")? {
                    let u = ok_or_refused(keyfile::unlock(&f, &Unlock::RecoveryCode(code.as_str().ok_or("not a string")?)))?;
                    if u.master != m {
                        return Err("a recovery code opened another master key".into());
                    }
                }
            }
            // `after_confirm` is prose about the SDK's save; nothing in a file to compare.
            Ok(())
        });
    }
    for c in section(v, "refused").unwrap_or(&vec![]) {
        out.run("refused", c, |_| {
            only(c, "refused case", &["name", "key_file", "caller", "secrets", "error", "when", "also"])?;
            let text = gs(c, "key_file")?;
            let caller = get(c, "caller")?;
            only(caller, "caller", &["app", "user"])?;
            let (app, user) = (gs(caller, "app")?, gs(caller, "user")?);
            let sec = secrets_of(get(c, "secrets")?)?;
            let want = gs(c, "error")?;
            let decoded = keyfile::decode(text, app, user);
            let stage = gs(c, "when")?;
            if stage == "decode" {
                return expect_error(decoded, want, None);
            }
            let f = ok_or_refused(decoded).map_err(|e| format!("should have decoded (stage {stage}), but {e}"))?;
            let pass = sec.passphrase.ok_or("no passphrase to try")?;
            let step1 = keyfile::unwrap_slot(&f, &Unlock::Passphrase(pass));
            match stage {
                "unlock" => {
                    expect_error(step1, want, None)?;
                    if let Some(a) = c.get("also") {
                        only(a, "also", &["recovery_code"])?;
                        // Such as "vault/bad-recovery-code (other-vault message)".
                        let spec = gs(a, "recovery_code")?;
                        let (code, kind) = match spec.split_once(" (") {
                            Some((c, k)) => (c, Some(k.trim_end_matches(')').trim_end_matches(" message"))),
                            None => (spec, None),
                        };
                        let code_text = sec.recovery_code.ok_or("also names a recovery code the case lacks")?;
                        expect_error(keyfile::unwrap_slot(&f, &Unlock::RecoveryCode(code_text)), code, kind)?;
                    }
                    Ok(())
                }
                "after-unlock" => {
                    let m = ok_or_refused(step1).map_err(|e| format!("the slot should open before the {stage} check, but {e}"))?;
                    expect_error(keyfile::finish_unlock(&f, m), want, None)
                }
                other => Err(format!("unknown stage {other:?}")),
            }
        });
    }
    // Rules built here: a file over the size limit, 33 previous keys, 257 retired key ids, each with a control
    // that the same file with one fewer is accepted (so the refusal is the count and nothing else).
    let main = cases.iter().find(|c| c["name"] == "main");
    for c in section(v, "rules").unwrap_or(&vec![]) {
        let name = c.get("name").and_then(Value::as_str).unwrap_or("(no name)").to_string();
        let r = (|| -> R {
            only(c, "rule", &["name", "error", "when"])?;
            let main = main.ok_or("no main case to build the rule from")?;
            let text = gs(main, "key_file")?;
            let caller = get(main, "caller")?;
            let (app, user) = (gs(caller, "app")?, gs(caller, "user")?);
            let want = gs(c, "error")?;
            use base64::Engine;
            let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
            let with = |field: &str, items: Vec<Value>| -> Result<String, String> {
                let mut j: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
                j[field] = Value::Array(items);
                Ok(j.to_string())
            };
            let prevs = |n: usize| -> Vec<Value> {
                (0..n).map(|i| serde_json::json!({"kid": b64(&[(i + 1) as u8; 16]), "nonce": b64(&[9u8; 12]), "wrapped": b64(&[7u8; 48])})).collect()
            };
            let rets = |n: usize| -> Vec<Value> { (0..n).map(|i| Value::String(b64(&[(i / 256 + 1) as u8, (i % 256) as u8, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3]))).collect() };
            match name.as_str() {
                "a file over 65,536 bytes" => {
                    // Valid JSON, padded with whitespace: only the size is wrong.
                    let at_limit = format!("{text}{}", " ".repeat(65_536 - text.len()));
                    ok_or_refused(keyfile::decode(&at_limit, app, user)).map_err(|e| format!("control (exactly 65,536 bytes): {e}"))?;
                    expect_error(keyfile::decode(&format!("{at_limit} "), app, user), want, None)
                }
                "previous holds 33 entries" => {
                    ok_or_refused(keyfile::decode(&with("previous", prevs(32))?, app, user)).map_err(|e| format!("control (32 entries): {e}"))?;
                    expect_error(keyfile::decode(&with("previous", prevs(33))?, app, user), want, None)
                }
                "retired holds 257 entries" => {
                    ok_or_refused(keyfile::decode(&with("retired", rets(256))?, app, user)).map_err(|e| format!("control (256 entries): {e}"))?;
                    expect_error(keyfile::decode(&with("retired", rets(257))?, app, user), want, None)
                }
                other => Err(format!("rule {other:?} has no construction in this runner")),
            }
        })();
        out.push("rule", &name, r.map(|_| Status::Pass));
    }
    // Device notes (ADR 0004 section 9): the acceptance rule alone.
    for n in section(v, "device_notes").unwrap_or(&vec![]) {
        out.run("device-note", n, |_| {
            only(n, "device note", &["name", "note", "key_file", "result", "note_after"])?;
            let which = gs(n, "key_file")?;
            let case = cases.iter().find(|c| c["name"].as_str().is_some_and(|x| x == which || x.starts_with(&format!("{which}:")))).ok_or_else(|| format!("key_file {which:?} names no case"))?;
            let (f, _) = decode_case(case)?;
            let note_in = match get(n, "note")? {
                Value::Null => None,
                j => Some(note_from(j, &f.app, &f.user)?),
            };
            let got = note::check(note_in.as_ref(), &f);
            match gs(n, "result")? {
                "accept" => {
                    let after = ok_or_refused(got)?;
                    if let Some(want) = n.get("note_after") {
                        let want = note_from(want, &f.app, &f.user)?;
                        if after != want {
                            return Err(format!("note after: got {after:?}, vector says {want:?}"));
                        }
                    }
                    Ok(())
                }
                code => expect_error(got, code, None),
            }
        });
    }
}

/// A device note from the vectors' JSON (counters are decimal strings; key ids are hex). Also checks the
/// note's key is `lp(app) || lp(user)`.
fn note_from(j: &Value, app: &str, user: &str) -> Result<DeviceNote, String> {
    only(j, "note", &["key_hex", "lineages"])?;
    eq_hex("note key", &note::note_key(app, user), gs(j, "key_hex")?)?;
    let mut lineages = BTreeMap::new();
    for (id, s) in get(j, "lineages")?.as_object().ok_or("lineages is not an object")? {
        only(s, "lineage state", &["epoch", "revision", "kid_hex", "superseded_hex", "retired_hex"])?;
        let id: [u8; 16] = <[u8; 16]>::try_from(unhex(id)?.as_slice()).map_err(|_| "a lineage id is 16 bytes")?;
        let num = |k: &str| gs(s, k)?.parse::<u64>().map_err(|e| format!("{k}: {e}"));
        lineages.insert(id, LineageState { epoch: num("epoch")?, revision: num("revision")?, kid: gh::<16>(s, "kid_hex")?, superseded: hex_list::<16>(s, "superseded_hex")?, retired: hex_list::<16>(s, "retired_hex")? });
    }
    Ok(DeviceNote { lineages })
}

/// Runs every case of every file. `files` maps a file name (`record-v1.json`) to its text. A missing file,
/// an unknown file or a file with no cases is a failure.
pub fn run_all(files: &BTreeMap<String, String>, opts: &Options) -> Vec<CaseResult> {
    let mut all = Vec::new();
    for name in files.keys() {
        if !FILES.contains(&name.as_str()) {
            all.push(CaseResult { file: name.clone(), section: "file", name: "unknown vector file".into(), status: Status::Fail("this runner does not know this file; it was not run".into()) });
        }
    }
    for name in FILES {
        let mut out = Out { file: name, results: Vec::new() };
        match files.get(name) {
            None => out.fail("file", "missing"),
            Some(text) => match serde_json::from_str::<Value>(text) {
                Err(e) => out.fail("file", &format!("not JSON: {e}")),
                Ok(v) => {
                    if v["format"] != "geometer.trust.test-vectors" {
                        out.fail("file", "format is not geometer.trust.test-vectors");
                    }
                    match name {
                        "record-v1.json" => run_record(&v, &mut out),
                        "search-v1.json" => run_search(&v, &mut out),
                        "recovery-code-v1.json" => run_recovery(&v, files, &mut out),
                        "passphrase-v1.json" => run_passphrase(&v, opts, &mut out),
                        _ => run_key_file(&v, &mut out),
                    }
                    if out.results.is_empty() {
                        out.fail("file", "no cases were run");
                    }
                }
            },
        }
        all.extend(out.results);
    }
    all
}

/// Counts per file and section, passes and not-run cases apart from failures, for the report the command
/// prints and the test asserts.
pub fn tally(results: &[CaseResult]) -> BTreeMap<(String, &'static str), (usize, usize, usize)> {
    let mut m: BTreeMap<(String, &'static str), (usize, usize, usize)> = BTreeMap::new();
    for r in results {
        let e = m.entry((r.file.clone(), r.section)).or_default();
        match r.status {
            Status::Pass => e.0 += 1,
            Status::Fail(_) => e.1 += 1,
            Status::NotRun(_) => e.2 += 1,
        }
    }
    m
}
