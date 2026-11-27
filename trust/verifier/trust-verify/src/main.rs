//! `trust-verify`: re-check Sealed AI hardware evidence on your own machine.
//!
//! ```text
//! trust-verify evidence --provider tinfoil|geometer --evidence FILE --certs DIR
//!     [--expected-measurement HEX] [--bundle FILE --expected-repo OWNER/NAME]
//!     [--tls-key-sha256 HEX] [--hpke-keys FILE] [--now UNIX_SECONDS] [--json]
//!     [--crl FILE] [--min-tcb PRODUCT:bl=N,tee=N,snp=N,ucode=N[,fmc=N]] [--require-vmpl N]
//!     [--forbid-smt] [--require-single-socket] [--floors-preset amd-sb-3019-microcode]
//! trust-verify evidence --provider phala|near-ai --evidence FILE --collateral FILE
//!     [--target gateway|model] [--model-index N] [--nonce HEX] [--expected-mrtd HEX]
//!     [--expected-rtmr0 HEX ... --expected-rtmr3 HEX] [--accept-tcb-status STATUS]... [--now UNIX_SECONDS] [--json]
//! ```
//! `DIR` holds `cert_chain.pem` (AMD KDS cert_chain) and `vcek.der` or `vcek.pem`.
//! `--crl` is AMD's revocation list for the chip's product line (KDS `.../crl`, DER).
//! `--collateral` is Intel's collateral for the quote's FMSPC as dcap-qvl `QuoteCollateralV3` JSON.
//!
//! trust-verify receipts FILE [--at MS|receipt] [--expect-device-key key:HEX] [--openings] [--plaintext-dir DIR] [--plaintext-json FILE] [--json]
//! trust-verify unpack FILE --out DIR        (writes pack.json and anchor.json for the public geo-verify)
//! trust-verify vault-vectors DIR [--blocklist FILE]   (the Rust reader against the shared Vault vectors)
//!
//! Exit codes (same as geo-verify): 0 verified, 1 invalid, 3 unverifiable
//! (an input is missing, so nothing is claimed), 64 usage or unreadable input.
//! The command reads files and the clock; the decision is made by
//! `trust-verify-core`, which does neither.

use std::path::{Path, PathBuf};
use std::process::exit;
use trust_verify_core::result::{Outcome, Verdict, VerifyResult};
use trust_verify_core::policy::{Floors, ProductFloor};
use trust_verify_core::{Extras, Inputs, Provider, pem, receipts, tdx, verify_with};

const USAGE: &str = "usage: trust-verify evidence --provider tinfoil|geometer --evidence FILE --certs DIR \\
       [--expected-measurement HEX] [--bundle FILE --expected-repo OWNER/NAME] \
       [--tls-key-sha256 HEX] [--hpke-keys FILE] [--now UNIX_SECONDS] [--json] \
       [--crl FILE] [--min-tcb PRODUCT:bl=N,tee=N,snp=N,ucode=N[,fmc=N]] [--require-vmpl N] \
       [--forbid-smt] [--require-single-socket] [--floors-preset amd-sb-3019-microcode]
  give --expected-measurement, or the Sigstore --bundle with --expected-repo, or both.
  DIR holds cert_chain.pem (from AMD KDS) and vcek.der or vcek.pem.
  --crl is AMD's revocation list (https://kdsintf.amd.com/vcek/v1/<Milan|Genoa|Turin>/crl, DER). Floors are off unless you give them.

usage: trust-verify evidence --provider phala|near-ai --evidence FILE --collateral FILE \
       [--target gateway|model] [--model-index N] [--nonce HEX] [--expected-mrtd HEX] \
       [--expected-rtmr0 HEX] [--expected-rtmr1 HEX] [--expected-rtmr2 HEX] [--expected-rtmr3 HEX] \
       [--accept-tcb-status STATUS]... [--now UNIX_SECONDS] [--json]
  Intel TDX evidence. --collateral is Intel PCS collateral for the quote's FMSPC as dcap-qvl QuoteCollateralV3 JSON.
  --target picks the NEAR AI quote (default: the first model server). --nonce is the 64-hex-character value you sent.
  exit codes: 0 verified, 1 invalid, 3 unverifiable, 64 usage

usage: trust-verify receipts FILE [--at MS|receipt] [--expect-device-key key:HEX] [--json]
       [--openings] [--plaintext-dir DIR] [--plaintext-json FILE]
  checks a receipt file exported by @geometer/trust: the pack against its anchor (with the public
  geo-verify code), every receipt's words and rules, and the hardware evidence the file carries.
  --at MS checks the evidence at that time (milliseconds since 1970) instead of each receipt's own time.
  --openings compares the text you hold with the salted fingerprints in the receipts (the file must have been
  exported with the salts). Give the text as files named <receipt id>.request and <receipt id>.response in
  --plaintext-dir DIR, or as a JSON object {\"<receipt id>.request\": \"text\", ...} in --plaintext-json FILE
  (use {\"base64\": \"...\"} for bytes that are not text). Each fingerprint is reported match, mismatch,
  not supplied or no salt; the text is never printed. A mismatch makes the verdict invalid (exit 1).
usage: trust-verify unpack FILE --out DIR
  writes DIR/pack.json and DIR/anchor.json, which the public geo-verify reads:
  geo-verify DIR/pack.json --anchor DIR/anchor.json

usage: trust-verify vault-vectors DIR [--blocklist FILE]
  runs every case of the shared Vault vectors (DIR is vectors/vault) through the Rust reader of the gtv1
  record, the key file, search keys and the device-note rule, and prints PASS, FAIL or NOT RUN for each.
  --blocklist FILE is the blocklist as text, one entry a line (made by `node scripts/gen-blocklist.mjs --text FILE`), for the one passphrase case
  that needs it (it is not bundled). exit codes: 0 every case that can run agrees, 1 a case disagrees, 64 usage";

/// Prints a usage problem and exits 64.
fn usage(msg: &str) -> ! {
    if !msg.is_empty() {
        eprintln!("trust-verify: {msg}");
    }
    eprintln!("{USAGE}");
    exit(64);
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| usage(&format!("cannot read {}: {e}", path.display())))
}

fn hex_arg(name: &str, v: &str) -> Vec<u8> {
    hex::decode(v).unwrap_or_else(|_| usage(&format!("{name} is not valid hex")))
}

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("evidence") => {}
        Some("receipts") => return receipts_command(args),
        Some("unpack") => return unpack_command(args),
        Some("vault-vectors") => return vault_vectors_command(args),
        Some("-h") | Some("--help") | None => usage(""),
        Some(other) => usage(&format!("unknown command {other}")),
    }
    evidence_command(args)
}

/// The options of `evidence`, read once so both chips share the parsing.
#[derive(Default)]
struct Opts {
    values: Vec<(String, String)>,
    flags: Vec<String>,
}

impl Opts {
    const FLAGS: [&'static str; 3] = ["--json", "--forbid-smt", "--require-single-socket"];
    fn parse(mut args: impl Iterator<Item = String>) -> Opts {
        let mut o = Opts::default();
        while let Some(a) = args.next() {
            if a == "-h" || a == "--help" {
                usage("");
            } else if Opts::FLAGS.contains(&a.as_str()) {
                o.flags.push(a);
            } else if a.starts_with("--") {
                let v = args.next().unwrap_or_else(|| usage(&format!("{a} needs a value")));
                o.values.push((a, v));
            } else {
                usage(&format!("unknown option {a}"));
            }
        }
        o
    }
    /// The last value given for `name` (a later flag overrides an earlier one).
    fn get(&self, name: &str) -> Option<&str> {
        self.values.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    fn all(&self, name: &str) -> Vec<&str> {
        self.values.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str()).collect()
    }
    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
    /// Refuses an option that does not belong to this chip, so a typo never silently drops a check.
    fn only(&self, allowed: &[&str]) {
        for (k, _) in &self.values {
            if !allowed.contains(&k.as_str()) {
                usage(&format!("option {k} does not apply to this provider"));
            }
        }
        for f in &self.flags {
            if !allowed.contains(&f.as_str()) {
                usage(&format!("option {f} does not apply to this provider"));
            }
        }
    }
}

const AMD_OPTS: [&str; 16] = [
    "--provider", "--evidence", "--now", "--json", "--certs", "--expected-measurement", "--bundle", "--expected-repo", "--tls-key-sha256", "--hpke-keys",
    "--crl", "--min-tcb", "--require-vmpl", "--floors-preset", "--forbid-smt", "--require-single-socket",
];
const TDX_OPTS: [&str; 13] = [
    "--provider", "--evidence", "--now", "--json", "--collateral", "--target", "--model-index", "--nonce", "--expected-mrtd", "--expected-rtmr0",
    "--expected-rtmr1", "--expected-rtmr2", "--accept-tcb-status",
];

/// The clock is read here, never in the core. `--now` makes a run repeatable.
fn now_unix(o: &Opts) -> i64 {
    match o.get("--now") {
        Some(n) => n.parse::<i64>().unwrap_or_else(|_| usage("--now must be unix seconds")),
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or_else(|_| usage("the system clock is before 1970; give --now")),
    }
}

fn finish(result: VerifyResult, json: bool) -> ! {
    if json {
        println!("{}", result.to_json());
    } else {
        print_human(&result);
    }
    exit(match result.verdict {
        Verdict::Verified => 0,
        Verdict::Invalid => 1,
        Verdict::Unverifiable => 3,
    });
}

/// `--min-tcb Genoa:bl=10,tee=0,snp=27,ucode=88` (fmc= for Turin). Every part is optional.
fn parse_min_tcb(spec: &str) -> ProductFloor {
    let (product, parts) = spec.split_once(':').unwrap_or_else(|| usage("--min-tcb is PRODUCT:bl=N,tee=N,snp=N,ucode=N"));
    if !["Milan", "Genoa", "Turin"].contains(&product) {
        usage("--min-tcb product must be Milan, Genoa or Turin");
    }
    let mut f = ProductFloor { product: product.to_string(), ..Default::default() };
    for part in parts.split(',').filter(|p| !p.is_empty()) {
        let (k, v) = part.split_once('=').unwrap_or_else(|| usage("--min-tcb parts look like bl=10"));
        let n: u8 = v.parse().unwrap_or_else(|_| usage("--min-tcb values are numbers 0 to 255"));
        match k {
            "fmc" => f.fmc = Some(n),
            "bl" | "boot-loader" => f.boot_loader = Some(n),
            "tee" => f.tee = Some(n),
            "snp" => f.snp = Some(n),
            "ucode" | "microcode" => f.microcode = Some(n),
            _ => usage("--min-tcb parts are fmc, bl, tee, snp, ucode"),
        }
    }
    f
}

fn evidence_command(args: impl Iterator<Item = String>) -> ! {
    let o = Opts::parse(args);
    let provider = o.get("--provider").unwrap_or_else(|| usage("--provider is required"));
    let evidence = read(Path::new(o.get("--evidence").unwrap_or_else(|| usage("--evidence is required"))));
    let json = o.flag("--json");
    if let Some(p) = tdx::TdxProvider::parse(provider) {
        o.only(&TDX_OPTS);
        let hex_opt = |name: &str| o.get(name).map(|v| hex_arg(name, v));
        let target = match (o.get("--target"), o.get("--model-index")) {
            (None, None) => tdx::Target::Default,
            (Some("gateway"), None) => tdx::Target::Gateway,
            (None | Some("model"), Some(n)) => tdx::Target::Model(n.parse().unwrap_or_else(|_| usage("--model-index must be a number"))),
            (Some("model"), None) => tdx::Target::Default,
            _ => usage("--target is gateway or model (--model-index goes with model)"),
        };
        let inputs = tdx::TdxInputs {
            provider: p,
            evidence,
            target,
            collateral: o.get("--collateral").map(|f| read(Path::new(f))),
            now_unix: Some(now_unix(&o)),
            nonce: o.get("--nonce").map(str::to_string),
            expected: tdx::Expected {
                mrtd: hex_opt("--expected-mrtd"),
                rtmr: [hex_opt("--expected-rtmr0"), hex_opt("--expected-rtmr1"), hex_opt("--expected-rtmr2"), hex_opt("--expected-rtmr3")],
            },
            accept_tcb_status: o.all("--accept-tcb-status").into_iter().map(str::to_string).collect(),
        };
        finish(tdx::verify(&inputs), json);
    }
    let provider = Provider::parse(provider).unwrap_or_else(|| usage(&format!("unknown provider {provider}; use tinfoil, geometer, phala or near-ai")));
    o.only(&AMD_OPTS);
    let certs = o.get("--certs").map(PathBuf::from).unwrap_or_else(|| usage("--certs is required"));

    // A missing certificate file is not a usage error: it means nothing can be
    // claimed (exit 3). An unreadable-but-present one is reported by the core.
    let mut cert_chain = None;
    let mut vcek = None;
    if let Ok(b) = std::fs::read(certs.join("cert_chain.pem")) {
        let text = String::from_utf8(b).unwrap_or_else(|_| usage("cert_chain.pem is not text"));
        cert_chain = Some(pem::certificates(&text).unwrap_or_else(|e| usage(&format!("cert_chain.pem: {e}"))));
    }
    let vcek_bytes = std::fs::read(certs.join("vcek.der")).or_else(|_| std::fs::read(certs.join("vcek.pem")));
    if let Ok(b) = vcek_bytes {
        vcek = Some(pem::der_or_pem(&b).unwrap_or_else(|e| usage(&format!("VCEK file: {e}"))));
    }

    let inputs = Inputs {
        provider,
        evidence,
        cert_chain,
        vcek,
        expected_measurement: o.get("--expected-measurement").map(|e| hex_arg("--expected-measurement", e)),
        bundle: o.get("--bundle").map(|p| read(Path::new(p))),
        expected_repo: o.get("--expected-repo").map(str::to_string),
        tls_key_sha256: o.get("--tls-key-sha256").map(|t| hex_arg("--tls-key-sha256", t)),
        hpke_keys: o.get("--hpke-keys").map(|p| read(Path::new(p))),
        now_unix: Some(now_unix(&o)),
    };
    let mut floors = match o.get("--floors-preset") {
        None => Floors::default(),
        Some("amd-sb-3019-microcode") => Floors::amd_sb_3019_microcode(),
        Some(other) => usage(&format!("unknown floors preset {other}")),
    };
    for spec in o.all("--min-tcb") {
        let f = parse_min_tcb(spec);
        floors.min_tcb.retain(|e| e.product != f.product);
        floors.min_tcb.push(f);
    }
    if let Some(v) = o.get("--require-vmpl") {
        floors.require_vmpl = Some(v.parse().unwrap_or_else(|_| usage("--require-vmpl is a number")));
    }
    floors.forbid_smt = o.flag("--forbid-smt");
    floors.require_single_socket = o.flag("--require-single-socket");
    let extras = Extras { crl: o.get("--crl").map(|p| read(Path::new(p))), floors };
    finish(verify_with(&inputs, &extras), json);
}

/// One line per check, then the verdict, then what was NOT checked.
fn print_human(r: &VerifyResult) {
    for c in &r.checks {
        let mark = match c.result {
            Outcome::Pass => "PASS      ",
            Outcome::Fail => "FAIL      ",
            Outcome::NotChecked => "NOT CHECKED",
        };
        println!("{mark} {:<22} {}", c.name, c.detail);
    }
    println!();
    match r.verdict {
        Verdict::Verified => {
            println!("VERIFIED: this server runs the code you expected, on genuine AMD hardware.");
            println!("  measurement      {}", r.measurement.as_deref().unwrap_or(""));
            println!("  hpke public key  {}", r.hpke_public_key.as_deref().unwrap_or(""));
            println!("  tls key sha256   {}", r.tls_key_sha256.as_deref().unwrap_or(""));
        }
        Verdict::Invalid => println!("INVALID: the evidence failed a check. Do not send private data to this server."),
        Verdict::Unverifiable => println!("UNVERIFIABLE: an input was missing, so nothing is claimed about this server."),
    }
    println!("\nNot checked:");
    for n in &r.not_checked {
        println!("  - {n}");
    }
}

/// `trust-verify receipts FILE ...`: reads the file, calls the core, prints, exits.
fn receipts_command(mut args: impl Iterator<Item = String>) {
    let (mut file, mut at, mut expect, mut json) = (None, None, None, false);
    let (mut openings, mut plain_dir, mut plain_json) = (false, None, None);
    while let Some(a) = args.next() {
        let mut val = |what: &str| args.next().unwrap_or_else(|| usage(&format!("{what} needs a value")));
        match a.as_str() {
            "--openings" => openings = true,
            "--plaintext-dir" => plain_dir = Some(PathBuf::from(val("--plaintext-dir"))),
            "--plaintext-json" => plain_json = Some(PathBuf::from(val("--plaintext-json"))),
            "--at" => at = Some(val("--at")),
            "--expect-device-key" => expect = Some(val("--expect-device-key")),
            "--json" => json = true,
            "-h" | "--help" => usage(""),
            other if other.starts_with("--") => usage(&format!("unknown option {other}")),
            other => {
                if file.replace(PathBuf::from(other)).is_some() {
                    usage("give one receipt file");
                }
            }
        }
    }
    let bytes = read(&file.unwrap_or_else(|| usage("a receipt file is required")));
    // "receipt" (the default) means: judge each receipt's evidence at that receipt's own time.
    let at_ms = match at.as_deref() {
        None | Some("receipt") => None,
        Some(n) => Some(n.parse::<u64>().unwrap_or_else(|_| usage("--at must be milliseconds since 1970, or `receipt`"))),
    };
    // Giving text implies --openings. The text is read into memory and only ever hashed.
    let openings = (openings || plain_dir.is_some() || plain_json.is_some()).then(|| {
        let mut supplied = std::collections::BTreeMap::new();
        if let Some(dir) = &plain_dir {
            let entries = std::fs::read_dir(dir).unwrap_or_else(|e| usage(&format!("cannot read {}: {e}", dir.display())));
            for entry in entries.flatten() {
                if entry.path().is_file() {
                    supplied.insert(entry.file_name().to_string_lossy().into_owned(), read(&entry.path()));
                }
            }
        }
        if let Some(file) = &plain_json {
            let value: serde_json::Value = serde_json::from_slice(&read(file)).unwrap_or_else(|e| usage(&format!("{} is not valid JSON: {e}", file.display())));
            supplied.extend(receipts::plaintext_from_json(&value).unwrap_or_else(|e| usage(&e)));
        }
        supplied
    });
    let result = receipts::check(&bytes, &receipts::Options { at_ms, expect_device_key: expect, openings });
    if json {
        println!("{}", result.to_json());
    } else {
        print_receipts(&result);
    }
    exit(match result.verdict {
        Verdict::Verified => 0,
        Verdict::Invalid => 1,
        Verdict::Unverifiable => 3,
    });
}

/// `trust-verify unpack FILE --out DIR`: writes the two files the public geo-verify reads.
fn unpack_command(mut args: impl Iterator<Item = String>) {
    let (mut file, mut out) = (None, None);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--out" => out = Some(PathBuf::from(args.next().unwrap_or_else(|| usage("--out needs a value")))),
            "-h" | "--help" => usage(""),
            other if other.starts_with("--") => usage(&format!("unknown option {other}")),
            other => {
                if file.replace(PathBuf::from(other)).is_some() {
                    usage("give one receipt file");
                }
            }
        }
    }
    let bytes = read(&file.unwrap_or_else(|| usage("a receipt file is required")));
    let out = out.unwrap_or_else(|| usage("--out DIR is required"));
    let (pack, anchor) = receipts::unpack(&bytes).unwrap_or_else(|e| usage(&format!("cannot unpack: {e}")));
    std::fs::create_dir_all(&out).unwrap_or_else(|e| usage(&format!("cannot create {}: {e}", out.display())));
    for (name, data) in [("pack.json", pack), ("anchor.json", anchor)] {
        std::fs::write(out.join(name), data).unwrap_or_else(|e| usage(&format!("cannot write {name}: {e}")));
    }
    println!("wrote {0}/pack.json and {0}/anchor.json\ncheck them with: geo-verify {0}/pack.json --anchor {0}/anchor.json", out.display());
}

/// `trust-verify vault-vectors DIR`: the Deferred D64 check. Reads every `*.json` file in DIR and hands the
/// text to the core's runner (the core reads no files); a case that disagrees with the vectors makes the
/// exit code 1.
fn vault_vectors_command(mut args: impl Iterator<Item = String>) {
    use trust_verify_core::vault::vectors::{Options, Status, run_all, tally};
    let (mut dir, mut blocklist) = (None, None);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--blocklist" => blocklist = Some(PathBuf::from(args.next().unwrap_or_else(|| usage("--blocklist needs a value")))),
            "-h" | "--help" => usage(""),
            other if other.starts_with("--") => usage(&format!("unknown option {other}")),
            other => {
                if dir.replace(PathBuf::from(other)).is_some() {
                    usage("give one directory");
                }
            }
        }
    }
    let dir = dir.unwrap_or_else(|| usage("a vectors directory is required (vectors/vault)"));
    let mut files = std::collections::BTreeMap::new();
    let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| usage(&format!("cannot read {}: {e}", dir.display())));
    for e in entries {
        let path = e.unwrap_or_else(|e| usage(&format!("cannot read {}: {e}", dir.display()))).path();
        if path.extension().is_some_and(|x| x == "json") {
            let text = String::from_utf8(read(&path)).unwrap_or_else(|_| usage(&format!("{} is not text", path.display())));
            files.insert(path.file_name().unwrap().to_string_lossy().into_owned(), text);
        }
    }
    let opts = Options {
        blocklist: blocklist.map(|p| {
            let text = String::from_utf8(read(&p)).unwrap_or_else(|_| usage("the blocklist is not text"));
            trust_verify_core::vault::passphrase::parse_blocklist(&text)
        }),
    };
    let results = run_all(&files, &opts);
    for r in &results {
        match &r.status {
            Status::Pass => println!("PASS     {} [{}] {}", r.file, r.section, r.name),
            Status::Fail(why) => println!("FAIL     {} [{}] {}\n           {why}", r.file, r.section, r.name),
            Status::NotRun(why) => println!("NOT RUN  {} [{}] {}\n           {why}", r.file, r.section, r.name),
        }
    }
    println!();
    for ((file, section), (pass, fail, not_run)) in tally(&results) {
        println!("{file:<24} {section:<12} {pass} passed, {fail} failed, {not_run} not run");
    }
    let (fail, not_run) = (
        results.iter().filter(|r| matches!(r.status, Status::Fail(_))).count(),
        results.iter().filter(|r| matches!(r.status, Status::NotRun(_))).count(),
    );
    println!("\n{} case(s): {} passed, {fail} failed, {not_run} not run.", results.len(), results.len() - fail - not_run);
    if fail > 0 {
        println!("DISAGREE: the Rust reader and the vectors do not agree on {fail} case(s).");
        exit(1);
    }
    println!("AGREE: every case that can run in Rust agrees with the vectors.");
}

fn mark(o: Outcome) -> &'static str {
    match o {
        Outcome::Pass => "PASS      ",
        Outcome::Fail => "FAIL      ",
        Outcome::NotChecked => "NOT CHECKED",
    }
}

/// File checks, then each receipt, then the verdict and what was NOT checked.
fn print_receipts(r: &receipts::ReceiptsResult) {
    for c in &r.checks {
        println!("{} {:<16} {}", mark(c.result), c.name, c.detail);
    }
    for n in &r.notes {
        println!("NOTE       {n}");
    }
    for rep in &r.receipts {
        println!(
            "\nreceipt {} {} {} at {} ms",
            rep.seq,
            rep.mode.as_deref().unwrap_or("(unreadable)"),
            rep.outcome.as_deref().unwrap_or(""),
            rep.at_ms.map(|t| t.to_string()).unwrap_or_default()
        );
        for c in &rep.checks {
            println!("  {} {:<10} {}", mark(c.result), c.name, c.detail);
        }
    }
    if let Some(f) = &r.fingerprints {
        println!("\nFingerprints (text is never printed):");
        for x in f {
            println!("  receipt {} {:<8} {} {}", x.seq, x.which, x.status.to_uppercase(), x.fingerprint);
        }
        if f.is_empty() {
            println!("  none: no receipt in this file has a fingerprint");
        }
    }
    println!();
    match r.verdict {
        Verdict::Verified => println!(
            "VERIFIED: the file was not changed after the device signed it, and every receipt follows the rules. Hardware evidence re-checked for {} sealed receipt(s), not re-checked for {}.",
            r.evidence_rechecked.rechecked, r.evidence_rechecked.not_rechecked
        ),
        Verdict::Invalid => println!("INVALID: the receipt file failed a check. Do not rely on it."),
        Verdict::Unverifiable => println!("UNVERIFIABLE: nothing could be claimed about this file."),
    }
    if r.evidence_rechecked.not_rechecked > 0 {
        println!(
            "\n{} Sealed AI receipt(s) carry no hardware evidence: their server checks were not re-checked here.",
            r.evidence_rechecked.not_rechecked
        );
    }
    println!("\nNot checked:");
    for n in &r.not_checked {
        println!("  - {n}");
    }
}
