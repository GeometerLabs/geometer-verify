//! Getting a hardware attestation report for a given 64-byte REPORT_DATA.
//!
//! `TsmProvider` is the seam: the real implementation (`ConfigfsTsm`) talks to the Linux kernel's configfs-tsm
//! interface; a `fake` one (cargo feature `fake-tsm`, debug builds only) signs a correctly laid out report with a
//! throwaway TEST key chain so everything runs on a developer machine.
//!
//! configfs-tsm ABI (Documentation/ABI/testing/configfs-tsm in the Linux kernel; read for reference, not copied):
//! `mkdir /sys/kernel/config/tsm/report/<name>` creates a report entry whose attribute files appear by themselves:
//! `inblob` (write, up to 64 bytes of caller data: becomes REPORT_DATA), `privlevel` (write, optional),
//! `outblob` (read: the provider-specific attestation report; on SEV-SNP the 1184-byte report), `auxblob` (read:
//! provider-specific extras; on SEV-SNP the certificate table), `provider` (read: format name, `sev_guest`),
//! `generation` (read: a counter bumped on every write to `inblob` or an option; if it changed between writing and
//! reading `outblob`, another process shared the entry and the report must be discarded). `rmdir` removes the entry.
//! We use a private entry name and compare the generation so a concurrent writer cannot hand us someone else's report.

use std::path::{Path, PathBuf};

/// REPORT_DATA is 64 bytes: SHA-256(TLS public key) then the X25519 HPKE public key (the Tinfoil layout, so the
/// checker's binding code is shared).
pub type ReportData = [u8; 64];

/// A report and its certificate table, exactly as the TSM returned them.
#[derive(Debug, Clone)]
pub struct Quote {
    /// The 1184-byte SEV-SNP attestation report.
    pub report: Vec<u8>,
    /// The auxiliary blob (SEV-SNP: the extended-report certificate table). May be empty.
    pub aux: Vec<u8>,
}

#[derive(Debug)]
pub struct TsmError(pub String);
impl std::fmt::Display for TsmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for TsmError {}
fn err<T>(m: impl Into<String>) -> Result<T, TsmError> {
    Err(TsmError(m.into()))
}

pub trait TsmProvider: Send + Sync {
    /// Asks the hardware to sign a report whose REPORT_DATA is `data`.
    fn quote(&self, data: &ReportData) -> Result<Quote, TsmError>;
    /// A short label for the boot notice (never secret).
    fn name(&self) -> &'static str;
}

pub const REPORT_LEN: usize = 1184;
const REPORT_DATA_AT: usize = 0x50;

/// Checks a report is what we asked for: the right length and REPORT_DATA echoing our input. A TSM that returned
/// something else must not be served: the browser would reject it, and a wrong report is a boot error, not a runtime one.
pub fn validate_report(report: &[u8], data: &ReportData) -> Result<(), TsmError> {
    if report.len() != REPORT_LEN {
        return err(format!("the TSM returned a {}-byte report, expected {REPORT_LEN}", report.len()));
    }
    if &report[REPORT_DATA_AT..REPORT_DATA_AT + 64] != data {
        return err("the report's REPORT_DATA is not the value we asked it to sign");
    }
    Ok(())
}

/// The real thing: Linux configfs-tsm.
pub struct ConfigfsTsm {
    root: PathBuf,
    privlevel: Option<u32>,
}

impl ConfigfsTsm {
    /// `root` is `/sys/kernel/config/tsm/report` on a real machine; tests give a temporary directory.
    pub fn new(root: impl Into<PathBuf>, privlevel: Option<u32>) -> ConfigfsTsm {
        ConfigfsTsm { root: root.into(), privlevel }
    }
}

/// Removes the report entry when done, even on an error path.
struct Entry(PathBuf);
impl Drop for Entry {
    fn drop(&mut self) {
        // configfs removes the attribute files itself on rmdir; a stand-in directory in a test needs them removed first.
        if std::fs::remove_dir(&self.0).is_err() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

fn read_generation(dir: &Path) -> Option<u64> {
    std::fs::read_to_string(dir.join("generation")).ok()?.trim().parse().ok()
}

impl TsmProvider for ConfigfsTsm {
    fn name(&self) -> &'static str {
        "configfs-tsm"
    }

    fn quote(&self, data: &ReportData) -> Result<Quote, TsmError> {
        if !self.root.is_dir() {
            return err(format!("{} does not exist: this is not a confidential VM with configfs-tsm mounted (modprobe tsm_report / mount configfs, and a kernel with the sev-guest driver)", self.root.display()));
        }
        let name = format!("geometer-{}", std::process::id());
        let dir = self.root.join(&name);
        std::fs::create_dir(&dir).map_err(|e| TsmError(format!("cannot create the report entry {}: {e}", dir.display())))?;
        let _entry = Entry(dir.clone());

        // `create(true)` is a no-op on real configfs (the attribute already exists) and lets a temp-dir test stand in for it.
        let write = |file: &str, bytes: &[u8]| -> Result<(), TsmError> {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(dir.join(file)).map_err(|e| TsmError(format!("cannot open {file}: {e}")))?;
            f.write_all(bytes).map_err(|e| TsmError(format!("cannot write {file}: {e}")))
        };
        if let Some(p) = self.privlevel {
            write("privlevel", p.to_string().as_bytes())?;
        }
        write("inblob", data)?;

        // On real configfs the attribute is there and the read is synchronous. The short wait for a missing file is
        // only for a stand-in directory in tests, where something else creates the file a moment after our write.
        let mut report = std::fs::read(dir.join("outblob"));
        for _ in 0..200 {
            if !matches!(&report, Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            report = std::fs::read(dir.join("outblob"));
        }
        let report = report.map_err(|e| TsmError(format!("cannot read the report (outblob): {e}")))?;
        let generation = read_generation(&dir);
        // SEV-SNP certificates are optional: a host that supplies none leaves auxblob empty or absent. The checker never trusts them.
        let aux = std::fs::read(dir.join("auxblob")).unwrap_or_default();
        if read_generation(&dir) != generation {
            return err("another process wrote to the report entry while the report was being read (generation changed); retry");
        }
        if let Ok(p) = std::fs::read_to_string(dir.join("provider")) {
            if p.trim() != "sev_guest" {
                return err(format!("the TSM provider is `{}`, but this gateway supports only SEV-SNP (`sev_guest`)", p.trim()));
            }
        }
        validate_report(&report, data)?;
        Ok(Quote { report, aux })
    }
}

/// One certificate from the SEV-SNP extended-report table: its GUID (as text) and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableCert {
    pub guid: String,
    pub der: Vec<u8>,
}

/// Parses the SEV-SNP certificate table: entries of (GUID 16 bytes, offset u32 LE, length u32 LE) ended by an
/// all-zero entry, offsets counted from the start of the blob. Returns nothing for a blob that does not parse:
/// the certificates are a convenience (the SDK fetches AMD's from AMD KDS) and are never trusted.
pub fn parse_cert_table(aux: &[u8]) -> Vec<TableCert> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 24 <= aux.len() && out.len() < 8 {
        let entry = &aux[at..at + 24];
        if entry.iter().all(|b| *b == 0) {
            return out;
        }
        let off = u32::from_le_bytes(entry[16..20].try_into().expect("4 bytes")) as usize;
        let len = u32::from_le_bytes(entry[20..24].try_into().expect("4 bytes")) as usize;
        let Some(der) = off.checked_add(len).and_then(|end| aux.get(off..end)) else {
            return vec![];
        };
        out.push(TableCert { guid: guid_string(entry[..16].try_into().expect("16 bytes")), der: der.to_vec() });
        at += 24;
    }
    vec![]
}

/// UEFI GUIDs store their first three fields little-endian.
fn guid_string(g: [u8; 16]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{}-{}",
        u32::from_le_bytes(g[0..4].try_into().expect("4")),
        u16::from_le_bytes(g[4..6].try_into().expect("2")),
        u16::from_le_bytes(g[6..8].try_into().expect("2")),
        hex::encode(&g[8..10]),
        hex::encode(&g[10..16]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn data() -> ReportData {
        let mut d = [0u8; 64];
        for (i, b) in d.iter_mut().enumerate() {
            *b = i as u8;
        }
        d
    }

    fn report_for(d: &ReportData) -> Vec<u8> {
        let mut r = vec![0u8; REPORT_LEN];
        r[REPORT_DATA_AT..REPORT_DATA_AT + 64].copy_from_slice(d);
        r
    }

    /// Plays the kernel: when `inblob` appears in the entry directory, writes `outblob`, `auxblob`, `provider`, `generation`.
    fn kernel(root: &Path, mutate: impl Fn(&mut Vec<u8>) + Send + 'static, provider: &'static str) -> Arc<AtomicBool> {
        let stop = Arc::new(AtomicBool::new(false));
        let (s2, root) = (stop.clone(), root.to_path_buf());
        std::thread::spawn(move || {
            while !s2.load(Ordering::Relaxed) {
                if let Ok(rd) = std::fs::read_dir(&root) {
                    for e in rd.flatten() {
                        let inb = e.path().join("inblob");
                        if let Ok(b) = std::fs::read(&inb) {
                            if b.len() == 64 && !e.path().join("outblob").exists() {
                                let mut rep = report_for(&b.clone().try_into().unwrap());
                                mutate(&mut rep);
                                std::fs::write(e.path().join("auxblob"), b"").unwrap();
                                std::fs::write(e.path().join("provider"), provider).unwrap();
                                std::fs::write(e.path().join("generation"), "1").unwrap();
                                std::fs::write(e.path().join("outblob"), rep).unwrap();
                            }
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        });
        stop
    }

    #[test]
    fn a_good_report_is_returned_and_the_entry_removed() {
        let dir = tempfile::tempdir().unwrap();
        let stop = kernel(dir.path(), |_| {}, "sev_guest\n");
        let q = ConfigfsTsm::new(dir.path(), Some(0)).quote(&data()).unwrap();
        stop.store(true, Ordering::Relaxed);
        assert_eq!(q.report.len(), REPORT_LEN);
        assert_eq!(&q.report[REPORT_DATA_AT..REPORT_DATA_AT + 64], &data());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "the entry is removed again");
    }

    #[test]
    fn a_wrong_length_a_changed_report_data_and_another_provider_are_refused() {
        for (mutate, provider, want) in [
            (Box::new(|r: &mut Vec<u8>| r.truncate(1000)) as Box<dyn Fn(&mut Vec<u8>) + Send>, "sev_guest", "1000-byte"),
            (Box::new(|r: &mut Vec<u8>| r[REPORT_DATA_AT] ^= 1), "sev_guest", "REPORT_DATA"),
            (Box::new(|_: &mut Vec<u8>| {}), "tdx_guest", "tdx_guest"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let stop = kernel(dir.path(), mutate, provider);
            let e = ConfigfsTsm::new(dir.path(), None).quote(&data()).unwrap_err();
            stop.store(true, Ordering::Relaxed);
            assert!(e.0.contains(want), "{e}");
        }
    }

    #[test]
    fn a_missing_configfs_is_a_plain_boot_error() {
        let e = ConfigfsTsm::new("/nonexistent/tsm/report", None).quote(&data()).unwrap_err();
        assert!(e.0.contains("not a confidential VM"), "{e}");
    }

    #[test]
    fn the_certificate_table_is_read_and_garbage_is_ignored() {
        let mut t = Vec::new();
        let guid = [0x8d, 0x75, 0xda, 0x63, 0x64, 0xe6, 0x64, 0x45, 0xad, 0xc5, 0xf4, 0xb9, 0x3b, 0xe8, 0xac, 0xcd];
        t.extend_from_slice(&guid);
        t.extend_from_slice(&48u32.to_le_bytes()); // offset: after this entry and the all-zero terminator
        t.extend_from_slice(&3u32.to_le_bytes());
        t.extend_from_slice(&[0u8; 24]);
        t.extend_from_slice(&[9, 8, 7]);
        let certs = parse_cert_table(&t);
        assert_eq!(certs, vec![TableCert { guid: "63da758d-e664-4564-adc5-f4b93be8accd".into(), der: vec![9, 8, 7] }]);
        assert!(parse_cert_table(&[1, 2, 3]).is_empty());
        assert!(parse_cert_table(&t[..40]).is_empty(), "an entry that points outside the blob is dropped");
    }
}
