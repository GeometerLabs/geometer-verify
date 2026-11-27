//! Reads the guest policy the launcher fixed at start-up and refuses the two
//! settings that let a host look into or move a "confidential" guest.
//!
//! POLICY is the u64 at report offset 0x08 (AMD SEV-SNP ABI spec 56860, guest
//! policy table): bits 7:0 ABI minor, 15:8 ABI major, 16 reserved (must be 1),
//! 17 SMT allowed, 19 MIGRATE_MA (a migration agent may be associated),
//! 20 DEBUG (the host may decrypt the guest's memory), 21 single socket.

use crate::snp::Report;

/// Refuses a debug-enabled guest and a migration-capable guest; otherwise
/// returns a plain-words summary of what the policy allows.
pub fn check(r: &Report) -> Result<String, String> {
    let p = r.policy;
    if p & (1 << 16) == 0 {
        return Err("the policy's reserved bit is not set, so the report is malformed".into());
    }
    if p & (1 << 20) != 0 {
        return Err("debugging is allowed for this guest, so the host could read its memory".into());
    }
    if p & (1 << 19) != 0 {
        return Err("a migration agent is allowed for this guest, so its state could be moved or copied".into());
    }
    let yes = |bit: u32| if p & (1 << bit) != 0 { "yes" } else { "no" };
    Ok(format!(
        "debug off, migration agent off; SMT allowed: {}; single socket required: {}; ABI {}.{}; VMPL {}",
        yes(17),
        yes(21),
        (p >> 8) & 0xFF,
        p & 0xFF,
        r.vmpl
    ))
}

/// Optional floors a security team can ask for on top of the always-on rules above (Deferred D17).
/// Every field defaults to "no floor": AMD publishes no machine-readable minimum, and a number
/// that is wrong for one product line would refuse good servers or accept bad ones. See
/// [`Floors::amd_sb_3019_microcode`] for the one opt-in preset that cites a bulletin.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Floors {
    /// Firmware (TCB) minimums, one entry per product line. SPL numbers are not comparable
    /// across Milan, Genoa and Turin, so an entry applies only to reports from its own product.
    /// When entries exist but none is for the report's product, the report fails: the team asked
    /// for a floor and none can be applied (fail closed).
    pub min_tcb: Vec<ProductFloor>,
    /// Require the report to come from this VMPL (the guest privilege level; 0 is the most
    /// privileged, where a guest's own kernel runs and where a paravisor-free guest reports).
    pub require_vmpl: Option<u32>,
    /// Refuse a guest whose policy lets the host run another thread on its cores (SMT, policy bit 17).
    pub forbid_smt: bool,
    /// Require the guest to be bound to a single socket (policy bit 21).
    pub require_single_socket: bool,
}

/// Minimum TCB security-patch levels (SPLs) for one product line. `None` means no floor for that part.
/// `fmc` exists only on Turin (family 1Ah).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProductFloor {
    /// "Milan", "Genoa" or "Turin".
    pub product: String,
    pub fmc: Option<u8>,
    pub boot_loader: Option<u8>,
    pub tee: Option<u8>,
    pub snp: Option<u8>,
    pub microcode: Option<u8>,
}

impl Floors {
    /// True when no floor is set (so the `policy` detail says nothing extra).
    pub fn is_empty(&self) -> bool {
        self.min_tcb.is_empty() && self.require_vmpl.is_none() && !self.forbid_smt && !self.require_single_socket
    }

    /// Opt-in preset: the microcode floor from AMD-SB-3019 (CVE-2024-56161, "AMD SEV Confidential
    /// Computing Vulnerability", https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3019.html,
    /// read 2026-11-27). The bulletin names the minimum microcode patch level per product:
    /// Milan 0x0A0011DB, Genoa 0x0A101154, Turin 0x0B002147 (Turin dense: 0x0B101047). The report's
    /// microcode SPL is the low byte of that patch level (the fixture's Genoa chip reports SPL 88 =
    /// 0x58, patch level 0x0A101158), so the floors are 0xDB, 0x54 and 0x47. The bulletin's SNP
    /// firmware SPL numbers sit in a table whose columns this checker could not assign with
    /// certainty, so no SNP SPL is preset. Not on by default.
    pub fn amd_sb_3019_microcode() -> Floors {
        let f = |p: &str, ucode: u8| ProductFloor { product: p.into(), microcode: Some(ucode), ..Default::default() };
        Floors { min_tcb: vec![f("Milan", 0xDB), f("Genoa", 0x54), f("Turin", 0x47)], ..Default::default() }
    }
}

/// [`check`] plus the caller's floors. The failure names the floor that failed, for example
/// `floor min-tcb.microcode: ...`, so a person can see which number to change.
pub fn check_with(r: &Report, floors: &Floors) -> Result<String, String> {
    let base = check(r)?;
    if floors.is_empty() {
        return Ok(base);
    }
    if let Some(v) = floors.require_vmpl {
        if r.vmpl != v {
            return Err(format!("floor require-vmpl: the report is from VMPL {}, the floor requires VMPL {v}", r.vmpl));
        }
    }
    if floors.forbid_smt && r.policy & (1 << 17) != 0 {
        return Err("floor forbid-smt: the guest policy allows SMT (another thread may share its cores), the floor forbids it".into());
    }
    if floors.require_single_socket && r.policy & (1 << 21) == 0 {
        return Err("floor require-single-socket: the guest is not bound to a single socket".into());
    }
    if !floors.min_tcb.is_empty() {
        let product = r.product().ok_or("floor min-tcb: the report does not say which chip family it came from, so no firmware floor can be applied")?;
        let Some(f) = floors.min_tcb.iter().find(|f| f.product == product) else {
            return Err(format!("floor min-tcb: floors were given but none for {product}, so none can be applied"));
        };
        let (fmc, bl, tee, snp, ucode) = crate::snp::tcb_parts(r.reported_tcb, r.is_turin_layout());
        let parts: [(&str, Option<u8>, Option<u8>); 5] = [
            ("fmc", f.fmc, fmc),
            ("boot-loader", f.boot_loader, Some(bl)),
            ("tee", f.tee, Some(tee)),
            ("snp", f.snp, Some(snp)),
            ("microcode", f.microcode, Some(ucode)),
        ];
        for (name, floor, have) in parts {
            let Some(floor) = floor else { continue };
            match have {
                Some(h) if h >= floor => {}
                Some(h) => return Err(format!("floor min-tcb.{name}: the {product} chip's reported {name} SPL is {h}, below the floor {floor}")),
                None => return Err(format!("floor min-tcb.{name}: this {product} report has no {name} part, so the floor cannot be met")),
            }
        }
    }
    Ok(format!("{base}; every floor you set was met"))
}
