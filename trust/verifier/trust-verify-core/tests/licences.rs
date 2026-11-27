//! Fails if any crate in the dependency graph is under a copyleft licence
//! (AGPL, GPL, LGPL, MPL, SSPL). Trust ships closed binaries, so none may
//! be linked in (ADR 0002, 0009). Uses `cargo metadata`, offline.

use std::process::Command;

/// True when one SPDX alternative contains a forbidden licence.
fn forbidden(alt: &str) -> bool {
    let a = alt.to_uppercase();
    ["AGPL", "GPL", "LGPL", "MPL", "SSPL", "EUPL", "CPAL", "OSL"].iter().any(|f| a.contains(f))
}

/// A crate passes when at least one `OR` alternative is permissive; every
/// `AND` part of that alternative must be permissive too. (`GPL` also
/// matches inside `LGPL`/`AGPL`, which is intended.)
fn acceptable(expr: &str) -> bool {
    let cleaned = expr.replace(['(', ')'], " ").replace('/', " OR ");
    cleaned.split(" OR ").any(|alt| !alt.split(" AND ").any(forbidden))
}

#[test]
fn no_copyleft_crate_in_the_graph() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked", "--offline"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo metadata runs");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut bad = Vec::new();
    let mut seen = 0;
    for p in meta["packages"].as_array().unwrap() {
        if p["source"].is_null() {
            continue; // our own crates and the vendored Apache-2.0 geo-* crates
        }
        seen += 1;
        let (name, lic) = (p["name"].as_str().unwrap(), p["license"].as_str());
        match lic {
            Some(l) if acceptable(l) => {}
            other => bad.push(format!("{name} {}: {:?}", p["version"].as_str().unwrap(), other)),
        }
    }
    assert!(seen > 10, "the dependency graph looks empty");
    assert!(bad.is_empty(), "crates with a copyleft or missing licence: {bad:#?}");
}

#[test]
fn the_rule_itself_works() {
    assert!(acceptable("MIT OR Apache-2.0"));
    assert!(acceptable("Apache-2.0 OR LGPL-2.1-or-later OR MIT"));
    assert!(acceptable("(MIT OR Apache-2.0) AND Unicode-3.0"));
    assert!(acceptable("MIT/Apache-2.0"));
    assert!(!acceptable("AGPL-3.0-or-later"));
    assert!(!acceptable("MPL-2.0"));
    assert!(!acceptable("MIT AND GPL-3.0"));
    assert!(!acceptable("LGPL-2.1"));
}
