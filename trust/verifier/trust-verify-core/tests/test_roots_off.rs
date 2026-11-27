//! The `test-roots` feature adds a throwaway root to the checker. It must never reach a shipped build.
//! These tests read the build manifests (a bare `cfg!` assert would be vacuous: it only reports the flags of
//! the test run itself) and fail if any crate enables the feature by default or on behalf of a shipped crate.
//! The SDK's test (sdk/test/sealed-ai/geometer-gateway.test.ts) also checks the embedded WebAssembly module does
//! not contain the test root's bytes.

use std::path::PathBuf;

fn verifier(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

#[test]
fn no_default_feature_set_enables_test_roots() {
    // Any `default = [...]` line, in any manifest of this workspace, must not mention it.
    for m in ["trust-verify-core/Cargo.toml", "trust-verify/Cargo.toml", "trust-verify-wasm/Cargo.toml", "Cargo.toml"] {
        for line in verifier(m).lines().filter(|l| l.trim_start().starts_with("default")) {
            assert!(!line.contains("test-roots"), "{m}: `{line}` enables test-roots by default");
        }
    }
}

#[test]
fn no_shipped_crate_asks_for_test_roots() {
    // The feature may be DEFINED in the core and mentioned in comments, but never requested as a dependency feature
    // by the command line, the WebAssembly crate or the workspace dependency table.
    for m in ["trust-verify/Cargo.toml", "trust-verify-wasm/Cargo.toml", "Cargo.toml"] {
        let code: String = verifier(m).lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
        assert!(!code.contains("test-roots"), "{m} requests test-roots");
    }
    let core = verifier("trust-verify-core/Cargo.toml");
    let defined = core.lines().filter(|l| l.trim_start().starts_with("test-roots")).count();
    assert_eq!(defined, 1, "test-roots is defined exactly once, as an empty feature");
    assert!(core.contains("test-roots = []"));
}

#[test]
fn the_wasm_build_script_does_not_turn_it_on() {
    // The build script belongs to the SDK's tree (it writes the SDK's embedded module), which the public export does not
    // carry; there the check is skipped, and the private repository still runs it.
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/build-checker-wasm.mjs");
    let Ok(script) = std::fs::read_to_string(&path) else {
        eprintln!("skipped: {} is not in this tree", path.display());
        return;
    };
    assert!(!script.contains("test-roots"));
    assert!(script.contains("--no-default-features"));
}

/// In a normal `cargo test` the build itself must not carry the root.
#[cfg(not(feature = "test-roots"))]
#[test]
fn this_build_has_no_test_root() {
    assert!(!trust_verify_core::amd_chain::TEST_ROOTS_COMPILED_IN);
}
