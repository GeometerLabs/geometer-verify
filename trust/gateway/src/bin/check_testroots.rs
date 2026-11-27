//! Test helper (only under the `fake-tsm` feature): reads the checker's JSON request on stdin and prints its JSON result,
//! with the checker's TEST root compiled in, so the fake gateway's evidence can be checked by the real checker code.
//! The SDK's end-to-end test spawns it as its evidence checker. NEVER shipped: it exists only in debug test builds.

use std::io::{Read, Write};

fn main() {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).expect("read stdin");
    let out = trust_verify_core::request::run(&input);
    std::io::stdout().write_all(&out).expect("write stdout");
}
