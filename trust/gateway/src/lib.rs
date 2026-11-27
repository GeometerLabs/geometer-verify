//! Geometer Trust's own sealed AI gateway (see README.md).

#[cfg(all(feature = "fake-tsm", not(debug_assertions)))]
compile_error!("the `fake-tsm` feature signs reports with a published TEST key and must never be in a release build; build without it, or in a debug profile for tests");

pub mod config;
pub mod ehbp;
pub mod log;
pub mod keys;
pub mod tsm;
pub mod evidence;
#[cfg(feature = "fake-tsm")]
pub mod tsm_fake;
pub mod policy;
pub mod meter;
pub mod server;
pub mod sse;
pub mod boot;
