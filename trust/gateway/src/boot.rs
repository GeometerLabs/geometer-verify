//! Boot sequence: make the keys, ask the hardware to sign a report that binds them, and only then listen.
//!
//! If the hardware report cannot be had the gateway EXITS instead of serving: a gateway without evidence would answer
//! chats that no client could verify, and (worse) one that a client could be tricked into trusting by other means.

use crate::config::Config;
use crate::evidence;
use crate::keys::BootKeys;
use crate::log::{LogSink, Logger};
use crate::meter::Meter;
use crate::policy::{AllowAll, Policy, UnixSocketPolicy};
use crate::server::{AppState, Running, serve};
use crate::tsm::{ConfigfsTsm, TsmProvider, parse_cert_table};
use std::sync::Arc;
use std::time::Duration;

pub struct BootOptions {
    pub config: Config,
    pub tsm: Box<dyn TsmProvider>,
    pub sink: Arc<dyn LogSink>,
    /// Replaces the policy the config names (tests give a deny policy). `None`: build it from the config.
    pub policy: Option<Arc<dyn Policy>>,
    /// Replaces the clock for the meter (unix seconds). `None`: the system clock.
    pub clock: Option<Box<dyn Fn() -> i64 + Send + Sync>>,
}

/// The TSM the config asks for.
pub fn tsm_for(config: &Config) -> Result<Box<dyn TsmProvider>, String> {
    match config.tsm.provider.as_str() {
        "configfs" => Ok(Box::new(ConfigfsTsm::new(config.tsm.root.clone(), config.tsm.privlevel))),
        #[cfg(feature = "fake-tsm")]
        "fake" => Ok(Box::new(crate::tsm_fake::FakeTsm::default())),
        #[cfg(not(feature = "fake-tsm"))]
        "fake" => Err("tsm.provider = \"fake\" needs a build with the fake-tsm feature (tests only); a real image uses \"configfs\"".into()),
        other => Err(format!("unknown tsm.provider `{other}`")),
    }
}

pub fn policy_for(config: &Config) -> Arc<dyn Policy> {
    match (config.policy.kind.as_str(), &config.policy.socket) {
        ("unix-socket", Some(path)) => Arc::new(UnixSocketPolicy::new(path.clone(), Duration::from_millis(config.policy.timeout_ms))),
        _ => Arc::new(AllowAll),
    }
}

pub async fn boot(o: BootOptions) -> Result<Running, String> {
    let logger = Logger::new(o.sink);
    let boot = BootKeys::generate()?;
    let quote = o.tsm.quote(&boot.report_data()).map_err(|e| format!("no hardware attestation, so not serving: {e}"))?;
    let evidence_json = evidence::envelope_json(&quote.report, &parse_cert_table(&quote.aux));
    let meter = match o.clock {
        Some(c) => Meter::with_clock(&o.config.meter.models, o.config.meter.state_dir.clone(), c)?,
        None => Meter::new(&o.config.meter.models, o.config.meter.state_dir.clone())?,
    };
    let policy = o.policy.unwrap_or_else(|| policy_for(&o.config));
    let state = Arc::new(AppState::new(o.config, meter, boot, evidence_json, policy, logger.clone())?);
    let running = serve(state).await?;
    logger.notice(&format!("serving with {} evidence", o.tsm.name()));
    Ok(running)
}
