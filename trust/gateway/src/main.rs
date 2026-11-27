//! `trust-gateway --config PATH`: the sealed AI gateway binary. See README.md for the contract.

use std::sync::Arc;
use trust_gateway::boot::{BootOptions, boot, tsm_for};
use trust_gateway::config::Config;
use trust_gateway::log::StderrSink;

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("trust-gateway: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let mut path = std::env::var("TRUST_GATEWAY_CONFIG").ok();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" => path = Some(args.next().ok_or("--config needs a path")?),
            "-h" | "--help" => {
                println!("usage: trust-gateway [--config PATH]   (or TRUST_GATEWAY_CONFIG; see gateway/README.md)");
                return Ok(());
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let text = match path {
        Some(p) => std::fs::read_to_string(&p).map_err(|e| format!("cannot read the config {p}: {e}"))?,
        None => String::new(), // all defaults: no keys, so every chat is refused, but the evidence endpoints work
    };
    let config = Config::from_toml(&text, &|k| std::env::var(k).ok())?;
    let tsm = tsm_for(&config)?;
    let running = boot(BootOptions { config, tsm, sink: Arc::new(StderrSink), policy: None, clock: None }).await?;
    eprintln!("trust-gateway: listening on {}", running.addr);
    // Stop on SIGTERM or Ctrl-C (a systemd stop). In-flight answers are cut; clients retry.
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e| e.to_string())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
        _ = running.wait() => {}
    }
    Ok(())
}
