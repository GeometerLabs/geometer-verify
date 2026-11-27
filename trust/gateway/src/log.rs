//! Log lines. There is deliberately no field that could hold a prompt, a completion, a tool argument, an API key
//! or an HPKE secret: a line has a key id, a model name, token counts, a status code and (for policy decisions)
//! salted fingerprints. A test reads the sink after a chat and looks for the chat's words (like model-gateway's
//! privacy tests). The sink is a trait so a test can read the lines and the real binary writes to stderr.

use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

pub trait LogSink: Send + Sync {
    fn line(&self, line: &str);
}

pub struct StderrSink;
impl LogSink for StderrSink {
    fn line(&self, line: &str) {
        eprintln!("{line}");
    }
}

/// Keeps lines in memory; the privacy tests read them back.
#[derive(Default)]
pub struct MemorySink(pub Mutex<Vec<String>>);
impl LogSink for MemorySink {
    fn line(&self, line: &str) {
        self.0.lock().unwrap().push(line.to_string());
    }
}
impl MemorySink {
    pub fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

#[derive(Clone)]
pub struct Logger(pub Arc<dyn LogSink>);

/// What the gateway records about one chat call. `status` is one of a fixed set of codes.
pub struct CallLog<'a> {
    pub key_id: &'a str,
    pub model: &'a str,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_micro_usd: u64,
    /// True when the model server sent no `usage` and the counts are estimated from sizes.
    pub estimated: bool,
    pub latency_ms: u64,
    pub status: &'a str,
    pub http_status: u16,
}

impl Logger {
    pub fn new(sink: Arc<dyn LogSink>) -> Logger {
        Logger(sink)
    }
    fn emit(&self, v: Value) {
        self.0.line(&v.to_string());
    }
    pub fn call(&self, c: &CallLog) {
        self.emit(json!({
            "event": "chat", "key": c.key_id, "model": c.model,
            "prompt_tokens": c.prompt_tokens, "completion_tokens": c.completion_tokens,
            "cost_micro_usd": c.cost_micro_usd, "estimated": c.estimated,
            "latency_ms": c.latency_ms, "status": c.status, "http_status": c.http_status,
        }));
    }
    /// A refused call (no key, bad key, cap reached, not sealed). The key id is the caller's label, or "" when unknown.
    pub fn refused(&self, key_id: &str, status: &str, http_status: u16) {
        self.emit(json!({ "event": "refused", "key": key_id, "status": status, "http_status": http_status }));
    }
    /// A policy decision record, already reduced to fingerprints by `policy::DecisionRecord::to_json`.
    pub fn decision(&self, record: Value) {
        self.emit(record);
    }
    /// A boot or runtime notice with fixed, content-free wording (never a request detail).
    pub fn notice(&self, what: &str) {
        self.emit(json!({ "event": "notice", "what": what }));
    }
}
