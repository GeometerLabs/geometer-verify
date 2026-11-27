//! The Guard hook (Deferred D6): a `Policy` is asked about the tool calls in a decrypted request, BEFORE the
//! request is forwarded to the model server, and about the tool calls in the model's answer, BEFORE the answer is
//! sealed and sent. It returns allow, or deny with a reason, and the gateway keeps a decision record.
//!
//! Why inside the sealed server: the Guard has to read tool names and arguments to judge them, and a sealed chat is
//! unreadable outside the machine. So the Guard runs in the same measured VM (a later stream wires the real one in),
//! and only fingerprints and decisions cross the boundary: a decision record carries SALTED SHA-256 fingerprints of the
//! tool name and of the arguments (the salt is random per boot and stays in memory), a short reason CODE, the key id
//! and model, and a signature by the boot key whose hash is in the hardware report. It never carries a tool name, an
//! argument, a prompt, or the Guard's free-text reason; that reason goes back to the user, inside the sealed answer, only.
//!
//! Failing closed: a policy that cannot answer (socket missing, timeout, unreadable answer) is a deny.

use crate::keys::BootKeys;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

/// One tool call or action: the tool's name and its arguments as JSON (a string that is not JSON stays a string).
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    pub name: String,
    pub arguments: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The calls found in the decrypted request, before it is forwarded.
    Request,
    /// The calls the model produced, before the answer is sealed and sent.
    Response,
}
impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Request => "request",
            Phase::Response => "response",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Api {
    Chat,
    Responses,
}
impl Api {
    pub fn as_str(self) -> &'static str {
        match self {
            Api::Chat => "chat",
            Api::Responses => "responses",
        }
    }
}

pub struct PolicyInput<'a> {
    pub phase: Phase,
    pub api: Api,
    pub model: &'a str,
    pub key_id: &'a str,
    pub calls: &'a [ToolCall],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    /// `reason` is for the user (shown inside the sealed answer); `code` is a short machine code that may be logged.
    Deny { reason: String, code: String },
}

pub type DecisionFuture<'a> = Pin<Box<dyn Future<Output = Decision> + Send + 'a>>;

pub trait Policy: Send + Sync {
    fn check<'a>(&'a self, input: &'a PolicyInput<'a>) -> DecisionFuture<'a>;
    /// False for a policy that allows everything: the gateway then streams answers straight through instead of
    /// holding tool-call fragments back until a decision.
    fn inspects(&self) -> bool {
        true
    }
}

/// The default: every call is allowed, nothing is asked or recorded.
pub struct AllowAll;
impl Policy for AllowAll {
    fn check<'a>(&'a self, _: &'a PolicyInput<'a>) -> DecisionFuture<'a> {
        Box::pin(async { Decision::Allow })
    }
    fn inspects(&self) -> bool {
        false
    }
}

/// Asks a local process (the Guard, later) over a Unix socket. One connection per question: the gateway writes one
/// JSON line and reads one JSON line. The protocol (version 1) is documented in README.md:
///
/// request: `{"v":1,"phase":"request"|"response","api":"chat"|"responses","key":"<key id>","model":"<model>","calls":[{"name":"...","arguments":{...}}]}`
/// answer:  `{"decision":"allow"}` or `{"decision":"deny","reason":"<text for the user>","code":"<short-code>"}`
pub struct UnixSocketPolicy {
    path: PathBuf,
    timeout: Duration,
}
impl UnixSocketPolicy {
    pub fn new(path: impl Into<PathBuf>, timeout: Duration) -> UnixSocketPolicy {
        UnixSocketPolicy { path: path.into(), timeout }
    }

    async fn ask(&self, input: &PolicyInput<'_>) -> Result<Decision, String> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let mut stream = tokio::net::UnixStream::connect(&self.path).await.map_err(|_| "the policy socket is not reachable".to_string())?;
        let mut line = json!({
            "v": 1, "phase": input.phase.as_str(), "api": input.api.as_str(), "key": input.key_id, "model": input.model,
            "calls": input.calls.iter().map(|c| json!({ "name": c.name, "arguments": c.arguments })).collect::<Vec<_>>(),
        })
        .to_string();
        line.push('\n');
        stream.write_all(line.as_bytes()).await.map_err(|_| "the policy socket closed".to_string())?;
        let mut answer = String::new();
        // Bounded read: a misbehaving policy must not make the gateway buffer without limit.
        let mut reader = BufReader::new(tokio::io::AsyncReadExt::take(stream, 64 * 1024));
        reader.read_line(&mut answer).await.map_err(|_| "the policy socket closed".to_string())?;
        #[derive(Deserialize)]
        struct Answer {
            decision: String,
            reason: Option<String>,
            code: Option<String>,
        }
        let a: Answer = serde_json::from_str(answer.trim()).map_err(|_| "the policy's answer is not valid".to_string())?;
        match a.decision.as_str() {
            "allow" => Ok(Decision::Allow),
            "deny" => Ok(Decision::Deny {
                reason: a.reason.unwrap_or_else(|| "denied by policy".into()).chars().take(500).collect(),
                code: safe_code(a.code.as_deref().unwrap_or("denied")),
            }),
            _ => Err("the policy's answer is neither allow nor deny".into()),
        }
    }
}

impl Policy for UnixSocketPolicy {
    fn check<'a>(&'a self, input: &'a PolicyInput<'a>) -> DecisionFuture<'a> {
        Box::pin(async move {
            match tokio::time::timeout(self.timeout, self.ask(input)).await {
                Ok(Ok(d)) => d,
                Ok(Err(why)) => Decision::Deny { reason: format!("The action could not be checked ({why}), so it was not allowed."), code: "policy-unavailable".into() },
                Err(_) => Decision::Deny { reason: "The action could not be checked in time, so it was not allowed.".into(), code: "policy-timeout".into() },
            }
        })
    }
}

/// A code safe to log: lower-case letters, digits, `.`, `_`, `-`, at most 64 characters. Anything else becomes "unspecified".
pub fn safe_code(code: &str) -> String {
    if !code.is_empty() && code.len() <= 64 && code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)) {
        code.to_string()
    } else {
        "unspecified".to_string()
    }
}

// --- decision records -------------------------------------------------------------------------------

/// What leaves the machine about one policy decision. See the module comment for what it never holds.
pub struct DecisionRecord {
    pub seq: u64,
    pub phase: Phase,
    pub api: Api,
    pub key_id: String,
    pub model: String,
    pub allowed: bool,
    pub code: String,
    /// (fingerprint of the tool name, fingerprint of the arguments), one pair per call.
    pub calls: Vec<(String, String)>,
}

/// Salted SHA-256 of a tool name or an argument value: SHA-256(salt || len(part) as u32 BE || part). The argument
/// value is serialised with sorted keys and no spaces, so the same arguments always give the same fingerprint within a boot.
pub fn fingerprint(salt: &[u8; 16], part: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(salt);
    h.update((part.len() as u32).to_be_bytes());
    h.update(part);
    hex::encode(h.finalize())
}

impl DecisionRecord {
    pub fn new(seq: u64, input: &PolicyInput<'_>, decision: &Decision, salt: &[u8; 16]) -> DecisionRecord {
        let (allowed, code) = match decision {
            Decision::Allow => (true, "allowed".to_string()),
            Decision::Deny { code, .. } => (false, code.clone()),
        };
        DecisionRecord {
            seq,
            phase: input.phase,
            api: input.api,
            key_id: input.key_id.to_string(),
            model: input.model.to_string(),
            allowed,
            code,
            calls: input.calls.iter().map(|c| (fingerprint(salt, c.name.as_bytes()), fingerprint(salt, c.arguments.to_string().as_bytes()))).collect(),
        }
    }

    /// The log line: the fields below plus `spki_sha256` (the boot key hash from the hardware report) and `sig`,
    /// base64 of the boot key's ECDSA P-256/SHA-256 signature (ASN.1 DER) over the same object without `sig`,
    /// serialised compactly with keys in alphabetical order.
    pub fn to_json(&self, keys: &BootKeys) -> Value {
        let mut v = json!({
            "event": "decision", "seq": self.seq, "phase": self.phase.as_str(), "api": self.api.as_str(),
            "key": self.key_id, "model": self.model, "allowed": self.allowed, "code": self.code,
            "calls": self.calls.iter().map(|(n, a)| json!({ "name_fp": n, "args_fp": a })).collect::<Vec<_>>(),
            "spki_sha256": hex::encode(keys.spki_sha256),
        });
        if let Ok(sig) = keys.sign(v.to_string().as_bytes()) {
            v["sig"] = STANDARD.encode(sig).into();
        }
        v
    }
}

// --- finding tool calls in OpenAI-style bodies ----------------------------------------------------

fn call(name: &str, arguments: &Value) -> ToolCall {
    // `arguments` is a JSON string in the OpenAI shapes; keep it as parsed JSON when it parses, as a string when not.
    let arguments = match arguments {
        Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| Value::String(s.clone())),
        other => other.clone(),
    };
    ToolCall { name: name.to_string(), arguments }
}

fn function_of(v: &Value) -> Option<ToolCall> {
    let f = v.get("function").unwrap_or(v);
    Some(call(f.get("name")?.as_str()?, f.get("arguments").unwrap_or(&Value::Null)))
}

/// Tool calls in a request body: assistant messages' `tool_calls` (Chat Completions) and `function_call` /
/// `mcp_call` items in `input` (Responses). These are calls the conversation already contains: a client can forge
/// them, so a policy that cares must treat them as claims, not as decisions it made.
pub fn request_calls(api: Api, body: &Value) -> Vec<ToolCall> {
    let mut out = Vec::new();
    match api {
        Api::Chat => {
            for m in body.get("messages").and_then(Value::as_array).into_iter().flatten() {
                for tc in m.get("tool_calls").and_then(Value::as_array).into_iter().flatten() {
                    out.extend(function_of(tc));
                }
                if let Some(fc) = m.get("function_call") {
                    out.extend(function_of(fc));
                }
            }
        }
        Api::Responses => {
            for item in body.get("input").and_then(Value::as_array).into_iter().flatten() {
                if matches!(item.get("type").and_then(Value::as_str), Some("function_call" | "mcp_call")) {
                    out.extend(function_of(item));
                }
            }
        }
    }
    out
}

/// Tool calls in a complete (non-streamed) answer.
pub fn response_calls(api: Api, body: &Value) -> Vec<ToolCall> {
    let mut out = Vec::new();
    match api {
        Api::Chat => {
            for c in body.get("choices").and_then(Value::as_array).into_iter().flatten() {
                let m = c.get("message").unwrap_or(&Value::Null);
                for tc in m.get("tool_calls").and_then(Value::as_array).into_iter().flatten() {
                    out.extend(function_of(tc));
                }
                if let Some(fc) = m.get("function_call") {
                    out.extend(function_of(fc));
                }
            }
        }
        Api::Responses => {
            for item in body.get("output").and_then(Value::as_array).into_iter().flatten() {
                if matches!(item.get("type").and_then(Value::as_str), Some("function_call" | "mcp_call")) {
                    out.extend(function_of(item));
                }
            }
        }
    }
    out
}

/// Collects the fragments of streamed Chat Completions tool calls (`choices[].delta.tool_calls[]`, each with an
/// index, the name once, and the arguments in pieces) into whole calls.
#[derive(Default)]
pub struct ChatToolAccumulator {
    // (choice index, tool index) -> (name, arguments text so far)
    parts: std::collections::BTreeMap<(u64, u64), (String, String)>,
}
impl ChatToolAccumulator {
    /// Adds one stream chunk. Returns true when the chunk carried tool-call fragments (so the caller holds it back).
    pub fn add(&mut self, chunk: &Value) -> bool {
        let mut any = false;
        for c in chunk.get("choices").and_then(Value::as_array).into_iter().flatten() {
            let ci = c.get("index").and_then(Value::as_u64).unwrap_or(0);
            let delta = c.get("delta").unwrap_or(&Value::Null);
            for tc in delta.get("tool_calls").and_then(Value::as_array).into_iter().flatten() {
                any = true;
                let ti = tc.get("index").and_then(Value::as_u64).unwrap_or(0);
                let e = self.parts.entry((ci, ti)).or_default();
                if let Some(n) = tc.pointer("/function/name").and_then(Value::as_str) {
                    e.0.push_str(n);
                }
                if let Some(a) = tc.pointer("/function/arguments").and_then(Value::as_str) {
                    e.1.push_str(a);
                }
            }
            if let Some(f) = delta.get("function_call") {
                any = true;
                let e = self.parts.entry((ci, u64::MAX)).or_default();
                if let Some(n) = f.get("name").and_then(Value::as_str) {
                    e.0.push_str(n);
                }
                if let Some(a) = f.get("arguments").and_then(Value::as_str) {
                    e.1.push_str(a);
                }
            }
        }
        any
    }
    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }
    pub fn calls(&self) -> Vec<ToolCall> {
        self.parts.values().map(|(n, a)| call(n, &Value::String(a.clone()))).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_are_found_in_chat_and_responses_requests() {
        let chat = json!({"messages":[
            {"role":"user","content":"hi"},
            {"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"send_email","arguments":"{\"to\":\"a@b.c\"}"}}]},
            {"role":"assistant","function_call":{"name":"old_style","arguments":"not json"}}]});
        let calls = request_calls(Api::Chat, &chat);
        assert_eq!(calls.len(), 2);
        assert_eq!((calls[0].name.as_str(), &calls[0].arguments), ("send_email", &json!({"to":"a@b.c"})));
        assert_eq!(calls[1].arguments, json!("not json"), "arguments that are not JSON stay a string");
        let resp = json!({"input":[{"type":"message","role":"user","content":"x"},{"type":"function_call","name":"pay","arguments":"{\"usd\":5}","call_id":"1"}]});
        assert_eq!(request_calls(Api::Responses, &resp), vec![ToolCall { name: "pay".into(), arguments: json!({"usd":5}) }]);
        assert!(request_calls(Api::Chat, &json!({"messages":[{"role":"user","content":"hello"}]})).is_empty());
    }

    #[test]
    fn calls_are_found_in_complete_answers() {
        let chat = json!({"choices":[{"message":{"role":"assistant","tool_calls":[{"function":{"name":"rm","arguments":"{\"path\":\"/\"}"}}]}}]});
        assert_eq!(response_calls(Api::Chat, &chat)[0].name, "rm");
        let r = json!({"output":[{"type":"message"},{"type":"function_call","name":"rm","arguments":"{}"}]});
        assert_eq!(response_calls(Api::Responses, &r)[0].name, "rm");
    }

    #[test]
    fn streamed_fragments_assemble_into_whole_calls() {
        let mut acc = ChatToolAccumulator::default();
        assert!(!acc.add(&json!({"choices":[{"index":0,"delta":{"content":"hello"}}]})));
        assert!(acc.add(&json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","function":{"name":"del","arguments":""}}]}}]})));
        assert!(acc.add(&json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"id\":"}}]}}]})));
        assert!(acc.add(&json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"7}"}}]}}]})));
        assert_eq!(acc.calls(), vec![ToolCall { name: "del".into(), arguments: json!({"id":7}) }]);
    }

    #[test]
    fn fingerprints_are_salted_stable_within_a_boot_and_hide_the_content() {
        let (s1, s2) = ([1u8; 16], [2u8; 16]);
        assert_eq!(fingerprint(&s1, b"send_email"), fingerprint(&s1, b"send_email"));
        assert_ne!(fingerprint(&s1, b"send_email"), fingerprint(&s2, b"send_email"));
        assert_ne!(fingerprint(&s1, b"ab"), fingerprint(&s1, b"a"));
        assert!(!fingerprint(&s1, b"send_email").contains("send"));
    }

    #[test]
    fn a_decision_record_has_fingerprints_a_code_and_a_signature_but_no_content() {
        let keys = BootKeys::generate().unwrap();
        let calls = [ToolCall { name: "wire_money".into(), arguments: json!({"iban":"DE00SECRET","usd":9000}) }];
        let input = PolicyInput { phase: Phase::Response, api: Api::Chat, model: "m", key_id: "acme", calls: &calls };
        let d = Decision::Deny { reason: "the free text mentions wire_money and DE00SECRET".into(), code: "over-limit".into() };
        let text = DecisionRecord::new(1, &input, &d, &keys.fingerprint_salt).to_json(&keys).to_string();
        for forbidden in ["wire_money", "DE00SECRET", "9000", "free text"] {
            assert!(!text.contains(forbidden), "{forbidden} leaked into {text}");
        }
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!((v["allowed"].as_bool(), v["code"].as_str(), v["phase"].as_str()), (Some(false), Some("over-limit"), Some("response")));
        assert!(v["sig"].is_string() && v["calls"][0]["name_fp"].is_string());
    }

    #[test]
    fn codes_are_restricted_to_a_safe_alphabet() {
        assert_eq!(safe_code("over-limit.v2"), "over-limit.v2");
        assert_eq!(safe_code("Has Spaces and DE00SECRET"), "unspecified");
        assert_eq!(safe_code(&"a".repeat(65)), "unspecified");
    }

    async fn serve_once(path: std::path::PathBuf, reply: &'static str) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let l = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut line = String::new();
            BufReader::new(r).read_line(&mut line).await.unwrap();
            let q: Value = serde_json::from_str(&line).unwrap();
            assert_eq!((q["v"].as_u64(), q["calls"][0]["name"].as_str()), (Some(1), Some("t")));
            w.write_all(reply.as_bytes()).await.unwrap();
        });
    }

    #[tokio::test]
    async fn unix_socket_policy_follows_the_guards_answer_and_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let calls = [ToolCall { name: "t".into(), arguments: json!({}) }];
        let input = PolicyInput { phase: Phase::Request, api: Api::Chat, model: "m", key_id: "k", calls: &calls };

        let p = dir.path().join("allow.sock");
        serve_once(p.clone(), "{\"decision\":\"allow\"}\n").await;
        assert_eq!(UnixSocketPolicy::new(&p, Duration::from_secs(2)).check(&input).await, Decision::Allow);

        let p = dir.path().join("deny.sock");
        serve_once(p.clone(), "{\"decision\":\"deny\",\"reason\":\"no\",\"code\":\"Bad Code\"}\n").await;
        assert_eq!(UnixSocketPolicy::new(&p, Duration::from_secs(2)).check(&input).await, Decision::Deny { reason: "no".into(), code: "unspecified".into() });

        let p = dir.path().join("junk.sock");
        serve_once(p.clone(), "maybe\n").await;
        let Decision::Deny { code, .. } = UnixSocketPolicy::new(&p, Duration::from_secs(2)).check(&input).await else { panic!("junk must deny") };
        assert_eq!(code, "policy-unavailable");

        let Decision::Deny { code, .. } = UnixSocketPolicy::new(dir.path().join("missing.sock"), Duration::from_secs(1)).check(&input).await else { panic!("a missing socket must deny") };
        assert_eq!(code, "policy-unavailable");

        // A policy that accepts and never answers hits the timeout.
        let p = dir.path().join("slow.sock");
        let l = tokio::net::UnixListener::bind(&p).unwrap();
        tokio::spawn(async move {
            let _held = l.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let Decision::Deny { code, .. } = UnixSocketPolicy::new(&p, Duration::from_millis(100)).check(&input).await else { panic!("a timeout must deny") };
        assert_eq!(code, "policy-timeout");
    }
}
