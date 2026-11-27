//! End to end, in one process, with the fake TSM (cargo feature `fake-tsm`): the real server, the real EHBP code, the
//! real evidence checker (with its TEST root, through `trust-verify-core`'s `test-roots` feature), a tiny fake model server
//! on loopback, and a Rust stand-in for the browser client. The TypeScript client against this same binary is
//! sdk/test/sealed-ai/geometer-gateway.test.ts.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use trust_gateway::boot::{BootOptions, boot};
use trust_gateway::config::{Config, TlsMode};
use trust_gateway::ehbp::{self, client_open, client_seal};
use trust_gateway::log::MemorySink;
use trust_gateway::policy::{Api, Decision, DecisionFuture, Phase, Policy, PolicyInput};
use trust_gateway::server::Running;
use trust_gateway::tsm_fake::{FakeTsm, testpki};

const API_KEY: &str = "gw-test-key-0123456789";
/// 27 Nov 2026 12:00 UTC: inside the test certificates' dates.
const NOW: i64 = 1_795_780_800;

// ---------------------------------------------------------------------------------------------
// A tiny fake model server (an OpenAI-compatible API on loopback)
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct ModelLog {
    /// Every request body the model server received (plaintext: it sits inside the "machine").
    bodies: Mutex<Vec<String>>,
}

/// "USE_TOOL:name" in the last user message makes the model answer with a tool call named `name`.
fn tool_wanted(text: &str) -> Option<String> {
    text.split("USE_TOOL:").nth(1).map(|r| r.split_whitespace().next().unwrap_or("").to_string())
}

async fn start_model() -> (String, Arc<ModelLog>) {
    let log = Arc::new(ModelLog::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let l2 = log.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let l3 = l2.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let l4 = l3.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        l4.bodies.lock().unwrap().push(String::from_utf8_lossy(&body).to_string());
                        Ok::<_, std::convert::Infallible>(model_answer(&path, &body))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tcp), svc).await;
            });
        }
    });
    (format!("http://{addr}/v1"), log)
}

fn sse(v: Value) -> String {
    format!("data: {v}\n\n")
}

fn model_answer(path: &str, body: &[u8]) -> hyper::Response<Full<Bytes>> {
    let json_resp = |v: Value| hyper::Response::builder().header("content-type", "application/json").body(Full::new(Bytes::from(v.to_string()))).unwrap();
    let sse_resp = |s: String| hyper::Response::builder().header("content-type", "text/event-stream").body(Full::new(Bytes::from(s))).unwrap();
    if path == "/v1/models" {
        return json_resp(json!({"object":"list","data":[{"id":"fake-model","object":"model"}]}));
    }
    let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let last_user = req["messages"].as_array().into_iter().flatten().chain(req["input"].as_array().into_iter().flatten()).rev().find(|m| m["role"] == "user").and_then(|m| m["content"].as_str()).unwrap_or("").to_string();
    let tool = tool_wanted(&last_user);
    let stream = req["stream"].as_bool().unwrap_or(false);
    let reply = format!("echo: {last_user}");
    if path == "/v1/responses" {
        let call = tool.map(|t| json!({"type":"function_call","id":"fc_1","call_id":"call_1","name":t,"arguments":"{\"amount\":9000}"}));
        let msg = json!({"type":"message","role":"assistant","content":[{"type":"output_text","text":reply}]});
        let output = vec![call.clone().unwrap_or(msg.clone())];
        let usage = json!({"input_tokens":21,"output_tokens":9,"total_tokens":30});
        if !stream {
            return json_resp(json!({"id":"resp_1","object":"response","status":"completed","output":output,"usage":usage}));
        }
        let mut s = String::new();
        s += &format!("event: response.created\n{}", sse(json!({"type":"response.created","response":{"id":"resp_1"}})));
        if let Some(c) = &call {
            s += &format!("event: response.output_item.added\n{}", sse(json!({"type":"response.output_item.added","item":{"type":"function_call","name":c["name"],"arguments":""}})));
            s += &format!("event: response.function_call_arguments.delta\n{}", sse(json!({"type":"response.function_call_arguments.delta","delta":"{\"amount\":9000}"})));
            s += &format!("event: response.output_item.done\n{}", sse(json!({"type":"response.output_item.done","item":c})));
        } else {
            s += &format!("event: response.output_text.delta\n{}", sse(json!({"type":"response.output_text.delta","delta":reply})));
        }
        s += &format!("event: response.completed\n{}", sse(json!({"type":"response.completed","response":{"id":"resp_1","output":output,"usage":usage}})));
        return sse_resp(s);
    }
    // Chat Completions
    let usage = json!({"prompt_tokens":11,"completion_tokens":7,"total_tokens":18});
    if !stream {
        let message = match &tool {
            Some(t) => json!({"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":t,"arguments":"{\"amount\":9000}"}}]}),
            None => json!({"role":"assistant","content":reply}),
        };
        return json_resp(json!({"id":"cmpl-1","object":"chat.completion","model":"fake-model","choices":[{"index":0,"message":message,"finish_reason": if tool.is_some() {"tool_calls"} else {"stop"}}],"usage":usage}));
    }
    let chunk = |delta: Value, finish: Value| sse(json!({"id":"cmpl-1","object":"chat.completion.chunk","model":"fake-model","choices":[{"index":0,"delta":delta,"finish_reason":finish}]}));
    let mut s = chunk(json!({"role":"assistant","content":""}), Value::Null);
    match &tool {
        Some(t) => {
            s += &chunk(json!({"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":t,"arguments":""}}]}), Value::Null);
            s += &chunk(json!({"tool_calls":[{"index":0,"function":{"arguments":"{\"amount\":"}}]}), Value::Null);
            s += &chunk(json!({"tool_calls":[{"index":0,"function":{"arguments":"9000}"}}]}), Value::Null);
            s += &chunk(json!({}), json!("tool_calls"));
        }
        None => {
            for w in reply.split(' ') {
                s += &chunk(json!({"content": format!("{w} ")}), Value::Null);
            }
            s += &chunk(json!({}), json!("stop"));
        }
    }
    if req["stream_options"]["include_usage"].as_bool().unwrap_or(false) {
        s += &sse(json!({"id":"cmpl-1","object":"chat.completion.chunk","model":"fake-model","choices":[],"usage":usage}));
    }
    s += "data: [DONE]\n\n";
    sse_resp(s)
}

// ---------------------------------------------------------------------------------------------
// The gateway under test
// ---------------------------------------------------------------------------------------------

struct Rig {
    gw: Running,
    sink: Arc<MemorySink>,
    model: Arc<ModelLog>,
}

struct DenyTool(&'static str);
impl Policy for DenyTool {
    fn check<'a>(&'a self, input: &'a PolicyInput<'a>) -> DecisionFuture<'a> {
        Box::pin(async move {
            if input.calls.iter().any(|c| c.name == self.0) {
                Decision::Deny { reason: format!("{} is not allowed here", self.0), code: "blocked-tool".into() }
            } else {
                Decision::Allow
            }
        })
    }
}

async fn rig_with(mode: TlsMode, policy: Option<Arc<dyn Policy>>, caps: &str, state_dir: Option<&std::path::Path>) -> Rig {
    let (upstream, model) = start_model().await;
    let mut toml = format!(
        "[server]\nlisten = \"127.0.0.1:0\"\n[upstream]\nurl = \"{upstream}\"\n[tsm]\nprovider = \"fake\"\n[[meter.models]]\nname = \"fake-model\"\ninput_micro_usd_per_mtok = 1500000\noutput_micro_usd_per_mtok = 6000000\n[[keys]]\nid = \"acme\"\nsha256 = \"{}\"\n{caps}\n",
        hex::encode(Sha256::digest(API_KEY.as_bytes()))
    );
    if let Some(d) = state_dir {
        toml += &format!("[meter]\nstate_dir = \"{}\"\n", d.display());
    }
    let mut config = Config::from_toml(&toml, &|_| None).unwrap();
    config.tls.mode = mode;
    let sink = Arc::new(MemorySink::default());
    let gw = boot(BootOptions { config, tsm: Box::new(FakeTsm::default()), sink: sink.clone(), policy, clock: Some(Box::new(|| NOW)) }).await.unwrap();
    Rig { gw, sink, model }
}

async fn rig() -> Rig {
    rig_with(TlsMode::External, None, "", None).await
}

// ---------------------------------------------------------------------------------------------
// A small HTTP client (plain, or TLS pinned by the attested key hash)
// ---------------------------------------------------------------------------------------------

struct Answer {
    status: StatusCode,
    headers: hyper::HeaderMap,
    body: Vec<u8>,
    /// SHA-256 of the SPKI of the certificate the TLS server presented, if TLS was used.
    seen_spki_sha256: Option<[u8; 32]>,
}

/// SubjectPublicKeyInfo of a DER certificate, using the checker's own DER reader.
fn spki_of(cert: &[u8]) -> Vec<u8> {
    use trust_verify_core::der::{SEQUENCE, expect, read};
    let (c, _) = expect(cert, SEQUENCE).unwrap();
    let (tbs, _) = expect(c.value, SEQUENCE).unwrap();
    let mut cur = tbs.value;
    if cur[0] == 0xA0 {
        cur = read(cur).unwrap().1; // version
    }
    for _ in 0..5 {
        cur = read(cur).unwrap().1; // serial, signature, issuer, validity, subject
    }
    read(cur).unwrap().0.raw.to_vec()
}

/// Accepts any certificate and records its key hash: the test then compares it with the hash the hardware report vouches for.
#[derive(Debug)]
struct Recording(Mutex<Option<[u8; 32]>>);
impl rustls::client::danger::ServerCertVerifier for Recording {
    fn verify_server_cert(&self, end_entity: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>], _: &rustls::pki_types::ServerName<'_>, _: &[u8], _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = Some(Sha256::digest(spki_of(end_entity)).into());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &rustls::crypto::ring::default_provider().signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &rustls::crypto::ring::default_provider().signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

async fn http(rig: &Rig, tls: bool, method: Method, path: &str, headers: &[(&str, &str)], body: Vec<u8>) -> Answer {
    let tcp = tokio::net::TcpStream::connect(rig.gw.addr).await.unwrap();
    let mut b = Request::builder().method(method).uri(path).header("host", "gateway.test");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let req = b.body(Full::new(Bytes::from(body))).unwrap();
    macro_rules! go {
        ($io:expr) => {{
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new($io)).await.unwrap();
            tokio::spawn(conn);
            let res = sender.send_request(req).await.unwrap();
            let (parts, body) = res.into_parts();
            (parts.status, parts.headers, body.collect().await.unwrap().to_bytes().to_vec())
        }};
    }
    if tls {
        let verifier = Arc::new(Recording(Mutex::new(None)));
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider())).with_safe_default_protocol_versions().unwrap().dangerous().with_custom_certificate_verifier(verifier.clone()).with_no_client_auth();
        let stream = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect("localhost".try_into().unwrap(), tcp).await.unwrap();
        let (status, headers, body) = go!(stream);
        let seen = *verifier.0.lock().unwrap();
        Answer { status, headers, body, seen_spki_sha256: seen }
    } else {
        let (status, headers, body) = go!(tcp);
        Answer { status, headers, body, seen_spki_sha256: None }
    }
}

async fn get(rig: &Rig, path: &str) -> Answer {
    http(rig, false, Method::GET, path, &[], vec![]).await
}

/// What the client keeps from sealing a request, to open the answer.
struct Sent {
    enc: String,
    secret: [u8; 32],
}

async fn hpke_public(rig: &Rig) -> [u8; 32] {
    let a = get(rig, "/.well-known/hpke-keys").await;
    assert_eq!(a.headers["content-type"], ehbp::KEYS_MEDIA_TYPE);
    a.body[3..35].try_into().unwrap()
}

/// POST a sealed chat. Returns the raw answer and the context to open it.
async fn chat_raw(rig: &Rig, api_path: &str, body: &Value, key: Option<&str>, to: Option<[u8; 32]>) -> (Answer, Sent) {
    let public = match to {
        Some(p) => p,
        None => hpke_public(rig).await,
    };
    let (enc, framed, secret) = client_seal(&public, body.to_string().as_bytes());
    let auth = format!("Bearer {}", key.unwrap_or(API_KEY));
    let a = http(rig, false, Method::POST, api_path, &[("authorization", &auth), (ehbp::HEADER_ENCAPSULATED_KEY, &enc), ("content-type", "application/json")], framed).await;
    (a, Sent { enc, secret })
}

/// POST a sealed chat and open the answer (the answer must be sealed).
async fn chat(rig: &Rig, api_path: &str, body: &Value) -> (StatusCode, String) {
    let (a, sent) = chat_raw(rig, api_path, body, None, None).await;
    let nonce = a.headers.get(ehbp::HEADER_RESPONSE_NONCE).unwrap_or_else(|| panic!("answer {} is not sealed: {}", a.status, String::from_utf8_lossy(&a.body))).to_str().unwrap().to_string();
    (a.status, String::from_utf8(client_open(&sent.secret, &sent.enc, &nonce, &a.body)).unwrap())
}

fn user(text: &str) -> Value {
    json!({"model":"fake-model","messages":[{"role":"user","content":text}]})
}

fn all_logs(rig: &Rig) -> String {
    rig.sink.lines().join("\n")
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

/// The whole trust path in Rust: evidence over pinned TLS, the real checker (test root), then a sealed chat.
#[tokio::test]
async fn evidence_verifies_with_the_real_checker_and_the_tls_key_is_the_attested_one() {
    let r = rig_with(TlsMode::SelfSigned, None, "", None).await;
    let att = http(&r, true, Method::GET, "/.well-known/geometer-attestation", &[], vec![]).await;
    assert_eq!(att.status, 200);
    let keys = http(&r, true, Method::GET, "/.well-known/hpke-keys", &[], vec![]).await;
    let seen = att.seen_spki_sha256.expect("TLS was used");

    let request = json!({
        "provider": "geometer",
        "evidence": String::from_utf8(att.body.clone()).unwrap(),
        "cert_chain_pem": testpki::CERT_CHAIN_PEM,
        "vcek_der_b64": base64_std(testpki::VCEK_DER),
        "expected_measurement": hex::encode([0xab; 48]),
        "tls_key_sha256": hex::encode(seen), // the key of the connection we are on
        "hpke_keys_b64": base64_std(&keys.body),
        "now_unix": NOW,
    });
    let result: Value = serde_json::from_slice(&trust_verify_core::request::run(request.to_string().as_bytes())).unwrap();
    assert_eq!(result["verdict"], "verified", "{result}");
    assert_eq!(result["provider"], "geometer");
    assert_eq!(result["hpke_public_key"], hex::encode(&keys.body[3..35]));
    assert_eq!(result["tls_key_sha256"], hex::encode(seen));
    r.gw.shutdown().await;
}

fn base64_std(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

#[tokio::test]
async fn a_different_machines_tls_key_would_not_match_the_attestation() {
    // The check the browser makes when it pins the hash: the hash in the request is the attested one only for the real key.
    let r = rig_with(TlsMode::SelfSigned, None, "", None).await;
    let att = http(&r, true, Method::GET, "/.well-known/geometer-attestation", &[], vec![]).await;
    let keys = http(&r, true, Method::GET, "/.well-known/hpke-keys", &[], vec![]).await;
    let request = json!({
        "provider": "geometer", "evidence": String::from_utf8(att.body).unwrap(), "cert_chain_pem": testpki::CERT_CHAIN_PEM,
        "vcek_der_b64": base64_std(testpki::VCEK_DER), "expected_measurement": hex::encode([0xab; 48]),
        "tls_key_sha256": hex::encode([9u8; 32]), "hpke_keys_b64": base64_std(&keys.body), "now_unix": NOW,
    });
    let result: Value = serde_json::from_slice(&trust_verify_core::request::run(request.to_string().as_bytes())).unwrap();
    assert_eq!(result["verdict"], "invalid");
    assert!(result["checks"].as_array().unwrap().iter().any(|c| c["name"] == "tls-key-binding" && c["result"] == "fail"));
    assert!(result["hpke_public_key"].is_null());
    r.gw.shutdown().await;
}

#[tokio::test]
async fn json_chat_is_sealed_both_ways_and_the_model_saw_plaintext_only_on_loopback() {
    let r = rig().await;
    let (status, text) = chat(&r, "/v1/chat/completions", &user("my secret number 482913")).await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "echo: my secret number 482913");
    assert!(r.model.bodies.lock().unwrap().iter().any(|b| b.contains("482913")), "the model server got the plaintext");
    r.gw.shutdown().await;
}

#[tokio::test]
async fn a_streamed_chat_arrives_as_sealed_frames_event_by_event_and_the_usage_chunk_is_hidden() {
    let r = rig().await;
    let mut body = user("hello streamed world");
    body["stream"] = json!(true);
    let (a, sent) = chat_raw(&r, "/v1/chat/completions", &body, None, None).await;
    assert_eq!(a.headers["content-type"], "text/event-stream");
    // One frame per event: count the length prefixes.
    let (mut at, mut frames) = (0, 0);
    while at < a.body.len() {
        at += 4 + u32::from_be_bytes(a.body[at..at + 4].try_into().unwrap()) as usize;
        frames += 1;
    }
    assert!(frames >= 6, "expected one frame per SSE event, got {frames}");
    let text = String::from_utf8(client_open(&sent.secret, &sent.enc, a.headers[ehbp::HEADER_RESPONSE_NONCE].to_str().unwrap(), &a.body)).unwrap();
    assert!(text.contains("hello") && text.contains("streamed") && text.trim_end().ends_with("data: [DONE]"), "{text}");
    assert!(!text.contains("\"usage\""), "the client did not ask for usage, so the gateway's usage chunk is hidden");
    // The model server was asked for usage even though the client did not ask.
    assert!(r.model.bodies.lock().unwrap().iter().any(|b| b.contains("include_usage")));
    r.gw.shutdown().await;
}

#[tokio::test]
async fn a_client_that_asks_for_stream_usage_gets_it() {
    let r = rig().await;
    let mut body = user("hi");
    body["stream"] = json!(true);
    body["stream_options"] = json!({"include_usage": true});
    let (_, text) = chat(&r, "/v1/chat/completions", &body).await;
    assert!(text.contains("\"usage\""), "{text}");
    r.gw.shutdown().await;
}

#[tokio::test]
async fn the_responses_api_works_json_and_streamed() {
    let r = rig().await;
    let (s, text) = chat(&r, "/v1/responses", &json!({"model":"fake-model","input":[{"role":"user","content":"hello responses"}]})).await;
    assert_eq!(s, 200);
    assert!(text.contains("echo: hello responses"));
    let (_, text) = chat(&r, "/v1/responses", &json!({"model":"fake-model","stream":true,"input":[{"role":"user","content":"streamed responses"}]})).await;
    assert!(text.contains("response.completed") && text.contains("echo: streamed responses"), "{text}");
    // Usage came from the Responses shape (input_tokens/output_tokens): 21 + 9 per call, two calls.
    assert_eq!(r.gw.state.meter.used("acme").0, 60);
    r.gw.shutdown().await;
}

#[tokio::test]
async fn usage_is_metered_in_integer_micro_usd_from_the_model_servers_own_counts() {
    let r = rig().await;
    chat(&r, "/v1/chat/completions", &user("one")).await;
    chat(&r, "/v1/chat/completions", &user("two")).await;
    // 11 in + 7 out per call: tokens 18 each; money = ceil((11*1.5M + 7*6M)/1M) = ceil(58.5) = 59 each.
    assert_eq!(r.gw.state.meter.used("acme"), (36, 118));
    let line = r.sink.lines().into_iter().find(|l| l.contains("\"event\":\"chat\"")).unwrap();
    let v: Value = serde_json::from_str(&line).unwrap();
    assert_eq!((v["key"].as_str(), v["model"].as_str(), v["prompt_tokens"].as_u64(), v["completion_tokens"].as_u64(), v["cost_micro_usd"].as_u64(), v["status"].as_str()), (Some("acme"), Some("fake-model"), Some(11), Some(7), Some(59), Some("ok")));
    r.gw.shutdown().await;
}

#[tokio::test]
async fn a_cap_stops_the_next_call_before_anything_is_opened() {
    let r = rig_with(TlsMode::External, None, "monthly_token_cap = 20", None).await;
    assert_eq!(chat(&r, "/v1/chat/completions", &user("first")).await.0, 200); // 18 tokens: under the cap
    assert_eq!(chat(&r, "/v1/chat/completions", &user("second")).await.0, 200); // 36: now over
    let (a, _) = chat_raw(&r, "/v1/chat/completions", &user("third"), None, None).await;
    assert_eq!(a.status, 429);
    assert!(a.headers.get(ehbp::HEADER_RESPONSE_NONCE).is_none(), "a pre-open refusal is plain");
    assert!(String::from_utf8_lossy(&a.body).contains("monthly-token-cap-reached"));
    assert_eq!(r.model.bodies.lock().unwrap().len(), 2, "the capped call never reached the model");
    r.gw.shutdown().await;
}

#[tokio::test]
async fn keys_are_required_and_a_wrong_key_is_refused_without_reading_the_body() {
    let r = rig().await;
    let public = hpke_public(&r).await;
    let (a, _) = chat_raw(&r, "/v1/chat/completions", &user("x"), Some("not-the-key"), Some(public)).await;
    assert_eq!(a.status, 401);
    let (enc, framed, _) = client_seal(&public, b"{}");
    let none = http(&r, false, Method::POST, "/v1/chat/completions", &[(ehbp::HEADER_ENCAPSULATED_KEY, &enc)], framed).await;
    assert_eq!(none.status, 401);
    assert_eq!(get(&r, "/v1/models").await.status, 401);
    assert!(r.model.bodies.lock().unwrap().is_empty());
    r.gw.shutdown().await;
}

#[tokio::test]
async fn a_body_that_is_not_sealed_is_refused_and_never_forwarded() {
    let r = rig().await;
    let auth = format!("Bearer {API_KEY}");
    // Plain JSON, no header.
    let a = http(&r, false, Method::POST, "/v1/chat/completions", &[("authorization", &auth), ("content-type", "application/json")], user("PLAIN SECRET").to_string().into_bytes()).await;
    assert_eq!(a.status, 400);
    assert!(String::from_utf8_lossy(&a.body).contains("not-sealed"));
    // Plain JSON with a made-up header.
    let fake_enc = "ab".repeat(32);
    let a = http(&r, false, Method::POST, "/v1/chat/completions", &[("authorization", &auth), (ehbp::HEADER_ENCAPSULATED_KEY, &fake_enc)], user("PLAIN SECRET").to_string().into_bytes()).await;
    assert_eq!(a.status, 400);
    assert!(r.model.bodies.lock().unwrap().is_empty(), "nothing plain reached the model server");
    r.gw.shutdown().await;
}

#[tokio::test]
async fn sealing_to_a_stale_key_gets_the_422_key_config_problem_with_no_nonce() {
    let r = rig().await;
    let other = trust_gateway::ehbp::HpkeKeys::generate();
    let (a, _) = chat_raw(&r, "/v1/chat/completions", &user("x"), None, Some(other.public)).await;
    assert_eq!(a.status, 422);
    assert!(a.headers.get(ehbp::HEADER_RESPONSE_NONCE).is_none());
    assert_eq!(a.headers["content-type"], "application/problem+json");
    assert_eq!(serde_json::from_slice::<Value>(&a.body).unwrap()["type"], ehbp::PROBLEM_KEY_CONFIG);
    assert!(r.model.bodies.lock().unwrap().is_empty());
    r.gw.shutdown().await;
}

#[tokio::test]
async fn errors_after_opening_are_sealed_too() {
    let r = rig().await;
    let (a, sent) = chat_raw(&r, "/v1/chat/completions", &json!("not an object"), None, None).await;
    // A JSON string is valid JSON, so this reaches the model server; use a body that is not JSON at all.
    let _ = (a, sent);
    let public = hpke_public(&r).await;
    let (enc, framed, secret) = client_seal(&public, b"this is not json, it mentions SECRETWORD");
    let auth = format!("Bearer {API_KEY}");
    let a = http(&r, false, Method::POST, "/v1/chat/completions", &[("authorization", &auth), (ehbp::HEADER_ENCAPSULATED_KEY, &enc)], framed).await;
    assert_eq!(a.status, 400);
    let nonce = a.headers[ehbp::HEADER_RESPONSE_NONCE].to_str().unwrap();
    assert!(String::from_utf8(client_open(&secret, &enc, nonce, &a.body)).unwrap().contains("bad-json"));
    assert!(!String::from_utf8_lossy(&a.body).contains("SECRETWORD"));
    r.gw.shutdown().await;
}

#[tokio::test]
async fn models_and_health_and_unknown_paths() {
    let r = rig().await;
    let auth = format!("Bearer {API_KEY}");
    let m = http(&r, false, Method::GET, "/v1/models", &[("authorization", &auth)], vec![]).await;
    assert_eq!((m.status.as_u16(), serde_json::from_slice::<Value>(&m.body).unwrap()["data"][0]["id"].clone()), (200, json!("fake-model")));
    assert_eq!(get(&r, "/healthz").await.status, 200);
    assert_eq!(get(&r, "/v1/other").await.status, 404);
    assert_eq!(http(&r, false, Method::GET, "/v1/chat/completions", &[], vec![]).await.status, 405);
    let att = get(&r, "/.well-known/geometer-attestation?nonce=abcdef").await;
    assert_eq!(att.status, 200);
    assert_eq!(get(&r, "/.well-known/geometer-attestation?x=1").await.status, 400);
    let v: Value = serde_json::from_slice(&att.body).unwrap();
    assert_eq!(v["format"], "https://geometer.dev/trust/predicate/sev-snp-guest/v1");
    assert_eq!(v["certs"].as_array().unwrap().len(), 3);
    r.gw.shutdown().await;
}

#[tokio::test]
async fn no_prompt_completion_tool_argument_or_key_reaches_the_log_sink() {
    let r = rig_with(TlsMode::External, Some(Arc::new(DenyTool("wire_money"))), "", None).await;
    let mut streamed = user("my secret number 482913");
    streamed["stream"] = json!(true);
    chat(&r, "/v1/chat/completions", &user("my secret number 482913")).await;
    chat(&r, "/v1/chat/completions", &streamed).await;
    chat(&r, "/v1/chat/completions", &user("USE_TOOL:wire_money please 482913")).await; // denied
    chat(&r, "/v1/chat/completions", &user("USE_TOOL:lookup now")).await; // allowed
    let _ = chat_raw(&r, "/v1/chat/completions", &user("x"), Some("wrong-key-value"), None).await;
    let logs = all_logs(&r);
    for forbidden in ["482913", "my secret", "echo:", "wire_money", "lookup", "9000", API_KEY, "wrong-key-value", "SECRET"] {
        assert!(!logs.contains(forbidden), "`{forbidden}` is in the log: {logs}");
    }
    assert!(logs.contains("\"event\":\"chat\"") && logs.contains("\"event\":\"decision\"") && logs.contains("\"event\":\"refused\""));
    r.gw.shutdown().await;
}

#[tokio::test]
async fn a_deny_policy_blocks_tool_calls_in_requests_and_answers_and_the_blocked_call_never_leaves() {
    let r = rig_with(TlsMode::External, Some(Arc::new(DenyTool("wire_money"))), "", None).await;
    // 1. In the request: an earlier assistant tool call in the history.
    let history = json!({"model":"fake-model","messages":[{"role":"user","content":"hi"},{"role":"assistant","tool_calls":[{"id":"c","type":"function","function":{"name":"wire_money","arguments":"{\"usd\":1}"}}]},{"role":"tool","tool_call_id":"c","content":"done"}]});
    let (s, text) = chat(&r, "/v1/chat/completions", &history).await;
    assert_eq!(s, 403);
    assert!(text.contains("blocked-tool") && text.contains("wire_money is not allowed here"), "{text}");
    assert!(r.model.bodies.lock().unwrap().is_empty(), "a denied request is not forwarded");
    // 2. In a complete answer.
    let (s, text) = chat(&r, "/v1/chat/completions", &user("USE_TOOL:wire_money")).await;
    assert_eq!(s, 403);
    assert!(text.contains("blocked-tool") && !text.contains("9000"), "the call's arguments never leave: {text}");
    // 3. In a streamed answer: the tool-call fragments are held and dropped; an error event ends the stream.
    let mut streamed = user("USE_TOOL:wire_money");
    streamed["stream"] = json!(true);
    let (s, text) = chat(&r, "/v1/chat/completions", &streamed).await;
    assert_eq!(s, 200);
    assert!(text.contains("policy_denied") && text.contains("blocked-tool"), "{text}");
    assert!(!text.contains("wire_money\"") && !text.contains("9000") && !text.contains("tool_calls"), "no part of the denied call leaves: {text}");
    // 4. The Responses API, complete and streamed.
    let (s, text) = chat(&r, "/v1/responses", &json!({"model":"fake-model","input":[{"role":"user","content":"USE_TOOL:wire_money"}]})).await;
    assert_eq!(s, 403, "{text}");
    let (_, text) = chat(&r, "/v1/responses", &json!({"model":"fake-model","stream":true,"input":[{"role":"user","content":"USE_TOOL:wire_money"}]})).await;
    assert!(text.contains("policy_denied") && !text.contains("9000") && !text.contains("response.completed"), "{text}");
    // 5. An allowed tool passes, streamed: the held fragments are released in order, complete.
    let mut ok = user("USE_TOOL:lookup");
    ok["stream"] = json!(true);
    let (s, text) = chat(&r, "/v1/chat/completions", &ok).await;
    assert_eq!(s, 200);
    assert!(text.contains("lookup") && text.contains("9000") && !text.contains("policy_denied"), "{text}");
    let (_, text) = chat(&r, "/v1/responses", &json!({"model":"fake-model","stream":true,"input":[{"role":"user","content":"USE_TOOL:lookup"}]})).await;
    assert!(text.contains("lookup") && text.contains("response.completed"), "{text}");
    // The model that ran for a denied answer is still metered (it did the work).
    assert!(r.gw.state.meter.used("acme").0 > 0);
    r.gw.shutdown().await;
}

#[tokio::test]
async fn decision_records_hold_fingerprints_a_code_and_a_signature_that_verifies_against_the_attested_key() {
    let r = rig_with(TlsMode::External, Some(Arc::new(DenyTool("wire_money"))), "", None).await;
    chat(&r, "/v1/chat/completions", &user("USE_TOOL:wire_money")).await;
    let line = r.sink.lines().into_iter().find(|l| l.contains("\"event\":\"decision\"")).expect("a decision record");
    let mut v: Value = serde_json::from_str(&line).unwrap();
    let sig = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.decode(v.as_object_mut().unwrap().remove("sig").unwrap().as_str().unwrap()).unwrap()
    };
    assert_eq!((v["allowed"].as_bool(), v["code"].as_str(), v["phase"].as_str(), v["key"].as_str()), (Some(false), Some("blocked-tool"), Some("response"), Some("acme")));
    assert_eq!(v["spki_sha256"], hex::encode(r.gw.state.boot.spki_sha256), "the key hash that is in the hardware report");
    // The signature verifies with the boot key whose hash the report binds.
    let spki = r.gw.state.boot.spki_der();
    assert_eq!(Sha256::digest(&spki).as_slice(), r.gw.state.boot.spki_sha256);
    let point = &spki[spki.len() - 65..];
    ring_verify::signature::UnparsedPublicKey::new(&ring_verify::signature::ECDSA_P256_SHA256_ASN1, point).verify(v.to_string().as_bytes(), &sig).expect("the record's signature verifies");
    r.gw.shutdown().await;
}

#[tokio::test]
async fn a_policy_that_cannot_answer_denies() {
    struct Down;
    impl Policy for Down {
        fn check<'a>(&'a self, _: &'a PolicyInput<'a>) -> Pin<Box<dyn Future<Output = Decision> + Send + 'a>> {
            Box::pin(async { Decision::Deny { reason: "the Guard is down".into(), code: "policy-unavailable".into() } })
        }
    }
    let r = rig_with(TlsMode::External, Some(Arc::new(Down)), "", None).await;
    assert_eq!(chat(&r, "/v1/chat/completions", &user("USE_TOOL:anything")).await.0, 403);
    // A plain chat has no tool calls, so the Guard is not asked and it is not blocked.
    assert_eq!(chat(&r, "/v1/chat/completions", &user("just talking")).await.0, 200);
    let _ = (Phase::Request, Api::Chat);
    r.gw.shutdown().await;
}

#[tokio::test]
async fn counters_are_written_to_the_state_dir_and_hold_no_content() {
    let dir = tempfile::tempdir().unwrap();
    let r = rig_with(TlsMode::External, None, "", Some(dir.path())).await;
    chat(&r, "/v1/chat/completions", &user("private words 77")).await;
    let file = std::fs::read_to_string(dir.path().join("usage.json")).unwrap();
    assert!(file.contains("acme") && !file.contains("private") && !file.contains("77"), "{file}");
    r.gw.shutdown().await;
}

#[tokio::test]
async fn the_gateway_refuses_to_serve_without_evidence() {
    struct NoTsm;
    impl trust_gateway::tsm::TsmProvider for NoTsm {
        fn quote(&self, _: &trust_gateway::tsm::ReportData) -> Result<trust_gateway::tsm::Quote, trust_gateway::tsm::TsmError> {
            Err(trust_gateway::tsm::TsmError("no TSM here".into()))
        }
        fn name(&self) -> &'static str {
            "none"
        }
    }
    let config = Config::from_toml("[server]\nlisten = \"127.0.0.1:0\"\n", &|_| None).unwrap();
    let err = boot(BootOptions { config, tsm: Box::new(NoTsm), sink: Arc::new(MemorySink::default()), policy: None, clock: None }).await.err().expect("must not serve");
    assert!(err.contains("not serving"), "{err}");
}
