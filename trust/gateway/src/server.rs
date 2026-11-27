//! The HTTP side: routing, sealing, forwarding, metering and the Guard hook.
//!
//! Endpoints (README.md has the contract):
//! - `GET /.well-known/geometer-attestation` and `GET /.well-known/hpke-keys`: public evidence, no key needed.
//! - `GET /v1/models`: needs an API key; forwarded to the model server (a model list is not secret, so plain JSON).
//! - `POST /v1/chat/completions` and `POST /v1/responses`: needs an API key and an EHBP-sealed body. A body that is not
//!   sealed is refused and never forwarded (nothing in plain text may reach the model server on the caller's say-so
//!   alone: the whole point of this machine is that chat text exists only inside it).
//!
//! Order for a chat call, and why: (1) the API key, from headers only, before any body is read; (2) the monthly cap;
//! (3) the sealed body, read within a size limit and opened; from here every answer is sealed, errors included (EHBP
//! 5.1), so nothing about the chat, not even an error message that quotes it, leaves in plain text; (4) the Guard
//! hook on tool calls in the request; (5) the loopback call to the model server; (6) the Guard hook on tool calls in
//! the answer (a streamed answer holds tool-call fragments back until the decision, and lets plain text through);
//! (7) sealing the answer frame by frame; (8) metering from the model server's `usage`.
//!
//! Nothing here logs a body, a prompt, a completion, a tool argument or a key: see log.rs for the only fields.

use crate::config::{Config, TlsMode, parse_http_url};
use crate::ehbp::{self, HEADER_ENCAPSULATED_KEY, HEADER_RESPONSE_NONCE, KEYS_MEDIA_TYPE, OpenError, OpenedRequest, ResponseSealer};
use crate::keys::BootKeys;
use crate::log::{CallLog, Logger};
use crate::meter::{self, CapReached, KeyEntry, Keys, Meter};
use crate::policy::{self, Api, ChatToolAccumulator, Decision, DecisionRecord, Phase, Policy, PolicyInput, ToolCall};
use crate::sse::{self, EventSplitter};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, channel::Channel};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode, header};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub type Body = BoxBody<Bytes, Infallible>;

/// Everything a request handler needs. Built once at boot.
pub struct AppState {
    pub config: Config,
    pub keys: Keys,
    pub meter: Meter,
    pub boot: BootKeys,
    /// The attestation document, served as is.
    pub evidence_json: String,
    pub policy: Arc<dyn Policy>,
    pub logger: Logger,
    client: Client<HttpConnector, Full<Bytes>>,
    upstream_base: String,
    permits: Arc<tokio::sync::Semaphore>,
    decision_seq: AtomicU64,
}

impl AppState {
    pub fn new(config: Config, meter: Meter, boot: BootKeys, evidence_json: String, policy: Arc<dyn Policy>, logger: Logger) -> Result<AppState, String> {
        let (host, port, path) = parse_http_url(&config.upstream.url)?;
        let host = if host.contains(':') { format!("[{host}]") } else { host };
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        Ok(AppState {
            keys: Keys::new(&config.keys),
            permits: Arc::new(tokio::sync::Semaphore::new(config.limits.max_concurrent)),
            client: Client::builder(TokioExecutor::new()).build(connector),
            upstream_base: format!("http://{host}:{port}{path}"),
            config,
            meter,
            boot,
            evidence_json,
            policy,
            logger,
            decision_seq: AtomicU64::new(0),
        })
    }
}

// --- small response helpers ---------------------------------------------------------------------

fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into()).map_err(|never| match never {}).boxed()
}

fn plain_json(status: StatusCode, v: Value) -> Response<Body> {
    Response::builder().status(status).header(header::CONTENT_TYPE, "application/json").header(header::CACHE_CONTROL, "no-store").body(full(v.to_string())).expect("static parts")
}

/// A plain (unsealed) error, used only before a body has been opened.
fn plain_error(status: StatusCode, kind: &str, code: &str, message: &str) -> Response<Body> {
    plain_json(status, json!({ "error": { "message": message, "type": kind, "code": code } }))
}

/// EHBP 5.4.2: a stale key configuration is a 422 problem document WITHOUT a response nonce, so the client re-verifies and resends.
fn key_config_mismatch() -> Response<Body> {
    Response::builder()
        .status(StatusCode::UNPROCESSABLE_ENTITY)
        .header(header::CONTENT_TYPE, "application/problem+json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(full(json!({ "type": ehbp::PROBLEM_KEY_CONFIG, "title": "key configuration mismatch", "status": 422 }).to_string()))
        .expect("static parts")
}

/// A sealed answer in one go: status, content type, the whole body in frames.
fn sealed_response(opened: &OpenedRequest, status: StatusCode, content_type: &str, body: &[u8]) -> Response<Body> {
    let mut sealer = opened.sealer();
    let framed = sealer.seal_all(body);
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .header(HEADER_RESPONSE_NONCE, sealer.nonce_hex())
        .body(full(framed))
        .expect("static parts")
}

fn sealed_error(opened: &OpenedRequest, status: StatusCode, kind: &str, code: &str, message: &str) -> Response<Body> {
    sealed_response(opened, status, "application/json", json!({ "error": { "message": message, "type": kind, "code": code } }).to_string().as_bytes())
}

// --- routing ------------------------------------------------------------------------------------

pub async fn handle(state: Arc<AppState>, req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().trim_end_matches('/').to_string();
    let res = match (method.clone(), path.as_str()) {
        (Method::GET, "/.well-known/geometer-attestation") => {
            // A `nonce` query is accepted and ignored: REPORT_DATA is full (TLS key hash and HPKE key), so a client
            // nonce cannot be bound yet (Deferred D16). Anything else in the query is refused.
            let q = req.uri().query().unwrap_or("");
            if !q.is_empty() && !(q.starts_with("nonce=") && q[6..].bytes().all(|b| b.is_ascii_hexdigit()) && !q.contains('&')) {
                plain_error(StatusCode::BAD_REQUEST, "invalid_request_error", "bad-query", "only an optional hex nonce is accepted")
            } else {
                Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, "application/json").header(header::CACHE_CONTROL, "no-store").body(full(state.evidence_json.clone())).expect("static parts")
            }
        }
        (Method::GET, "/.well-known/hpke-keys") => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, KEYS_MEDIA_TYPE)
            .header(header::CACHE_CONTROL, "no-store")
            .body(full(state.boot.hpke.key_config()))
            .expect("static parts"),
        (Method::GET, "/healthz") => plain_json(StatusCode::OK, json!({ "ok": true })),
        (Method::GET, "/v1/models") => models(&state, &req).await,
        (Method::POST, "/v1/chat/completions") => chat(state, req, Api::Chat).await,
        (Method::POST, "/v1/responses") => chat(state, req, Api::Responses).await,
        (_, "/.well-known/geometer-attestation" | "/.well-known/hpke-keys" | "/healthz" | "/v1/models" | "/v1/chat/completions" | "/v1/responses") => {
            plain_error(StatusCode::METHOD_NOT_ALLOWED, "invalid_request_error", "method-not-allowed", "this path does not take that method")
        }
        _ => plain_error(StatusCode::NOT_FOUND, "invalid_request_error", "not-found", "no such endpoint"),
    };
    Ok(res)
}

/// Authenticates from the headers. On failure returns the plain 401 to send (and logs the refusal).
fn authenticate<'a>(state: &'a AppState, headers: &header::HeaderMap) -> Result<&'a KeyEntry, Response<Body>> {
    let token = meter::bearer(headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()));
    match token.and_then(|t| state.keys.authenticate(t)) {
        Some(k) => Ok(k),
        None => {
            state.logger.refused("", "unauthorized", 401);
            Err(plain_error(StatusCode::UNAUTHORIZED, "authentication_error", "unauthorized", "send a valid API key as `Authorization: Bearer <key>`"))
        }
    }
}

async fn models(state: &Arc<AppState>, req: &Request<Incoming>) -> Response<Body> {
    if let Err(r) = authenticate(state, req.headers()) {
        return r;
    }
    let uri = format!("{}/models", state.upstream_base);
    let upstream = Request::builder().method(Method::GET).uri(uri).header(header::ACCEPT, "application/json").body(Full::new(Bytes::new())).expect("valid request");
    match tokio::time::timeout(Duration::from_millis(state.config.upstream.timeout_ms), state.client.request(upstream)).await {
        Ok(Ok(r)) => {
            let status = r.status();
            match Limited::new(r.into_body(), 1 << 20).collect().await {
                Ok(b) => plain_json_bytes(status, b.to_bytes()),
                Err(_) => plain_error(StatusCode::BAD_GATEWAY, "api_error", "upstream-unreadable", "the model server's answer could not be read"),
            }
        }
        _ => plain_error(StatusCode::BAD_GATEWAY, "api_error", "upstream-unreachable", "the model server could not be reached"),
    }
}

fn plain_json_bytes(status: StatusCode, bytes: Bytes) -> Response<Body> {
    Response::builder().status(status).header(header::CONTENT_TYPE, "application/json").header(header::CACHE_CONTROL, "no-store").body(full(bytes)).expect("static parts")
}

// --- chat ---------------------------------------------------------------------------------------

/// `usage` in the shapes both APIs use: Chat Completions `prompt_tokens`/`completion_tokens`, Responses
/// `input_tokens`/`output_tokens`, at the top level or under `response` (the Responses `completed` event).
pub fn usage_of(v: &Value) -> Option<(u64, u64)> {
    let u = [v.get("usage"), v.pointer("/response/usage")].into_iter().flatten().find(|u| u.is_object())?;
    let p = u.get("prompt_tokens").or_else(|| u.get("input_tokens"))?.as_u64()?;
    let c = u.get("completion_tokens").or_else(|| u.get("output_tokens")).and_then(Value::as_u64).unwrap_or(0);
    Some((p, c))
}

fn estimate_tokens(bytes: usize) -> u64 {
    (bytes as u64).div_ceil(4)
}

async fn chat(state: Arc<AppState>, req: Request<Incoming>, api: Api) -> Response<Body> {
    let started = Instant::now();
    // 1. Who: headers only.
    let key = match authenticate(&state, req.headers()) {
        Ok(k) => k.clone(),
        Err(r) => return r,
    };
    // Calls in flight are bounded (a model server has finite memory); a refusal is plain because nothing was opened.
    let Ok(permit) = state.permits.clone().try_acquire_owned() else {
        state.logger.refused(&key.id, "busy", 503);
        return plain_error(StatusCode::SERVICE_UNAVAILABLE, "api_error", "busy", "too many calls at once; try again in a moment");
    };
    // 2. The cap.
    if let Err(why) = state.meter.check(&key) {
        let code = if why == CapReached::Tokens { "monthly-token-cap-reached" } else { "monthly-cap-reached" };
        state.logger.refused(&key.id, code, 429);
        return plain_error(StatusCode::TOO_MANY_REQUESTS, "insufficient_quota", code, "this key has reached its monthly limit");
    }
    // 3. The sealed body.
    let Some(enc) = req.headers().get(HEADER_ENCAPSULATED_KEY).and_then(|v| v.to_str().ok()).map(str::to_string) else {
        state.logger.refused(&key.id, "not-sealed", 400);
        return plain_error(StatusCode::BAD_REQUEST, "invalid_request_error", "not-sealed", "this gateway accepts sealed (EHBP) bodies only; use sealedFetch() from @geometer/trust/sealed-ai");
    };
    let body = match Limited::new(req.into_body(), state.config.limits.max_request_bytes).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            state.logger.refused(&key.id, "body-too-large-or-unreadable", 413);
            return plain_error(StatusCode::PAYLOAD_TOO_LARGE, "invalid_request_error", "body-too-large", "the sealed request body is too large or could not be read");
        }
    };
    let opened = match state.boot.hpke.open_request(&enc, &body, state.config.limits.max_request_bytes) {
        Ok(o) => o,
        Err(e) => {
            let (status, code) = match e {
                OpenError::KeyMismatch => {
                    state.logger.refused(&key.id, "key-config-mismatch", 422);
                    return key_config_mismatch();
                }
                OpenError::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "body-too-large"),
                _ => (StatusCode::BAD_REQUEST, "not-sealed"),
            };
            state.logger.refused(&key.id, code, status.as_u16());
            return plain_error(status, "invalid_request_error", code, "the request body is not a valid sealed (EHBP) body");
        }
    };
    // From here on every answer is sealed.
    let mut json_body: Value = match serde_json::from_slice(&opened.plaintext) {
        Ok(v) => v,
        Err(_) => return sealed_error(&opened, StatusCode::BAD_REQUEST, "invalid_request_error", "bad-json", "the request is not valid JSON"),
    };
    let model = json_body.get("model").and_then(Value::as_str).unwrap_or("").to_string();
    let stream = json_body.get("stream").and_then(Value::as_bool).unwrap_or(false);

    // 4. Guard hook on the request's tool calls.
    if state.policy.inspects() {
        let calls = policy::request_calls(api, &json_body);
        if !calls.is_empty() {
            if let Decision::Deny { reason, code } = decide(&state, Phase::Request, api, &model, &key.id, &calls).await {
                state.logger.call(&CallLog { key_id: &key.id, model: &model, prompt_tokens: 0, completion_tokens: 0, cost_micro_usd: 0, estimated: false, latency_ms: started.elapsed().as_millis() as u64, status: "policy-denied-request", http_status: 403 });
                return sealed_error(&opened, StatusCode::FORBIDDEN, "policy_denied", &code, &reason);
            }
        }
    }

    // 5. The model server. For a streamed Chat Completions call, ask for the final `usage` chunk (and hide it from a client that did not ask).
    let mut hide_usage_chunk = false;
    let mut upstream_bytes = Bytes::from(opened.plaintext.clone());
    if api == Api::Chat && stream && state.config.meter.request_stream_usage {
        let asked = json_body.pointer("/stream_options/include_usage").and_then(Value::as_bool).unwrap_or(false);
        if !asked {
            hide_usage_chunk = true;
            if !json_body["stream_options"].is_object() {
                json_body["stream_options"] = json!({});
            }
            json_body["stream_options"]["include_usage"] = Value::Bool(true);
            upstream_bytes = Bytes::from(serde_json::to_vec(&json_body).expect("a parsed value serialises"));
        }
    }
    let path = if api == Api::Chat { "/chat/completions" } else { "/responses" };
    let upstream_req = Request::builder()
        .method(Method::POST)
        .uri(format!("{}{path}", state.upstream_base))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, if stream { "text/event-stream" } else { "application/json" })
        .body(Full::new(upstream_bytes))
        .expect("valid request");
    let prompt_estimate = estimate_tokens(opened.plaintext.len());
    let log_call = |status: &str, http: u16, counts: Option<(u64, u64, u64, bool)>| {
        let (p, c, cost, est) = counts.unwrap_or((0, 0, 0, false));
        state.logger.call(&CallLog { key_id: &key.id, model: &model, prompt_tokens: p, completion_tokens: c, cost_micro_usd: cost, estimated: est, latency_ms: started.elapsed().as_millis() as u64, status, http_status: http });
    };
    let response = match tokio::time::timeout(Duration::from_millis(state.config.upstream.timeout_ms), state.client.request(upstream_req)).await {
        Ok(Ok(r)) => r,
        _ => {
            log_call("upstream-unreachable", 502, None);
            return sealed_error(&opened, StatusCode::BAD_GATEWAY, "api_error", "upstream-unreachable", "the model server could not be reached");
        }
    };
    let status = response.status();
    let content_type = response.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("application/json").to_string();
    let is_sse = content_type.starts_with("text/event-stream");

    // An error from the model server: sealed as it came (it may quote the prompt), nothing metered.
    if !status.is_success() {
        let bytes = match Limited::new(response.into_body(), 1 << 20).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => Bytes::new(),
        };
        log_call("upstream-error", status.as_u16(), None);
        return sealed_response(&opened, status, &content_type, &bytes);
    }

    // 6a. A complete answer.
    if !is_sse {
        let bytes = match Limited::new(response.into_body(), state.config.limits.max_response_bytes).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => {
                log_call("upstream-unreadable", 502, None);
                return sealed_error(&opened, StatusCode::BAD_GATEWAY, "api_error", "upstream-unreadable", "the model server's answer was too large or could not be read");
            }
        };
        let parsed: Option<Value> = serde_json::from_slice(&bytes).ok();
        if let (Some(v), true) = (&parsed, state.policy.inspects()) {
            let calls = policy::response_calls(api, v);
            if !calls.is_empty() {
                if let Decision::Deny { reason, code } = decide(&state, Phase::Response, api, &model, &key.id, &calls).await {
                    // The model ran, so it is metered even though its answer is withheld.
                    let (p, c) = usage_of(v).unwrap_or((prompt_estimate, estimate_tokens(bytes.len())));
                    let u = state.meter.record(&key, &model, p, c);
                    log_call("policy-denied-response", 403, Some((p, c, u.cost_micro_usd, usage_of(v).is_none())));
                    return sealed_error(&opened, StatusCode::FORBIDDEN, "policy_denied", &code, &reason);
                }
            }
        }
        let reported = parsed.as_ref().and_then(usage_of);
        let (p, c) = reported.unwrap_or((prompt_estimate, estimate_tokens(bytes.len())));
        let u = state.meter.record(&key, &model, p, c);
        log_call("ok", 200, Some((p, c, u.cost_micro_usd, reported.is_none())));
        drop(permit);
        return sealed_response(&opened, status, &content_type, &bytes);
    }

    // 6b. A streamed answer: a task reads the model server's events, applies the Guard hook, seals each event as a
    // frame and feeds the response body. The response itself is returned at once so the first tokens are not delayed.
    let mut sealer = opened.sealer();
    let nonce = sealer.nonce_hex();
    let (mut tx, body) = Channel::<Bytes, Infallible>::new(16);
    let task_state = state.clone();
    let key_for_task = key.clone();
    tokio::spawn(async move {
        let _permit = permit; // held until the stream ends
        let outcome = pump_stream(&task_state, response.into_body(), api, &model, &key_for_task.id, hide_usage_chunk, &mut sealer, &mut tx).await;
        let (p, c, estimated) = match outcome.usage {
            Some((p, c)) => (p, c, false),
            None => (prompt_estimate, estimate_tokens(outcome.content_bytes), true),
        };
        let u = task_state.meter.record(&key_for_task, &model, p, c);
        task_state.logger.call(&CallLog {
            key_id: &key_for_task.id, model: &model, prompt_tokens: p, completion_tokens: c, cost_micro_usd: u.cost_micro_usd, estimated,
            latency_ms: started.elapsed().as_millis() as u64, status: outcome.status, http_status: 200,
        });
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-store")
        .header(HEADER_RESPONSE_NONCE, nonce)
        .body(body.boxed())
        .expect("static parts")
}

/// The Guard hook: asks the policy, keeps a signed fingerprint-only record, returns the decision.
async fn decide(state: &AppState, phase: Phase, api: Api, model: &str, key_id: &str, calls: &[ToolCall]) -> Decision {
    let input = PolicyInput { phase, api, model, key_id, calls };
    let decision = state.policy.check(&input).await;
    let seq = state.decision_seq.fetch_add(1, Ordering::Relaxed) + 1;
    state.logger.decision(DecisionRecord::new(seq, &input, &decision, &state.boot.fingerprint_salt).to_json(&state.boot));
    decision
}

struct StreamOutcome {
    usage: Option<(u64, u64)>,
    /// Bytes of event data passed on (for an estimate when the model server reports no usage).
    content_bytes: usize,
    status: &'static str,
}

/// Reads the model server's events, applies the Guard hook and hide-usage rule, and sends sealed frames.
#[allow(clippy::too_many_arguments)]
async fn pump_stream(
    state: &AppState, mut upstream: Incoming, api: Api, model: &str, key_id: &str, hide_usage_chunk: bool, sealer: &mut ResponseSealer,
    tx: &mut http_body_util::channel::Sender<Bytes, Infallible>,
) -> StreamOutcome {
    let inspect = state.policy.inspects();
    let mut splitter = EventSplitter::default();
    let mut out = StreamOutcome { usage: None, content_bytes: 0, status: "ok" };
    let mut held: Vec<Vec<u8>> = Vec::new(); // events withheld until the policy has decided
    let mut chat_acc = ChatToolAccumulator::default();
    let mut responses_holding = false;

    // Sends bytes as one sealed frame; false when the client is gone.
    macro_rules! send {
        ($bytes:expr) => {
            tx.send_data(Bytes::from(sealer.seal($bytes))).await.is_ok()
        };
    }

    'read: loop {
        let frame = match upstream.frame().await {
            Some(Ok(f)) => f,
            Some(Err(_)) => {
                out.status = "upstream-cut";
                break;
            }
            None => break,
        };
        let Ok(data) = frame.into_data() else { continue };
        for raw in splitter.push(&data) {
            let (name, payload) = sse::parse_event(&raw);
            let parsed: Option<Value> = if payload == "[DONE]" { None } else { serde_json::from_str(&payload).ok() };
            if let Some(v) = &parsed {
                if let Some(u) = usage_of(v) {
                    out.usage = Some(u);
                }
            }
            // The final usage-only chunk (empty `choices`) is hidden when the client did not ask for it.
            if hide_usage_chunk && parsed.as_ref().is_some_and(|v| v.get("choices").and_then(Value::as_array).is_some_and(Vec::is_empty) && v.get("usage").is_some_and(Value::is_object)) {
                continue;
            }
            let mut deny: Option<(String, String)> = None;
            let mut release: Vec<Vec<u8>> = Vec::new();
            if !inspect {
                release.push(raw.clone());
            } else if api == Api::Chat {
                match &parsed {
                    Some(v) if chat_acc.add(v) => held.push(raw.clone()),
                    _ => {
                        let finishing = payload == "[DONE]" || parsed.as_ref().is_some_and(|v| v.get("choices").and_then(Value::as_array).is_some_and(|cs| cs.iter().any(|c| c.get("finish_reason").is_some_and(|f| !f.is_null()))));
                        if finishing && !chat_acc.is_empty() && !held.is_empty() {
                            match decide(state, Phase::Response, api, model, key_id, &chat_acc.calls()).await {
                                Decision::Allow => release.append(&mut held),
                                Decision::Deny { reason, code } => deny = Some((reason, code)),
                            }
                            chat_acc = ChatToolAccumulator::default();
                        }
                        if deny.is_none() {
                            release.push(raw.clone());
                        }
                    }
                }
            } else {
                // Responses: a function call is held from its `output_item.added` until its `output_item.done`.
                let kind = parsed.as_ref().and_then(|v| v.get("type")).and_then(Value::as_str).or(name.as_deref()).unwrap_or("");
                let item_is_call = parsed.as_ref().and_then(|v| v.pointer("/item/type")).and_then(Value::as_str).is_some_and(|t| matches!(t, "function_call" | "mcp_call"));
                match kind {
                    "response.output_item.added" if item_is_call => {
                        responses_holding = true;
                        held.push(raw.clone());
                    }
                    "response.output_item.done" if item_is_call => {
                        held.push(raw.clone());
                        responses_holding = false;
                        let item = parsed.as_ref().and_then(|v| v.get("item")).cloned().unwrap_or(Value::Null);
                        let calls = policy::response_calls(Api::Responses, &json!({ "output": [item] }));
                        match decide(state, Phase::Response, api, model, key_id, &calls).await {
                            Decision::Allow => release.append(&mut held),
                            Decision::Deny { reason, code } => deny = Some((reason, code)),
                        }
                    }
                    k if responses_holding && k.starts_with("response.function_call_arguments.") => held.push(raw.clone()),
                    _ => release.push(raw.clone()),
                }
            }
            if let Some((reason, code)) = deny {
                // Withhold the call and end the stream with an error event; the model server's connection is dropped on return.
                let err = json!({ "error": { "message": reason, "type": "policy_denied", "code": code } }).to_string();
                let ok = if api == Api::Chat {
                    send!(&sse::data_event(&err)) && send!(&sse::data_event("[DONE]"))
                } else {
                    send!(format!("event: error\ndata: {err}\n\n").as_bytes())
                };
                let _ = ok;
                out.status = "policy-denied-response";
                return out;
            }
            for ev in release {
                out.content_bytes += ev.len();
                if !send!(&ev) {
                    out.status = "client-gone";
                    break 'read;
                }
            }
        }
    }
    // A stream that ended with a held tool call still gets a decision (it is released only on allow).
    if inspect && !held.is_empty() && out.status == "ok" {
        let calls = if api == Api::Chat { chat_acc.calls() } else { vec![] };
        if !calls.is_empty() {
            match decide(state, Phase::Response, api, model, key_id, &calls).await {
                Decision::Allow => {
                    for ev in held.drain(..) {
                        out.content_bytes += ev.len();
                        if !send!(&ev) {
                            out.status = "client-gone";
                            break;
                        }
                    }
                }
                Decision::Deny { reason, code } => {
                    let err = json!({ "error": { "message": reason, "type": "policy_denied", "code": code } }).to_string();
                    let _ = send!(&sse::data_event(&err));
                    out.status = "policy-denied-response";
                }
            }
        }
    }
    let rest = splitter.rest();
    if !rest.is_empty() && out.status == "ok" {
        let _ = send!(&rest);
    }
    out
}

// --- serving ------------------------------------------------------------------------------------

/// A running gateway: where it listens and how to stop it. Tests and `main` both start the server through here.
pub struct Running {
    pub addr: SocketAddr,
    pub state: Arc<AppState>,
    stop: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    pub async fn shutdown(self) {
        self.stop.notify_waiters();
        let _ = self.task.await;
    }
    /// Waits until the server task ends (it ends only on a shutdown or a fatal accept error).
    pub async fn wait(self) {
        let _ = self.task.await;
    }
}

/// Binds the listener and serves. In `self-signed` mode every connection is TLS with the boot certificate; in
/// `external` mode it is plain HTTP and a front is expected to terminate TLS.
pub async fn serve(state: Arc<AppState>) -> Result<Running, String> {
    let listener = tokio::net::TcpListener::bind(&state.config.server.listen).await.map_err(|e| format!("cannot listen on {}: {e}", state.config.server.listen))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let acceptor = match state.config.tls.mode {
        TlsMode::SelfSigned => Some(tokio_rustls::TlsAcceptor::from(Arc::new(tls_config(&state.boot)?))),
        TlsMode::External => None,
    };
    let stop = Arc::new(tokio::sync::Notify::new());
    let (st, stop2) = (state.clone(), stop.clone());
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                a = listener.accept() => a,
                _ = stop2.notified() => return,
            };
            let Ok((tcp, _)) = accepted else { continue };
            let (st, acceptor) = (st.clone(), acceptor.clone());
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |req| handle(st.clone(), req));
                let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                match acceptor {
                    Some(a) => {
                        let Ok(tls) = a.accept(tcp).await else { return };
                        let _ = builder.serve_connection(TokioIo::new(tls), service).await;
                    }
                    None => {
                        let _ = builder.serve_connection(TokioIo::new(tcp), service).await;
                    }
                }
            });
        }
    });
    Ok(Running { addr, state, stop, task })
}

/// rustls (ring) with the boot key and its self-signed certificate. TLS 1.2 and 1.3.
fn tls_config(boot: &BootKeys) -> Result<rustls::ServerConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(boot.pkcs8_der()));
    let cert = rustls::pki_types::CertificateDer::from(boot.cert_der.clone());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| format!("TLS certificate: {e}"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}
