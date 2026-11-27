# trust-gateway: Geometer's own sealed AI gateway

Open source under Apache-2.0 (the public geometer-verify repository, folder `trust/gateway/`); every dependency is permissive (MIT, Apache-2.0, ISC, BSD), listed in [NOTICE](NOTICE). Why it is open: a launch measurement can be checked only by someone who can build the code and compare.

**What it is.** One Rust binary that runs inside a confidential (AMD SEV-SNP) VM next to a model server (vLLM, llama.cpp's server, anything OpenAI-compatible). It makes keys in memory, asks the hardware to sign a report that binds those keys, and then serves sealed chat: the browser checks the report, encrypts the chat to the bound key (EHBP over HPKE), and only this binary, inside the machine, can read it. The model server gets the plaintext over loopback; the answer is sealed again on the way out.

**Status: code written, tests pass on a Mac with a fake TSM; nothing is deployed.** Not done: the VM image, the launch measurement and its signed release, Terraform, a confidential GPU, the real Guard process, opening the source for measurement checks.

## Endpoints

| Method and path | Auth | What |
|---|---|---|
| `GET /.well-known/geometer-attestation` | none | `{ "format": "https://geometer.dev/trust/predicate/sev-snp-guest/v1", "body": base64(gzip(1184-byte report)), "certs": [{guid, der_b64}] }`. `certs` is optional and never trusted (the checker takes AMD's certificates from AMD KDS). A `?nonce=hex` query is accepted and ignored (REPORT_DATA is full; Deferred D16). |
| `GET /.well-known/hpke-keys` | none | RFC 9458 key config, `application/ohttp-keys`: key id 0, X25519 (0x0020), the key, one suite HKDF-SHA256 + AES-256-GCM. |
| `GET /v1/models` | API key | Forwarded to the model server, plain JSON. |
| `POST /v1/chat/completions`, `POST /v1/responses` | API key | EHBP-sealed body (`Ehbp-Encapsulated-Key` header, framed ciphertext). The answer is sealed (`Ehbp-Response-Nonce`), JSON or SSE (one frame per event). A body that is not sealed is refused (400 `not-sealed`) and never forwarded. |
| `GET /healthz` | none | `{"ok":true}` for a load balancer. |

Answer codes: 401 bad key; 429 monthly cap reached (plain, before the body is opened); 503 too many calls at once; 400 not sealed; 413 too large; 422 `application/problem+json` of type `urn:ietf:params:ehbp:error:key-config` with no nonce (the client sealed to a stale key and will verify again); after the body is opened every answer is sealed, errors included (403 `policy_denied`, 400 `bad-json`, 502 `upstream-unreachable`, the model server's own errors).

## What happens at boot

1. Make an X25519 HPKE key pair and an ECDSA P-256 "boot key" in memory. Nothing is written to disk.
2. REPORT_DATA (64 bytes) = SHA-256(SPKI DER of the boot key) then the 32-byte HPKE public key (the Tinfoil layout, so the checker's binding code is shared).
3. Ask the TSM for a report with that REPORT_DATA (Linux configfs-tsm: make `<root>/geometer-<pid>`, write `inblob`, read `outblob`, `auxblob`, `provider`, `generation`, remove the entry). The length (1184) and the echo of REPORT_DATA are checked. **If this fails the gateway exits and serves nothing.**
4. Listen. A restart makes new keys and a new report; clients re-verify.

## TLS: two modes (`tls.mode`)

- `self-signed` (default): the gateway terminates TLS with a certificate made at boot from the boot key. The browser does not use WebPKI for the sealed body. A client that wants the connection bound too compares SHA-256 of the certificate's key with REPORT_DATA bytes 0..31 (the checker's `tls_key_sha256` input).
- `external`: a front (load balancer) terminates WebPKI TLS and speaks plain HTTP to the gateway on a private address or loopback. The sealed chat body does not depend on TLS; the API key header and the public evidence do pass the front. REPORT_DATA still holds the boot key hash (the key signs decision records), but it is not the front's key, so no TLS binding is claimed.

## Configuration

A TOML file (`--config PATH` or `TRUST_GATEWAY_CONFIG`). The measured image bakes it in, so nothing secret goes in it except SHA-256 hashes of API keys. Unknown keys are an error. Environment overrides: `TRUST_GATEWAY_LISTEN`, `TRUST_GATEWAY_UPSTREAM`, `TRUST_GATEWAY_STATE_DIR`, `TRUST_GATEWAY_TLS_MODE`.

| Key | Default | Meaning |
|---|---|---|
| `server.listen` | `0.0.0.0:8443` | Address and port. |
| `tls.mode` | `self-signed` | `self-signed` or `external`. |
| `tsm.provider` | `configfs` | `configfs` (real hardware) or `fake` (only a build with the `fake-tsm` feature; tests). |
| `tsm.root` | `/sys/kernel/config/tsm/report` | Where configfs-tsm is mounted. |
| `tsm.privlevel` | unset | VMPL to request. |
| `upstream.url` | `http://127.0.0.1:8000/v1` | The model server. Must be plain http on loopback; anything else is refused at startup. |
| `upstream.timeout_ms` | 120000 | Wait for the model server's first byte. |
| `limits.max_request_bytes` | 8 MiB | Largest sealed request. |
| `limits.max_response_bytes` | 32 MiB | Largest non-streamed answer buffered. |
| `limits.max_concurrent` | 64 | Calls at once; more get 503. |
| `meter.state_dir` | unset | Directory for `usage.json` (key id, month, token and micro-USD counters; no content). Unset: counters in memory only. |
| `meter.request_stream_usage` | true | For streamed chat, ask the model server for a final `usage` chunk and hide it from a client that did not ask. |
| `[[meter.models]]` `name`, `input_micro_usd_per_mtok`, `output_micro_usd_per_mtok` | none | Prices in micro-USD per million tokens. An unlisted model costs 0. |
| `[[keys]]` `id`, `sha256`, `monthly_token_cap`, `monthly_cap_micro_usd` | none | An API key: label, SHA-256 of the bearer key (64 hex), optional monthly caps (UTC calendar month). |
| `policy.kind` | `allow-all` | `allow-all` or `unix-socket`. |
| `policy.socket` | unset | Unix socket of the Guard (for `unix-socket`). |
| `policy.timeout_ms` | 2000 | Wait for the Guard; a timeout is a deny. |

Metering: tokens come from the model server's `usage` (Chat `prompt_tokens`/`completion_tokens`, Responses `input_tokens`/`output_tokens`); when it sends none, tokens are estimated from sizes (bytes / 4) and the usage line says `estimated`. Cost is integer micro-USD, rounded up. A call is checked before it runs and added after, so one call can overshoot a cap by its own size. A call the Guard blocked in the answer is still metered (the model ran).

## The Guard hook (D6)

`Policy` is asked about tool calls before the request is forwarded (calls found in the conversation: assistant `tool_calls`, Responses `function_call` items) and about the model's tool calls before the answer is sealed. A streamed answer lets text through and holds tool-call fragments back until the decision; a deny ends the stream with a sealed `policy_denied` error and nothing of the call leaves. A policy that errors or times out denies. `allow-all` is the default and streams straight through.

Unix socket protocol (version 1), one connection per question, one JSON line each way:

```
-> {"v":1,"phase":"request"|"response","api":"chat"|"responses","key":"<key id>","model":"<model>","calls":[{"name":"...","arguments":{...}}]}
<- {"decision":"allow"}
<- {"decision":"deny","reason":"<text for the user>","code":"<short-code>"}
```

`reason` goes back to the user inside the sealed answer only. `code` must be `[a-z0-9._-]{1,64}`, else it is logged as `unspecified`.

What leaves the machine about a decision (a log line, `event: decision`): sequence number, phase, api, key id, model, allowed, code, a per-call pair of salted SHA-256 fingerprints (`name_fp`, `args_fp`; the salt is random per boot, in memory), `spki_sha256` and `sig`, an ECDSA P-256/SHA-256 signature (ASN.1 DER, base64) by the boot key over the same object without `sig`, serialised compactly. The boot key's hash is in the hardware report, so a verifier can check records against the attestation. No tool name, argument, prompt or reason text is ever in a log.

## Logs

JSON lines on stderr. Fields: `chat` (key id, model, token counts, cost, estimated, latency, status, http status), `refused` (key id, status code), `decision`, `notice`. There is no field that can hold a prompt, completion, tool argument or key; a test reads the log sink after chats and looks for them.

## Contract for the image stream

- Binary: `trust-gateway`, built `cargo build --release --locked` in `gateway/` (toolchain 1.96.1, default features: **no** `fake-tsm`; the `fake-tsm` feature does not compile in release).
- Config: baked into the image, passed as `--config /etc/trust-gateway/gateway.toml`. Ports: `server.listen` (default 8443).
- State dir: `meter.state_dir` (for example `/var/lib/trust-gateway`), only for `usage.json`; nothing secret.
- The VM must expose configfs-tsm (`/sys/kernel/config/tsm/report`, kernel with the `sev-guest` driver and `tsm_report`), and run the model server on `127.0.0.1:8000` before the gateway takes traffic. Logs go to stderr/journal.
- The release workflow signs an in-toto statement with predicate type `https://geometer.dev/trust/predicate/sev-snp-guest/v1` whose predicate has `snp_measurement` (96 hex), attached to a release asset named `geometer-deployment.json` in the public repository `GeometerLabs/geometer-verify` (folder `trust/gateway/`), tag `gateway-vMAJOR.MINOR.PATCH` (the repository is shared with the verifier, which has its own releases; the checker accepts only the workflow `.github/workflows/gateway-release.yml` on `refs/tags/gateway-v*`).

## Threat notes

- The host and cloud operator are outside the trust boundary only as far as SEV-SNP holds (the checker pins AMD's root; revocation and firmware floors are Deferred D15/D17).
- The attestation shows which code runs, not that the code is safe. The source is closed, so a third party cannot yet reproduce the measurement (D1-like owner decision).
- The model server and the Guard are inside the same VM and see plaintext. The model server must not log; the image must not ship a debugger or a shell with network access.
- A GPU outside the confidential boundary would see plaintext; this version is CPU only.
- The API key travels in a header; in `external` mode it crosses the front. Keys are hashed in the config and compared in constant time.

## Tests

`cargo test` (unit tests: EHBP against the spec vectors, configfs-tsm against a stand-in directory, meter, policy, config), and `cargo test --features fake-tsm` (adds `tests/e2e.rs`: the real server, the real checker with its TEST root, TLS pinning, sealed JSON and SSE, Guard deny, privacy of the log sink). The TypeScript end-to-end test is `sdk/test/sealed-ai/geometer-gateway.test.ts`. TEST certificate chain: `testpki/README.md`.
