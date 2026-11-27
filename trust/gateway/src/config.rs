//! Configuration: one TOML file, with a few environment overrides.
//!
//! The measured VM image bakes the file in (a later stream builds the image), so the file is part of what the
//! launch measurement covers and nothing secret may be in it. The only secret-adjacent values are the SHA-256
//! hashes of the API keys; a hash cannot be used as a key. Every key is documented in gateway/README.md.
//!
//! Environment overrides (for a test or a local run; a measured image should not rely on them):
//! `TRUST_GATEWAY_LISTEN`, `TRUST_GATEWAY_UPSTREAM`, `TRUST_GATEWAY_STATE_DIR`, `TRUST_GATEWAY_TLS_MODE`.
//! The config path itself comes from `--config PATH` or `TRUST_GATEWAY_CONFIG`.

use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: Server,
    #[serde(default)]
    pub tls: Tls,
    #[serde(default)]
    pub tsm: Tsm,
    #[serde(default)]
    pub upstream: Upstream,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub meter: Meter,
    #[serde(default)]
    pub policy: PolicyConfig,
    /// The API keys that may call the gateway (hashes only).
    #[serde(default)]
    pub keys: Vec<KeyConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Server {
    /// Address to listen on. Default `0.0.0.0:8443`.
    pub listen: String,
}
impl Default for Server {
    fn default() -> Self {
        Server { listen: "0.0.0.0:8443".into() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    /// The gateway terminates TLS with a certificate it made at boot (self-signed by the boot key). The key's hash is
    /// in the attestation, so a client that pins the hash knows it talks to the attested machine.
    SelfSigned,
    /// A front (a load balancer) terminates WebPKI TLS and talks plain HTTP to the gateway on a private address.
    /// The sealed chat body does not depend on TLS; only the API key header and the public evidence pass the front.
    External,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Tls {
    pub mode: TlsMode,
}
impl Default for Tls {
    fn default() -> Self {
        Tls { mode: TlsMode::SelfSigned }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Tsm {
    /// `"configfs"` (the Linux configfs-tsm interface, real hardware) or `"fake"` (only in a `fake-tsm` build).
    pub provider: String,
    /// Where configfs-tsm is mounted. Default `/sys/kernel/config/tsm/report`.
    pub root: PathBuf,
    /// Requested privilege level (SEV-SNP VMPL), written to `privlevel` when set.
    pub privlevel: Option<u32>,
}
impl Default for Tsm {
    fn default() -> Self {
        Tsm { provider: "configfs".into(), root: "/sys/kernel/config/tsm/report".into(), privlevel: None }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Upstream {
    /// The model server inside the same VM. Must be a loopback address: plaintext goes there.
    pub url: String,
    /// How long to wait for the model server's first byte, in milliseconds. Default 120000.
    pub timeout_ms: u64,
}
impl Default for Upstream {
    fn default() -> Self {
        Upstream { url: "http://127.0.0.1:8000/v1".into(), timeout_ms: 120_000 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Largest sealed request body, in bytes. Default 8 MiB.
    pub max_request_bytes: usize,
    /// Largest non-streamed answer the gateway will buffer, in bytes. Default 32 MiB.
    pub max_response_bytes: usize,
    /// Calls handled at once; more get 503. Default 64.
    pub max_concurrent: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Limits { max_request_bytes: 8 << 20, max_response_bytes: 32 << 20, max_concurrent: 64 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Meter {
    /// Directory for the usage counters (`usage.json`). Unset: counters live in memory only and reset on restart.
    pub state_dir: Option<PathBuf>,
    /// For streamed chat answers, ask the model server for a final `usage` chunk (and hide it from the client when
    /// the client did not ask for it). Default true. When off, or when the server sends none, usage is estimated.
    pub request_stream_usage: bool,
    /// Prices, micro-USD per million tokens. A model not listed costs 0 (token caps still apply).
    pub models: Vec<ModelPrice>,
}
impl Default for Meter {
    fn default() -> Self {
        Meter { state_dir: None, request_stream_usage: true, models: vec![] }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPrice {
    pub name: String,
    #[serde(default)]
    pub input_micro_usd_per_mtok: u64,
    #[serde(default)]
    pub output_micro_usd_per_mtok: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyConfig {
    /// A short label for logs and usage lines. Not secret.
    pub id: String,
    /// SHA-256 of the bearer key, 64 hex characters.
    pub sha256: String,
    /// Monthly cap in tokens (input plus output). Unset: no token cap.
    pub monthly_token_cap: Option<u64>,
    /// Monthly cap in micro-USD (1 USD = 1,000,000). Unset: no money cap.
    pub monthly_cap_micro_usd: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PolicyConfig {
    /// `"allow-all"` (default) or `"unix-socket"` (ask a local process, the Guard).
    pub kind: String,
    /// Socket path for `unix-socket`.
    pub socket: Option<PathBuf>,
    /// How long to wait for the policy's answer, in milliseconds. Default 2000. A timeout is a deny.
    pub timeout_ms: u64,
}
impl Default for PolicyConfig {
    fn default() -> Self {
        PolicyConfig { kind: "allow-all".into(), socket: None, timeout_ms: 2000 }
    }
}

impl Config {
    /// Parses TOML, applies the environment overrides, and checks the result. A plain-words error on any problem.
    pub fn from_toml(text: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Config, String> {
        let mut c: Config = toml::from_str(text).map_err(|e| format!("the config file is not valid: {e}"))?;
        if let Some(v) = env("TRUST_GATEWAY_LISTEN") {
            c.server.listen = v;
        }
        if let Some(v) = env("TRUST_GATEWAY_UPSTREAM") {
            c.upstream.url = v;
        }
        if let Some(v) = env("TRUST_GATEWAY_STATE_DIR") {
            c.meter.state_dir = Some(v.into());
        }
        if let Some(v) = env("TRUST_GATEWAY_TLS_MODE") {
            c.tls.mode = match v.as_str() {
                "self-signed" => TlsMode::SelfSigned,
                "external" => TlsMode::External,
                _ => return Err(format!("TRUST_GATEWAY_TLS_MODE must be self-signed or external, not `{v}`")),
            };
        }
        c.validate()?;
        Ok(c)
    }

    fn validate(&self) -> Result<(), String> {
        self.server.listen.parse::<std::net::SocketAddr>().map_err(|_| format!("server.listen `{}` is not an address like 0.0.0.0:8443", self.server.listen))?;
        let (host, _, _) = parse_http_url(&self.upstream.url)?;
        let loopback = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if !loopback {
            return Err(format!("upstream.url host `{host}` is not loopback; the decrypted request goes there in plain text, so the model server must be inside this machine"));
        }
        if self.limits.max_concurrent == 0 || self.limits.max_request_bytes == 0 || self.limits.max_response_bytes == 0 {
            return Err("limits must be positive".into());
        }
        let mut seen = std::collections::HashSet::new();
        for k in &self.keys {
            if k.id.is_empty() || !k.id.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
                return Err(format!("key id `{}` must be letters, digits, - _ . only", k.id));
            }
            if !seen.insert(k.id.clone()) {
                return Err(format!("key id `{}` appears twice", k.id));
            }
            if k.sha256.len() != 64 || !k.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!("key `{}`: sha256 must be 64 hex characters (the SHA-256 of the bearer key)", k.id));
            }
        }
        match self.policy.kind.as_str() {
            "allow-all" => {}
            "unix-socket" if self.policy.socket.is_some() => {}
            "unix-socket" => return Err("policy.kind = \"unix-socket\" needs policy.socket".into()),
            other => return Err(format!("policy.kind `{other}` is not allow-all or unix-socket")),
        }
        if !matches!(self.tsm.provider.as_str(), "configfs" | "fake") {
            return Err(format!("tsm.provider `{}` is not configfs or fake", self.tsm.provider));
        }
        Ok(())
    }
}

/// `http://host:port/path` -> (host, port, path without a trailing slash). Only plain http: the upstream is loopback.
pub fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url.strip_prefix("http://").ok_or_else(|| format!("upstream.url `{url}` must start with http:// (it is a loopback address; https is not used inside the machine)"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.trim_matches(['[', ']']), p.parse::<u16>().map_err(|_| format!("upstream.url `{url}` has a bad port"))?),
        None => (authority, 80),
    };
    if host.is_empty() {
        return Err(format!("upstream.url `{url}` has no host"));
    }
    Ok((host.to_string(), port, path.trim_end_matches('/').to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn defaults_are_valid_and_documented_values() {
        let c = Config::from_toml("", &no_env).unwrap();
        assert_eq!(c.server.listen, "0.0.0.0:8443");
        assert_eq!(c.tls.mode, TlsMode::SelfSigned);
        assert_eq!(c.upstream.url, "http://127.0.0.1:8000/v1");
        assert_eq!(c.policy.kind, "allow-all");
    }

    #[test]
    fn a_non_loopback_upstream_is_refused() {
        let e = Config::from_toml("[upstream]\nurl = \"http://10.0.0.5:8000/v1\"", &no_env).unwrap_err();
        assert!(e.contains("not loopback"), "{e}");
        assert!(Config::from_toml("[upstream]\nurl = \"https://127.0.0.1:8000/v1\"", &no_env).is_err());
        assert!(Config::from_toml("[upstream]\nurl = \"http://[::1]:8000/v1\"", &no_env).is_ok());
    }

    #[test]
    fn unknown_keys_bad_hashes_and_duplicate_ids_are_refused() {
        assert!(Config::from_toml("bogus = 1", &no_env).is_err());
        assert!(Config::from_toml("[[keys]]\nid=\"a\"\nsha256=\"zz\"", &no_env).is_err());
        let two = format!("[[keys]]\nid=\"a\"\nsha256=\"{0}\"\n[[keys]]\nid=\"a\"\nsha256=\"{0}\"", "0".repeat(64));
        assert!(Config::from_toml(&two, &no_env).unwrap_err().contains("twice"));
    }

    #[test]
    fn environment_overrides_apply() {
        let env = |k: &str| match k {
            "TRUST_GATEWAY_LISTEN" => Some("127.0.0.1:9000".to_string()),
            "TRUST_GATEWAY_TLS_MODE" => Some("external".to_string()),
            _ => None,
        };
        let c = Config::from_toml("", &env).unwrap();
        assert_eq!((c.server.listen.as_str(), c.tls.mode), ("127.0.0.1:9000", TlsMode::External));
    }
}
