//! cauterp — an SNI-aware, fail-closed TLS-terminating reverse proxy built on rama.
//!
//! See `README.md` for the security model, how to generate self-signed certs, and
//! how to run locally.
//!
//! Composition (port 443):
//!
//! ```text
//! TcpListener(:443)
//!   -> PeekTlsClientHelloService          // parse ClientHello for every conn
//!        -> service_fn (fingerprint)   // log JA3/JA4 + SNI + src IP
//!             -> TlsAcceptorLayer      // terminate TLS; fail closed on bad SNI
//!                  -> HttpServer
//!                       -> UpgradeLayer   // HTTP upgrades -> raw byte tunnel
//!                            -> ProxyService  // Host/SNI check + forward to backend
//! ```
//!
//! Port 80 is plain HTTP and only issues a 301 redirect to `https://`.
//!
//! HTTP/3 note: rama 0.3 has no QUIC/HTTP3 server (no UDP listener). HTTP/3
//! clients therefore fall back to HTTP/2 (ALPN advertises `h2` then `http/1.1`),
//! which works correctly. We do NOT advertise `Alt-Svc: h3` because we cannot
//! serve it. The `adapt_request_version` call in `proxy.rs` normalizes any
//! `Version` (including the hypothetical `HTTP_3`) down to `HTTP_1.1` before
//! forwarding to the plain-HTTP backend, so the proxy is forward-compatible with a
//! future HTTP/3 server layer.

mod control;
mod fingerprint;
mod logging;
mod proxy;
mod tls;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use clap::{Parser, ValueEnum};
use rama::error::{BoxError, ErrorContext};
use rama::graceful::Shutdown;
use rama::http::layer::body_limit::BodyLimitLayer;
use rama::http::server::HttpServer;
use rama::http::{Body, Request, Response};
use rama::layer::ConsumeErrLayer;
use rama::net::forwarded::Forwarded;
use rama::net::stream::SocketInfo;
use rama::proxy::haproxy::server::HaProxyLayer;
use rama::rt::Executor;
use rama::service::service_fn;
use rama::tcp::server::TcpListener;
use rama::tls::rustls::server::TlsAcceptorLayer;
use rama::tls::server::{InputWithClientHello, PeekTlsClientHelloService};
use rama::{Layer, Service};

use std::convert::Infallible;

use serde::Deserialize;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// One entry in the top-level `domains` list of `config.yaml`.
#[derive(Debug, Clone, Deserialize)]
pub struct DomainConfig {
    /// The SNI hostname / HTTP `Host` this entry serves.
    pub name: String,
    /// nginx-style `location` blocks: each matches a URL path prefix and
    /// either proxies (`proxy_pass: "http://..."` / `"https://..."`) or
    /// answers directly (`return: 404` / a redirect). Longest matching prefix
    /// wins; a path that matches no location gets a 404 (like nginx). The
    /// `proxy_pass` URL scheme selects plain HTTP vs TLS, and the port is part
    /// of the URL. See [`crate::proxy::Location`].
    #[serde(default)]
    pub locations: Vec<crate::proxy::Location>,
    /// Optional explicit path to the fullchain PEM for this domain. If omitted,
    /// falls back to `<certs_dir>/<name>/fullchain.pem` (the default layout).
    /// Useful for pointing at externally-managed certs (e.g. Certbot's
    /// `/etc/letsencrypt/live/<name>/fullchain.pem`) without symlinking.
    pub cert_path: Option<String>,
    /// Optional explicit path to the private key PEM for this domain. If omitted,
    /// falls back to `<certs_dir>/<name>/privkey.pem`. Must be set whenever
    /// [`DomainConfig::cert_path`] is set in practice, but enforced separately
    /// so a config that sets only one fails with a clear message at cert load time.
    pub key_path: Option<String>,
    /// Opt-in (per domain, default false): set `X-Forwarded-Host` to the public
    /// domain on proxied requests. The header is otherwise stripped (clients
    /// cannot spoof it). Enable only if the backend reads this header.
    #[serde(default)]
    pub forward_host: bool,
    /// Opt-in (per domain, default false): set `X-Forwarded-Port` to 443 (the
    /// public TLS port) on proxied requests. The header is otherwise stripped.
    /// Enable only if the backend reads this header.
    #[serde(default)]
    pub forward_port: bool,
    /// Optional per-domain TLS policy (`min_version`, `alpn`, `client_auth`,
    /// `client_ca`). Absent = TLS 1.2 minimum, ALPN `h2`/`http/1.1`, no client
    /// authentication. See [`crate::tls::DomainTlsConfig`].
    #[serde(default)]
    pub(crate) tls: Option<crate::tls::DomainTlsConfig>,
}

/// The optional `default` section of `config.yaml`: a catch-all host.
///
/// When present, TLS connections whose SNI does not match any configured
/// domain (or that carry no SNI at all) are *terminated* with this default
/// certificate and their HTTP requests are forwarded to this default backend,
/// instead of failing closed with 444. When absent, behaviour is completely
/// unchanged — unknown/missing SNI is failed closed (the default security
/// model; see `README.md`). The catch-all is therefore strictly opt-in.
///
/// The default host mirrors a `domains` entry except that it has no `name`
/// (any unmatched hostname maps to it) and its certificate files resolve to
/// `<certs_dir>/default/{fullchain,privkey}.pem` when `cert_path`/`key_path`
/// are omitted. It supports the same `locations` blocks and
/// `forward_host` / `forward_port` options.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DefaultConfig {
    /// nginx-style `location` blocks for the catch-all host. Same semantics as
    /// [`DomainConfig::locations`]. A `default` section with no locations
    /// answers 404 for every unmatched-host request.
    #[serde(default)]
    pub locations: Vec<crate::proxy::Location>,
    /// Optional explicit path to the default certificate fullchain PEM. If
    /// omitted, falls back to `<certs_dir>/default/fullchain.pem`.
    #[serde(default)]
    pub cert_path: Option<String>,
    /// Optional explicit path to the default certificate private key PEM. If
    /// omitted, falls back to `<certs_dir>/default/privkey.pem`.
    #[serde(default)]
    pub key_path: Option<String>,
    /// Opt-in (default false): set `X-Forwarded-Host` to the *requested*
    /// hostname on proxied requests routed to the catch-all backend.
    #[serde(default)]
    pub forward_host: bool,
    /// Opt-in (default false): set `X-Forwarded-Port` to 443 on proxied
    /// requests routed to the catch-all backend.
    #[serde(default)]
    pub forward_port: bool,
}

/// The optional `service` section of `config.yaml`: a reserved domain the
/// proxy answers *itself*, instead of forwarding to a backend.
///
/// The reserved domain is where value-added proxy routes live — a dashboard,
/// `/health`, etc. Those are not implemented yet; today every request to the
/// reserved domain (or, with `reserve_default`, to the no-domain default route)
/// is answered with a small hello-world page as a placeholder.
///
/// `name` must be a real hostname clients connect to, so it needs a TLS
/// certificate like any server. The cert is loaded from
/// `<certs_dir>/<name>/{fullchain,privkey}.pem` (or explicit
/// `cert_path`/`key_path`) and served for that SNI — but the request is never
/// proxied; there is no backend. `name` is optional on its own, but the
/// section as a whole must reserve *something*.
///
/// `reserve_default` makes the no-domain default route reserved too: any
/// request whose host matches no configured domain (the `default` catch-all,
/// or fail-closed if no `default` is set) is answered by the proxy with the
/// hello world instead. When `true`, a configured `default` backend is
/// effectively shadowed for the "no domain" path.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ServiceConfig {
    /// The reserved hostname the proxy serves itself (e.g. `dashboard.example.com`).
    /// Must not also be listed under `domains` (a domain is either proxied
    /// or reserved, never both). Optional — but then `reserve_default` must be
    /// set, otherwise the section reserves nothing.
    #[serde(default)]
    pub name: Option<String>,
    /// Also reserve the no-domain/default route. False (the default) preserves
    /// existing behaviour: unmatched hosts go to the `default` backend, or
    /// fail closed when there is no `default`.
    #[serde(default)]
    pub reserve_default: bool,
    /// Optional explicit path to the reserved domain's fullchain PEM. If
    /// omitted, falls back to `<certs_dir>/<name>/fullchain.pem`. Used only
    /// when `name` is set.
    #[serde(default)]
    pub cert_path: Option<String>,
    /// Optional explicit path to the reserved domain's private key PEM. If
    /// omitted, falls back to `<certs_dir>/<name>/privkey.pem`. Used only
    /// when `name` is set.
    #[serde(default)]
    pub key_path: Option<String>,
}

/// The full `config.yaml`.
#[derive(Debug, Deserialize)]
struct Config {
    /// The configured domains. Optional in the file so a config with only a
    /// `default` catch-all (a pure catch-all proxy) is valid; the empty
    /// case is rejected in `Config::from_str` unless a `default` is present.
    #[serde(default)]
    domains: Vec<DomainConfig>,
    /// Optional catch-all host. Absent = fail-closed (unknown/missing SNI is
    /// rejected at the TLS layer, as before).
    #[serde(default)]
    default: Option<DefaultConfig>,
    /// Optional reserved service domain (+ whether to also reserve the default
    /// route). Absent = no reserved routes; everything is proxied/fail-closed.
    #[serde(default)]
    service: Option<ServiceConfig>,
}

/// Resolve a domain's (or the `default` section's) raw [`proxy::Location`]
/// list into the sorted, validated [`proxy::RouteConfig`] form: normalize each
/// location's path, resolve its `proxy_pass`/`return` action, sort
/// longest-path-first, and reject duplicate paths. Shared by the startup load
/// and SIGHUP reload.
fn build_route_config(
    locations: &[proxy::Location],
    forward_host: bool,
    forward_port: bool,
    owner: &str,
) -> Result<proxy::RouteConfig, BoxError> {
    let mut resolved: Vec<proxy::ResolvedLocation> = Vec::with_capacity(locations.len());
    for loc in locations {
        let normalized = normalize_path_prefix(&loc.path, owner)?;
        resolved.push(proxy::resolve_location(loc, &normalized)?);
    }
    // Longest path first so the proxy's first match is the longest match.
    resolved.sort_by_key(|l| std::cmp::Reverse(l.path.len()));
    // Reject duplicate paths (ambiguous — the first match after the sort would
    // win silently). Checked after normalization so `/api` and `/api/` collide.
    let mut seen = HashSet::new();
    for l in &resolved {
        if !seen.insert(l.path.clone()) {
            return Err(format!(
                "duplicate location path \"{}\" in {owner}: each location path \
                 must be unique within a host",
                l.path
            )
            .into());
        }
    }
    Ok(proxy::RouteConfig {
        locations: resolved,
        forward_host,
        forward_port,
    })
}

/// Build the per-domain routing map from a parsed config. Shared by the
/// initial startup load and the SIGHUP hot-reload path so both produce the
/// exact same structure.
fn build_backend_map(config: &Config) -> Result<HashMap<String, proxy::RouteConfig>, BoxError> {
    let mut map = HashMap::new();
    for d in &config.domains {
        let rc = build_route_config(&d.locations, d.forward_host, d.forward_port, &d.name)?;
        map.insert(d.name.clone(), rc);
    }
    Ok(map)
}

/// Build the set of known domain names from a parsed config. Used by the
/// fingerprint service to decide whether an SNI is "known" (for the
/// `resolved` field in the fingerprint log line). Includes the reserved
/// service domain, which the proxy serves itself (no backend).
fn build_domain_names(config: &Config) -> HashSet<String> {
    let mut names: HashSet<String> = config.domains.iter().map(|d| d.name.clone()).collect();
    if let Some(svc) = &config.service {
        if let Some(name) = &svc.name {
            names.insert(name.clone());
        }
    }
    names
}

/// Build the optional `default` catch-all's routing config from a parsed
/// config. Returns `None` when no `default` section is configured (the
/// default, fail-closed behaviour). Shared by startup and the SIGHUP
/// hot-reload path.
fn build_default_route_config(config: &Config) -> Result<Option<proxy::RouteConfig>, BoxError> {
    match &config.default {
        Some(default) => Ok(Some(build_route_config(
            &default.locations,
            default.forward_host,
            default.forward_port,
            "the default section",
        )?)),
        None => Ok(None),
    }
}

impl Config {
    fn load(path: &Path) -> Result<Self, BoxError> {
        let text = std::fs::read_to_string(path)
            .context(format!("read config file {}", path.display()))?;
        Self::from_str(&text)
    }

    /// Parse a config from a YAML string, then validate and normalize it.
    /// Extracted from [`load`] so the parse/validate/normalize pipeline is
    /// testable without touching the filesystem (see the `#[cfg(test)]`
    /// module at the bottom of this file).
    ///
    /// Steps:
    ///   - reject a config with neither domains nor a `default` catch-all
    ///     (startup must fail loudly, not serve nothing);
    ///   - normalize each domain name to canonical lowercase, stripping any
    ///     trailing FQDN dot — done once here so the cert store's SNI lookup,
    ///     the backends map, the fingerprint logger, and the proxy's Host/SNI
    ///     comparison all share one canonical key (RFC 1035 §3.1, RFC 6066 §3);
    ///   - validate each name as an exact hostname or a `*.suffix` wildcard
    ///     pattern (rejecting `*example.com`, a middle `*`, a one-label suffix)
    ///     and each optional per-domain `tls` block (`min_version`, `alpn`,
    ///     `client_auth` + `client_ca`);
    ///   - validate + resolve the `locations` of every domain and of the
    ///     `default` section (normalize the `path`, parse each
    ///     `proxy_pass` URL / `return`, reject duplicate paths) so a bad
    ///     location fails config load — including `--validate`.
    fn from_str(text: &str) -> Result<Self, BoxError> {
        let mut cfg: Config = serde_norway::from_str(text).context("parse config.yaml")?;
        // Refuse to serve nothing. A config must define at least one proxied domain,
        // OR (solely) a `default` catch-all, OR a reserved `service` domain —
        // otherwise startup would bind the ports but route (and TLS-terminate)
        // nothing.
        if cfg.domains.is_empty()
            && cfg.default.is_none()
            && cfg
                .service
                .as_ref()
                .and_then(|s| s.name.as_deref())
                .is_none()
        {
            return Err(
                "config.yaml defines no domains, no default catch-all, and no service name".into(),
            );
        }
        for d in &mut cfg.domains {
            d.name = normalize_domain_name(&d.name);
        }

        // Validate every configured name — a plain hostname, or a `*.suffix`
        // wildcard pattern — and its optional `tls` block. Checked in the
        // canonical form the cert store and the routing table are keyed by, so
        // `*.Example.COM.` and `*.example.com` are decided identically (and the
        // duplicate check below sees them as one pattern).
        for d in &cfg.domains {
            validate_domain_pattern(&d.name)?;
            crate::tls::validate_domain_tls(d.tls.as_ref(), &d.name)?;
        }

        // Normalize + validate the optional `service` reserved name.
        if let Some(service) = &mut cfg.service {
            if let Some(name) = &mut service.name {
                *name = normalize_domain_name(name);
                if name.is_empty() {
                    return Err("service name must be a non-empty hostname".into());
                }
                // The reserved domain is answered by the proxy itself for one
                // exact hostname; a wildcard there would make "which requests
                // the proxy answers itself" depend on matching, so it is not
                // accepted.
                validate_domain_name(name)?;
            }
            // The section must reserve *something*.
            if service.name.is_none() && !service.reserve_default {
                return Err(
                    "service reserves nothing: set `name`, `reserve_default`, or both".into(),
                );
            }
            // cert_path/key_path only make sense when there is a name to serve.
            if service.name.is_none() && (service.cert_path.is_some() || service.key_path.is_some())
            {
                return Err("service cert_path/key_path require a `name` to serve".into());
            }
            // A domain is either proxied or reserved — never both.
            if let Some(svc_name) = service.name.as_deref() {
                if cfg.domains.iter().any(|d| d.name == svc_name) {
                    return Err(format!(
                        "service domain {svc_name:?} is also configured as a proxied \
                         domain: a domain cannot be both proxied and reserved"
                    )
                    .into());
                }
            }
        }

        // Reject duplicate domain names. Two `domains` entries with the
        // same name would silently last-wins in the backends HashMap, masking
        // a config mistake. Fail loudly instead. (Checked after normalization
        // so e.g. `Example.COM` and `example.com.` are caught as the same
        // domain, not just byte-identical names.)
        let mut seen_domains = HashSet::new();
        for d in &cfg.domains {
            if !seen_domains.insert(d.name.clone()) {
                return Err(format!(
                    "duplicate domain entry for \"{}\": each domain name must be unique",
                    d.name
                )
                .into());
            }
        }

        // Validate + resolve every location (normalize the `path`, parse each
        // `proxy_pass` URL / `return`, reject duplicate paths). Done at config
        // load so a bad location fails loudly — including `--validate`, which
        // only parses (it never builds the live ArcSwap maps).
        for d in &cfg.domains {
            build_route_config(&d.locations, d.forward_host, d.forward_port, &d.name)?;
        }
        if let Some(default) = &cfg.default {
            build_route_config(
                &default.locations,
                default.forward_host,
                default.forward_port,
                "the default section",
            )?;
        }
        Ok(cfg)
    }

    /// Load the config from `path`. If the file does not exist, create the
    /// parent directory, write the default config ([`DEFAULT_CONFIG`]) to it,
    /// then load it. This lets the binary run with zero setup on a fresh system.
    fn load_or_create(path: &Path) -> Result<Self, BoxError> {
        if !path.exists() {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .context(format!("create config directory {}", parent.display()))?;
            }
            std::fs::write(path, DEFAULT_CONFIG)
                .context(format!("write default config to {}", path.display()))?;
            tracing::info!(
                config_path = %path.display(),
                "config file not found; created with default contents",
            );
        }
        Self::load(path)
    }
}

/// Canonicalize a configured domain name: ASCII-lowercase, strip a single
/// trailing `.` (FQDN marker). Applied at config load time so every internal
/// map is keyed identically; also reused by the proxy to normalize the SNI
/// and request authority before comparison/lookup.
///
/// A `*.suffix` wildcard pattern survives this unchanged apart from case and
/// the trailing dot (`*.Example.COM.` → `*.example.com`); the `*` itself is
/// validated separately by [`validate_domain_pattern`].
pub(crate) fn normalize_domain_name(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// Validate an exact hostname: dot-separated non-empty labels of ASCII
/// letters, digits, `-` and `_`, each at most 63 characters. No `*` is allowed
/// — a wildcard is only ever a whole `domains[].name`, validated by
/// [`validate_domain_pattern`].
fn validate_domain_name(name: &str) -> Result<(), BoxError> {
    if name.is_empty() {
        return Err("domain name must be a non-empty hostname".into());
    }
    if name.contains('*') {
        return Err(format!(
            "domain name {name:?} must not contain `*`: only a `domains` entry may be \
             a `*.suffix` wildcard pattern"
        )
        .into());
    }
    for label in name.split('.') {
        if label.is_empty() {
            return Err(format!(
                "domain name {name:?} has an empty label: dot-separated names may not \
                 start or end with a dot, nor contain two dots in a row"
            )
            .into());
        }
        if label.len() > 63 {
            return Err(format!(
                "domain name {name:?}: label {label:?} is longer than 63 characters"
            )
            .into());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!(
                "domain name {name:?}: label {label:?} may contain only ASCII letters, \
                 digits, `-`, and `_`"
            )
            .into());
        }
    }
    Ok(())
}

/// Validate a `domains[].name`, which may be a `*.suffix` wildcard pattern.
///
/// A pattern must be `*.` followed by at least two labels (`*.example.com`).
/// `*` is only ever the whole first label: `*example.com` and `a.*.com` are
/// rejected, as is `*.com` (a suffix of one label would cover an entire TLD).
/// The pattern's matching semantics — exactly one label, exact beats wildcard,
/// longest suffix wins — live in [`crate::tls::wildcard_matches`] and
/// [`crate::tls::matched_pattern`].
fn validate_domain_pattern(name: &str) -> Result<(), BoxError> {
    let Some(suffix) = name.strip_prefix("*.") else {
        if name.contains('*') {
            return Err(format!(
                "domain name {name:?}: `*` may only be the whole first label of a \
                 `*.suffix` pattern (e.g. \"*.example.com\")"
            )
            .into());
        }
        return validate_domain_name(name);
    };
    if suffix.contains('*') {
        return Err(format!(
            "domain name {name:?}: `*` may only be the whole first label of a \
             `*.suffix` pattern (e.g. \"*.example.com\")"
        )
        .into());
    }
    validate_domain_name(suffix)?;
    if !suffix.contains('.') {
        return Err(format!(
            "wildcard domain {name:?}: the suffix must have at least two labels \
             (e.g. \"*.example.com\")"
        )
        .into());
    }
    Ok(())
}

/// Resolve a request host to its key in the routing table, with the same
/// precedence TLS certificate selection uses: an exact configured name wins,
/// otherwise the wildcard pattern with the longest suffix (see
/// [`crate::tls::matched_pattern`]).
///
/// Wildcard entries are stored in the routing table under their pattern
/// (`*.example.com`), so without this a request that terminated TLS on the
/// wildcard certificate would find no routing entry and answer 444. The
/// returned key indexes `backends`; the request's own SNI/Host values are never
/// rewritten, and their equality is still compared exactly in `proxy.rs`.
/// `name` may be any case and may carry a trailing dot.
pub(crate) fn lookup_domain<'a>(
    backends: &'a HashMap<String, crate::proxy::RouteConfig>,
    name: &str,
) -> Option<&'a str> {
    crate::tls::matched_pattern(backends, name)
}

/// Normalize a location `path`: it must start with `/`; a single trailing
/// `/` (on anything other than the root `/`) is stripped so `/api/` and `/api`
/// are equivalent. The root `/` is kept as-is (it matches every path). Returns
/// an error for a prefix that is empty or does not start with `/`. `owner` is
/// the domain name (or `"the default section"`) the location belongs to, used
/// only to name it in error messages.
fn normalize_path_prefix(prefix: &str, owner: &str) -> Result<String, BoxError> {
    if !prefix.starts_with('/') {
        return Err(format!("location path {prefix:?} in {owner}: must start with '/'").into());
    }
    let p = if prefix.len() > 1 {
        prefix.strip_suffix('/').unwrap_or(prefix)
    } else {
        prefix
    };
    Ok(p.to_string())
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

/// PROXY-protocol mode for the HTTPS listener. Parsed by clap from the
/// `--proxy-protocol` flag / `CAUTERP_PROXY_PROTOCOL` env var.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "lower")]
enum ProxyProtocolMode {
    /// No PROXY-protocol parsing; client IP = TCP peer (today's behaviour).
    Off,
    /// Auto-detect a PROXY header per connection (works with or without an LB).
    Peek,
    /// Require a PROXY header on every connection (rejects if absent).
    Enforce,
}

impl ProxyProtocolMode {
    /// `true` if the HaProxy layer should be wired in at all.
    fn enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
    /// `true` for peek mode (`.with_peek(true)` on the HaProxy layer).
    fn peek(self) -> bool {
        matches!(self, Self::Peek)
    }
}

/// Command-line arguments (parsed via clap derive, which uses serde-style derives).
#[derive(Parser, Debug)]
#[command(
    name = "cauterp",
    about = "An SNI-aware, fail-closed TLS-terminating reverse proxy built on rama",
    version
)]
struct Cli {
    /// Path to the config file. If it does not exist, a default config is
    /// written to this path before loading.
    #[arg(
        short,
        long,
        env = "CAUTERP_CONFIG",
        default_value = "/etc/cauterp/config.yaml"
    )]
    config: PathBuf,

    /// Directory for daily-rotating log files (access.log, error.log).
    #[arg(
        short,
        long,
        env = "CAUTERP_LOG_DIR",
        default_value = "/var/log/cauterp"
    )]
    log_dir: PathBuf,

    /// Directory containing per-domain certificate subdirectories.
    #[arg(long, env = "CAUTERP_CERTS_DIR", default_value = "/etc/cauterp/certs")]
    certs_dir: PathBuf,

    /// HTTPS bind address (TLS termination).
    #[arg(long, env = "CAUTERP_HTTPS_ADDR", default_value = "0.0.0.0:443")]
    https_addr: String,

    /// HTTP bind address (301 redirect to HTTPS).
    #[arg(long, env = "CAUTERP_HTTP_ADDR", default_value = "0.0.0.0:80")]
    http_addr: String,

    /// Path to the Unix control socket (the daemon's local admin channel).
    /// A local process can connect and send a single line command; today only
    /// a bare newline (ping) is answered (`OK`), everything else is `ERR
    /// unknown command`. The socket is the foundation for a future admin API
    /// and is never exposed over the network. Set to the empty string to
    /// disable the control socket entirely.
    #[arg(
        long,
        env = "CAUTERP_CONTROL_SOCKET",
        default_value = "/run/cauterp/control.sock"
    )]
    control_socket: String,

    /// PROXY-protocol mode for the HTTPS listener (how to read the real client
    /// IP when behind a TCP load balancer). One of:
    /// - `off` (default): no PROXY-protocol parsing; client IP = TCP peer.
    /// - `peek`: auto-detect a PROXY header per connection. Works with OR
    ///   without a load balancer (no header falls back to the TCP peer).
    ///   Best for "available but not always behind an LB".
    /// - `enforce`: require a PROXY header on every connection. Safest when
    ///   always behind an LB: rejects if the LB stops sending it, rather than
    ///   silently falling back to the LB's IP.
    ///
    /// When enabled, the real client IP (from the PROXY header) is used for
    /// X-Real-IP / X-Forwarded-For / the fingerprint source_ip, instead of the
    /// TCP peer address. Applies to the HTTPS listener only (the :80 redirect
    /// listener does not parse PROXY protocol).
    #[arg(long, env = "CAUTERP_PROXY_PROTOCOL", default_value = "off")]
    proxy_protocol: ProxyProtocolMode,

    /// Per-request timeout (seconds) for a backend response: the maximum time
    /// to wait for a backend to accept the connection and return response
    /// headers. A backend that doesn't answer in time is aborted with HTTP
    /// 504 Gateway Timeout, so a single hung backend can't hold a worker
    /// (and a connection slot) indefinitely. Default 30s.
    #[arg(long, env = "CAUTERP_BACKEND_TIMEOUT_SECS", default_value = "30")]
    backend_timeout_secs: u64,

    /// Maximum request body size in bytes. A request whose body exceeds this
    /// is aborted (the body stream errors) before it can exhaust memory or
    /// pin a worker streaming an unbounded upload. The limit counts bytes as
    /// they arrive, so it also bounds chunked transfers (not only requests
    /// with a `Content-Length`). Default 10 MiB (10485760). Set to 0 to
    /// disable the limit (not recommended — re-enables an unbounded-body DoS).
    #[arg(
        long,
        env = "CAUTERP_MAX_REQUEST_BODY_BYTES",
        default_value = "10485760"
    )]
    max_request_body_bytes: u64,

    /// Idle timeout (seconds) for request and response *bodies*: if no data
    /// frame arrives within this window while a body is being transferred,
    /// the transfer is aborted. `TimeoutBody` resets on each frame, so a
    /// steady stream is never interrupted — only a stalled one. This protects
    /// against slowloris on the request side (a client that opens a
    /// connection then trickles data to hold a worker open) and a slow/stuck
    /// backend on the response side. Default 60s. Set to 0 to disable.
    #[arg(long, env = "CAUTERP_BODY_IDLE_TIMEOUT_SECS", default_value = "60")]
    body_idle_timeout_secs: u64,

    /// Grace period (seconds) for graceful shutdown. On SIGTERM/SIGINT the
    /// daemon stops accepting new connections and waits up to this long for
    /// in-flight requests to finish before exiting.
    ///
    /// This must stay *small*. A response body being streamed to a client (a
    /// large file or video download) holds its connection — and therefore a
    /// shutdown guard — for the entire transfer, which for a big file can run
    /// for minutes. Any such download in flight at shutdown time makes the
    /// drain wait out this whole period, and because the listener is already
    /// closed, that wait *is* downtime: new connections are refused for the
    /// duration. With the previous hardcoded 30s, one active download turned
    /// every restart into a 30-second outage. Downloads cut off at the
    /// deadline are not lost — clients resume them with a range request.
    ///
    /// Default 5s (long enough for any normal request to finish; the observed
    /// non-streaming request durations are single-digit milliseconds). Set to 0
    /// to exit immediately without draining.
    #[arg(long, env = "CAUTERP_SHUTDOWN_GRACE_SECS", default_value = "5")]
    shutdown_grace_secs: u64,

    /// Validate config and certificates, then exit (do not bind or serve).
    /// Exits 0 if config + certs load cleanly, non-zero on any error. Useful
    /// for CI: catch a bad config before it reaches the box. The config file
    /// must already exist (`--validate` does NOT auto-create a default config,
    /// unlike a normal start). Port availability is NOT checked (that's runtime
    /// state, not config correctness).
    #[arg(long)]
    validate: bool,
}

/// The default config written to disk when `--config` points at a non-existent
/// path. Contains a single example domain so the binary can start without manual
/// setup (the domain's cert must still be provided before it will serve).
const DEFAULT_CONFIG: &str = "\
# cauterp configuration file (YAML).
#
# `domains` maps each domain (the TLS SNI hostname, and the HTTP Host header)
# to one or more nginx-style `locations` blocks that decide where matching
# requests are forwarded (or answered directly).
#
# Certificate files for each domain are loaded, at startup, from:
#   <certs_dir>/<domain>/fullchain.pem
#   <certs_dir>/<domain>/privkey.pem
#
# If a TLS ClientHello arrives with an SNI that is NOT listed here (or carries
# no SNI at all), the TLS handshake is failed closed: no certificate is
# presented and no domain is leaked back to the scanner. (This is the default,
# fail-closed security model. To instead catch-all unknown hosts, add a
# `default` section — see below.)
#
# Each domain may optionally specify explicit cert/key paths:
#
#   domains:
#     - name: example.com
#       cert_path: /etc/letsencrypt/live/example.com/fullchain.pem
#       key_path: /etc/letsencrypt/live/example.com/privkey.pem
#       locations:
#         - proxy_pass: \"http://127.0.0.1:8080\"
#
# --- Location blocks (nginx-style) ----------------------------------------
# Each entry under a domain's `locations` matches a URL path prefix and either
# proxies or answers directly. `path` defaults to `/` (match every path) when
# omitted. Longest matching prefix wins; a path that matches no location gets a
# 404. Segment-boundary match: `/api` matches `/api` and `/api/...` but not
# `/api-v2`. The request path is forwarded to the backend unmodified.
#
#     - proxy_pass: \"http://127.0.0.1:8080\"   # or \"https://host:port\" for TLS
#     - return: 404                           # answer directly, empty body
#     - return: { status: 301, location: \"https://elsewhere/\" }   # redirect
#
#   domains:
#     - name: app.example.com
#       locations:
#         - proxy_pass: \"http://127.0.0.1:4000\"
#         - path: /api
#           proxy_pass: \"http://127.0.0.1:5000\"
#         - path: /admin
#           return: 403
#
# forward_host / forward_port (optional, per domain, default false): when true,
# send X-Forwarded-Host (the public domain) / X-Forwarded-Port (443) to the
# backend. Both are stripped otherwise.
#
#   domains:
#     - name: app.example.com
#       forward_host: true
#       forward_port: true
#       locations:
#         - proxy_pass: \"http://127.0.0.1:8080\"
#
# Catch-all host (OPTIONAL): a `default` section turns the proxy into a
# catch-all. TLS connections whose SNI matches no configured domain (or that
# carry no SNI) are terminated with this default certificate and served by the
# default locations, instead of failing closed. Omit `default` entirely to keep
# the fail-closed security model. Its certificate files resolve to
# <certs_dir>/default/{fullchain,privkey}.pem unless cert_path/key_path are
# set. Supports the same `locations` blocks as a domain.
#
#   default:
#     # cert_path: /path/to/default/fullchain.pem
#     # key_path: /path/to/default/privkey.pem
#     locations:
#       - proxy_pass: \"http://127.0.0.1:9999\"
#
# Reserved service domain (OPTIONAL): a `service` section reserves a domain the
# proxy answers ITSELF (built-in content) instead of forwarding to a backend.
# This is where a dashboard / /health routes will live; today it serves a
# hello-world page. `name` needs a certificate under <certs_dir>/<name>/ (or
# explicit cert_path/key_path) and must NOT also be listed under `domains`.
# `reserve_default: true` also reserves the no-domain default route (unmatched
# hosts get the service page instead of the next-hop or 444).
#
#   service:
#     name: service.local
#     reserve_default: false
#     # cert_path: /path/to/service/fullchain.pem
#     # key_path: /path/to/service/privkey.pem

domains:
  - name: example.local
    locations:
      - proxy_pass: \"http://127.0.0.1:8080\"
";

/// Pre-bind check: try to bind a `std::net::TcpListener` and immediately drop
/// it. This catches permission errors and port-in-use errors *before* entering the
/// graceful shutdown runtime, so the user gets a clear message and a clean exit
/// instead of a panic deep inside a spawned task.
fn check_port_available(addr: SocketAddr, label: &str) -> Result<(), BoxError> {
    match std::net::TcpListener::bind(addr) {
        Ok(_) => Ok(()), // Port is free; the std listener is dropped here.
        Err(e) => {
            let msg = match e.kind() {
                std::io::ErrorKind::PermissionDenied => format!(
                    "{label}: bind {addr} failed: permission denied — \
                     are you root? (ports < 1024 require root or CAP_NET_BIND_SERVICE)",
                ),
                std::io::ErrorKind::AddrInUse => format!(
                    "{label}: bind {addr} failed: address already in use — \
                     another process is listening on this port",
                ),
                _ => format!("{label}: bind {addr} failed: {e}"),
            };
            Err(msg.into())
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP → HTTPS redirect (port 80 → port 443)
// ---------------------------------------------------------------------------

/// Strip the port from a `Host` header value, matching nginx's `$host`
/// variable (the hostname WITHOUT its port):
///
///   `example.com`     → `example.com`
///   `example.com:80`  → `example.com`
///   `[::1]`           → `[::1]`
///   `[::1]:8080`      → `[::1]`
///
/// A bracketed IPv6 literal ends at the closing `]`; any `:port` after it is
/// the port. A bare reg-name has at most one trailing `:port` (split on the
/// last `:`). A malformed host (an IPv6 literal with no closing `]`) is
/// returned unchanged.
fn host_without_port(host: &str) -> &str {
    if host.starts_with('[') {
        match host.find(']') {
            Some(end) => &host[..=end],
            None => host,
        }
    } else {
        host.rsplit_once(':').map(|(name, _)| name).unwrap_or(host)
    }
}

/// Build the `Location` for the :80 → :443 redirect — nginx-compatible
/// `return 301 https://$host$request_uri`. The host port is stripped (so
/// `Host: a.com:80` redirects to `https://a.com/...`, not
/// `https://a.com:80/...`); the path and query are preserved verbatim. The
/// TLS port is implicit 443 (the public port cauterp terminates TLS on,
/// matching the hardcoded `X-Forwarded-Port: 443` we send backends).
fn https_redirect_location(host: &str, path: &str, query: &str) -> String {
    let host = host_without_port(host);
    if query.is_empty() {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}{path}?{query}")
    }
}

// ---------------------------------------------------------------------------
// Fingerprint logging service
// ---------------------------------------------------------------------------

/// A `Service` that logs JA3/JA4 fingerprints (plus SNI + source IP) for every
/// TLS connection, then delegates to the inner service (the TLS acceptor + HTTP
/// stack). It sits between `PeekTlsClientHelloService` and `TlsAcceptorLayer`,
/// so it sees the parsed `ClientHello` for *every* connection — including ones
/// whose SNI will later fail the handshake.
///
/// Defined as a named struct (rather than `service_fn`) because the input type
/// `InputWithClientHello<...>` carries a complex inner IO type that the compiler
/// can't infer from a bare closure.
#[derive(Clone)]
struct FingerprintService<S> {
    inner: S,
    /// Known domain names, behind ArcSwap so a SIGHUP config reload is
    /// immediately visible to the fingerprint service without restart.
    domains: Arc<ArcSwap<HashSet<String>>>,
}

impl<S, I> Service<InputWithClientHello<I>> for FingerprintService<S>
where
    S: Service<I, Error: Into<BoxError>>,
    I: rama::extensions::ExtensionsRef + Send + 'static,
{
    type Output = S::Output;
    type Error = BoxError;

    async fn serve(&self, iwch: InputWithClientHello<I>) -> Result<Self::Output, Self::Error> {
        let InputWithClientHello {
            input,
            client_hello,
        } = iwch;
        // Resolve the source IP for fingerprint logging. Prefer the PROXY-
        // protocol-supplied address (a `Forwarded` extension inserted by the
        // HaProxy layer, when enabled) so the real client IP is logged even
        // behind a TCP load balancer; fall back to the TCP peer (`SocketInfo`)
        // when no PROXY header was present (proxy-protocol off, or peek mode
        // with no header). `Forwarded::client_socket_addr()` preserves the
        // source port from the PROXY header; `SocketInfo::peer_addr()` is the
        // TCP peer. Both are `SocketAddress`, the type `log_fingerprint` wants.
        let src_ip = input
            .extensions()
            .get_ref::<Forwarded>()
            .and_then(Forwarded::client_socket_addr)
            .or_else(|| {
                input
                    .extensions()
                    .get_ref::<SocketInfo>()
                    .map(|s| s.peer_addr())
            });
        // Normalize the SNI to the same canonical lowercase form the domain set is
        // keyed by, so a mixed-case SNI still resolves for fingerprint logging.
        let sni = client_hello
            .ext_server_name()
            .map(|d| crate::normalize_domain_name(d.as_str()));
        let resolved = sni.as_deref().filter(|s| self.domains.load().contains(*s));
        fingerprint::log_fingerprint(
            Some(&client_hello),
            src_ip.as_ref(),
            sni.as_deref(),
            resolved,
        );
        self.inner.serve(input).await.map_err(Into::into)
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    // Parse CLI args first so --help / --version work before anything else.
    let cli = Cli::parse();

    // Initialise logging (daily-rotating access.log + error.log, gzip archival).
    // The guards must live for the duration of the program. If the log directory
    // is not writable, exit with a clear message to stderr/journald instead of
    // a panic (which truncates in journald and causes a restart-loop).
    let _log_guards = logging::init_logging(&cli.log_dir).unwrap_or_else(|e| {
        eprintln!("fatal: {e:#}");
        std::process::exit(1);
    });

    tracing::info!(
        config_path = %cli.config.display(),
        log_dir = %cli.log_dir.display(),
        certs_dir = %cli.certs_dir.display(),
        "cauterp starting",
    );

    // Load config. In --validate mode the file MUST exist (no auto-create):
    // validating a default config we just wrote would be meaningless. In normal
    // mode, auto-create a default config on a fresh system (zero-setup).
    let config = if cli.validate {
        Config::load(&cli.config)?
    } else {
        Config::load_or_create(&cli.config)?
    };

    let domain_names: HashSet<String> = build_domain_names(&config);
    let backends: HashMap<String, proxy::RouteConfig> =
        build_backend_map(&config).context("build routing config")?;
    let backends = Arc::new(ArcSwap::from_pointee(backends));
    // The optional `default` catch-all routing config (`None` = fail-closed).
    let default_route = Arc::new(ArcSwap::from_pointee(
        build_default_route_config(&config).context("build default routing config")?,
    ));
    // The optional `service` reserved-domain config (`None` = no reserved routes).
    let service = Arc::new(ArcSwap::from_pointee(config.service.clone()));
    let domain_names = Arc::new(ArcSwap::from_pointee(domain_names));

    tracing::info!(
        domains = ?config.domains.iter().map(|d| &d.name).collect::<Vec<_>>(),
        default = config.default.is_some(),
        service_name = ?config.service.as_ref().and_then(|s| s.name.as_deref()),
        "loaded configuration",
    );

    let cert_store = Arc::new(tls::CertStore::load(
        &config.domains,
        &cli.certs_dir,
        config.default.as_ref(),
        config.service.as_ref(),
    )?);
    let loaded_expiry = cert_store.loaded_expiry_snapshot();

    // Startup cert-expiry check: log every cert's status once (INFO healthy /
    // WARN within 30 days / ERROR expired). Runs before the server binds so the
    // operator sees the cert state in the startup logs. The renewal-detection
    // half is a no-op here (disk cert == loaded cert, just read).
    tls::check_cert_expiry(&config.domains, &cli.certs_dir, &loaded_expiry, true);
    // Also check the `default` catch-all cert's status at startup.
    if let Some((path, not_after)) = cert_store.default_expiry.load().as_ref() {
        tls::check_default_cert_expiry(path, not_after, true);
    }

    // --validate: config parsed, normalized, duplicate-checked, and certs
    // loaded + expiry-checked. Nothing left to validate — ports and binding
    // are runtime state, not config correctness. Exit 0.
    if cli.validate {
        tracing::info!(
            domains = config.domains.len(),
            "config and certificates validated successfully",
        );
        return Ok(());
    }

    // Clone the data the periodic monitor and SIGHUP handler need before
    // `config` / `cli` get consumed by the server spawn closures below.
    let monitor_certs_dir = cli.certs_dir.clone();
    // The SIGHUP handler re-reads config.yaml, so it needs the config path
    // and certs_dir (for resolving cert paths). It does NOT need the parsed
    // config itself — it re-parses from disk on each SIGHUP.
    let reload_config_path = cli.config.clone();
    let reload_certs_dir = cli.certs_dir.clone();

    // ArcSwap handles shared between the acceptor (reads), the SIGHUP handler
    // (swaps), and the periodic monitor (reads). All three see the same
    // current snapshot after a reload.
    let cert_store_for_reload = cert_store.clone();
    let cert_store_for_monitor = cert_store.clone();
    let backends_for_reload = backends.clone();
    let domain_names_for_reload = domain_names.clone();
    let default_route_for_reload = default_route.clone();
    let service_for_reload = service.clone();
    let backends_for_serve = backends.clone();
    let domain_names_for_serve = domain_names.clone();
    let default_route_for_serve = default_route.clone();
    let service_for_serve = service.clone();

    let tls_config = tls::build_server_config(cert_store);

    // Parse bind addresses and pre-check port availability. Doing this before
    // entering the graceful-shutdown runtime lets us exit with a clear error
    // message instead of panicking inside a spawned task.
    let https_addr: SocketAddr = cli
        .https_addr
        .parse()
        .context(format!("invalid --https-addr: {}", cli.https_addr))?;
    let http_addr: SocketAddr = cli
        .http_addr
        .parse()
        .context(format!("invalid --http-addr: {}", cli.http_addr))?;

    check_port_available(https_addr, "HTTPS").context("cannot bind HTTPS port")?;
    check_port_available(http_addr, "HTTP").context("cannot bind HTTP port")?;

    // Keep copies for the startup log line; the originals move into the spawn
    // closures below.
    let https_addr_log = https_addr;
    let http_addr_log = http_addr;
    // Copy before the HTTPS spawn closure moves it (it's Copy, but the closure
    // is `async move` and would move the whole `cli` if we read `cli.proxy_protocol`
    // inside it; capturing the copy keeps `cli` usable for the HTTP closure if needed).
    let proxy_protocol = cli.proxy_protocol;
    let backend_timeout = Duration::from_secs(cli.backend_timeout_secs);
    let max_request_body_bytes = cli.max_request_body_bytes as usize;
    let body_idle_timeout = Duration::from_secs(cli.body_idle_timeout_secs);

    let shutdown = Shutdown::default();

    // Second-interrupt force-exit. rama's `Shutdown::default()` installs a
    // one-shot signal handler (`tokio_graceful::default_signal`) that triggers
    // graceful shutdown on the FIRST SIGINT/SIGTERM and is then consumed;
    // tokio's signal driver keeps intercepting subsequent signals but, with no
    // receiver awaiting them, silently drops them — so without this task a
    // second Ctrl+C (or a second SIGTERM) is swallowed and the operator is
    // stuck waiting out the 30s graceful window.
    //
    // This detached task counts SIGINT+SIGTERM and force-exits on the second.
    // It is a plain `tokio::spawn` (NOT `shutdown.spawn_task_fn` — no guard) so
    // it is not cancelled by graceful shutdown and stays alive through the
    // window; it only ends when the runtime drops at process exit. tokio
    // broadcasts each signal to all waiters, so the first signal is received
    // here AND by rama's handler (which starts graceful shutdown) — no
    // conflict.
    tokio::spawn(async {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut sigint) = signal(SignalKind::interrupt()) else {
            tracing::error!("failed to install second-signal SIGINT handler");
            return;
        };
        let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
            tracing::error!("failed to install second-signal SIGTERM handler");
            return;
        };
        let mut n = 0;
        loop {
            tokio::select! {
                _ = sigint.recv() => {},
                _ = sigterm.recv() => {},
            }
            n += 1;
            if n == 1 {
                tracing::info!(
                    "interrupt received; graceful shutdown in progress \
                     (press Ctrl+C again to force exit)"
                );
            } else {
                tracing::warn!("second interrupt signal received; forcing exit");
                std::process::exit(130);
            }
        }
    });

    // --- Periodic cert-expiry monitor -----------------------------------------
    // Re-checks every 24h. Catches certs approaching expiry during runtime and
    // detects on-disk renewals (disk cert ≠ loaded cert → WARN "restart
    // required"). Plain `tokio::spawn` (not `shutdown.spawn_task_fn` — no guard):
    // the monitor is just a periodic sleep+check loop, cancelled cleanly when the
    // runtime drops at shutdown. It only logs WARN/ERROR (no healthy-cert INFO
    // noise every 24h); the startup check above already logged the initial state.
    // --- SIGHUP: zero-downtime hot-reload (config + certs) -----------------------
    // On SIGHUP (or `systemctl reload cauterp`), re-read config.yaml, rebuild
    // the backend routing table + domain-name set + certificates, and swap all
    // three via ArcSwap. New requests/handshakes immediately see the updated
    // config; in-flight requests/connections keep their old snapshot — zero
    // downtime, no restart. This is the nginx-equivalent: `systemctl reload
    // cauterp` re-reads the full config.
    //
    // All-or-nothing: if config parse OR cert load fails, NOTHING is swapped —
    // the old config and certs remain in effect. This prevents a partial reload
    // (e.g. new backends but old certs for a newly-added domain) that could
    // break serving.
    //
    // What CANNOT be reloaded (requires restart): listen addresses, log dir,
    // certs dir, proxy-protocol mode, log format — these are CLI args bound at
    // startup.
    tokio::spawn(async move {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut sighup) = signal(SignalKind::hangup()) else {
            tracing::error!("failed to install SIGHUP handler");
            return;
        };
        loop {
            if sighup.recv().await.is_none() {
                break;
            }
            tracing::info!("SIGHUP received; reloading config and certificates");

            // 1. Re-read + parse + validate config.yaml (strict: file must
            //    exist, no auto-create — we're already running, so it existed
            //    at startup).
            let new_config = match Config::load(&reload_config_path) {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        "config reload failed; continuing with previous config and certificates",
                    );
                    continue;
                }
            };

            // 2. Build new backend map + domain-name set + the optional
            //    `default` catch-all routing config from the new config. These
            //    resolve + validate the new locations; a bad location aborts the
            //    reload (all-or-nothing) so the old config stays in effect.
            let new_backends = match build_backend_map(&new_config) {
                Ok(m) => m,
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        "routing config reload failed; continuing with previous config and certificates",
                    );
                    continue;
                }
            };
            let new_domain_names = build_domain_names(&new_config);
            let new_default_route = match build_default_route_config(&new_config) {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        "default routing config reload failed; continuing with previous config and certificates",
                    );
                    continue;
                }
            };

            // 3. Build new cert maps from the new config's domain list, plus the
            //    optional `default` catch-all cert. This re-reads every
            //    cert+key from disk. If any cert fails to load, abort the
            //    entire reload (all-or-nothing).
            let (new_cert_configs, new_loaded_expiry) = match tls::build_cert_maps(
                &new_config.domains,
                &reload_certs_dir,
                new_config.service.as_ref(),
            ) {
                Ok(maps) => maps,
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        "cert reload failed; continuing with previous config and certificates",
                    );
                    continue;
                }
            };
            let (new_default_config, new_default_expiry) = match tls::build_default_cert_config(
                new_config.default.as_ref(),
                &reload_certs_dir,
            ) {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        "default-cert reload failed; continuing with previous config and certificates",
                    );
                    continue;
                }
            };

            // 4. All of the rebuilt pieces are consistent — swap them. The
            //    stores are not truly atomic (microseconds apart), but all are
            //    from the same config generation, so the brief mixed state is
            //    consistent (e.g. new backends + old certs for a domain that
            //    exists in both old and new — harmless).
            cert_store_for_reload
                .configs
                .store(Arc::new(new_cert_configs));
            cert_store_for_reload
                .loaded_expiry
                .store(Arc::new(new_loaded_expiry));
            cert_store_for_reload
                .default_config
                .store(Arc::new(new_default_config));
            cert_store_for_reload
                .default_expiry
                .store(Arc::new(new_default_expiry));
            backends_for_reload.store(Arc::new(new_backends));
            domain_names_for_reload.store(Arc::new(new_domain_names));
            default_route_for_reload.store(Arc::new(new_default_route));
            service_for_reload.store(Arc::new(new_config.service.clone()));

            tracing::info!(
                domains = new_config.domains.len(),
                default = new_config.default.is_some(),
                service_name = ?new_config.service.as_ref().and_then(|s| s.name.as_deref()),
                "config and certificates hot-reloaded successfully",
            );

            // Log the new cert state immediately (same as startup check).
            let expiry = cert_store_for_reload.loaded_expiry_snapshot();
            tls::check_cert_expiry(&new_config.domains, &reload_certs_dir, &expiry, true);
            if let Some((path, not_after)) = cert_store_for_reload.default_expiry.load().as_ref() {
                tls::check_default_cert_expiry(path, not_after, true);
            }
        }
    });

    // --- Periodic cert-expiry monitor -----------------------------------------
    // Re-checks every 24h. Reads a FRESH snapshot from the ArcSwap each interval
    // so it sees post-SIGHUP-reload config + certs, not stale startup data.
    // Plain `tokio::spawn` (not `shutdown.spawn_task_fn` — no guard): cancelled
    // cleanly when the runtime drops at shutdown. Only logs WARN/ERROR (no
    // healthy-cert INFO noise every 24h); the startup check already logged
    // the initial state.
    //
    // The monitor needs the *current* domain list (for cert paths) — not the
    // one from startup. We can't easily share an ArcSwap of Vec<DomainConfig>
    // because the SIGHUP handler consumes its parsed config. Instead, the
    // monitor re-reads the domain list from the current cert store's
    // loaded_expiry keys (which are always in sync after a reload). The cert
    // paths are resolved the same way as CertStore::load (explicit path or
    // certs_dir/<domain>/fullchain.pem), so we reconstruct a minimal
    // DomainConfig list from the cert store's current state.
    tokio::spawn(async move {
        let interval = std::time::Duration::from_secs(24 * 60 * 60);
        loop {
            tokio::time::sleep(interval).await;
            let loaded_expiry = cert_store_for_monitor.loaded_expiry_snapshot();
            // Build a minimal domain list from the current cert store state.
            let domains: Vec<DomainConfig> = loaded_expiry
                .keys()
                .map(|name| DomainConfig {
                    name: name.clone(),
                    locations: vec![],
                    cert_path: None,
                    key_path: None,
                    forward_host: false,
                    forward_port: false,
                    tls: None,
                })
                .collect();
            tls::check_cert_expiry(&domains, &monitor_certs_dir, &loaded_expiry, false);
            // Also check the `default` catch-all cert (reads a fresh snapshot
            // of its loaded path + not-after, so it sees post-reload state).
            if let Some((path, not_after)) = cert_store_for_monitor.default_expiry.load().as_ref() {
                tls::check_default_cert_expiry(path, not_after, false);
            }
        }
    });

    // --- :443 TLS-terminating reverse proxy -------------------------------------
    shutdown.spawn_task_fn(async move |guard| {
        let exec = Executor::graceful(guard);

        // Build one shared, pooled backend HTTP client for the whole HTTPS
        // listener. It is cloned per connection (cheaply, sharing the
        // connection pool) so backend connections are reused via keepalive
        // instead of a fresh TCP connection per request — the most important
        // throughput property of a reverse proxy under load.
        let backend_client = match proxy::build_backend_client(exec.clone()) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = %e, "failed to build backend HTTP client");
                eprintln!("fatal: failed to build backend HTTP client: {e}");
                std::process::exit(1);
            }
        };

        let proxy_svc = proxy::ProxyService::new(
            backends_for_serve.clone(),
            default_route_for_serve.clone(),
            service_for_serve.clone(),
            backend_client,
            backend_timeout,
            body_idle_timeout,
        );
        // Cap the request body size (a hard byte counter on the streamed
        // body, so chunked transfers are bounded too — not only requests
        // with a `Content-Length`). `BodyLimitLayer` re-boxes the body into
        // `Body`, so the service still satisfies `HttpServer`'s
        // `Service<Request, Output = Response>` bound. `0` = unlimited.
        let body_limited =
            (BodyLimitLayer::new(max_request_body_bytes),).into_layer(proxy_svc.clone());
        // Layer a protocol-upgrade tunnel *under* the HTTP server: requests
        // that ask for an HTTP upgrade (h1 `Connection: upgrade` with any
        // `Upgrade` token — WebSocket, DERP, tailscale-control-protocol — or
        // the h2 WebSocket extended-CONNECT) are routed to the upgrade
        // responder+handler, which forwards the handshake to the backend
        // (using the raw `proxy_svc`, bypassing the body limit — an upgrade
        // handshake has no body) and then bridges the two upgraded streams as
        // a raw byte tunnel. Other requests fall through to the body-limited
        // proxy service. The handler runs on the graceful executor so in-flight
        // tunnels complete during shutdown. See `proxy::upgrade_proxy_layer`.
        let proxy_svc = proxy::upgrade_proxy_service(exec.clone(), proxy_svc, body_limited);
        let http_svc = HttpServer::auto(exec.clone()).service(proxy_svc);

        // Terminate TLS, and store the parsed ClientHello so the proxy service can
        // read back the SNI used for the handshake (for the Host/SNI check).
        // ConsumeErrLayer swallows TLS-acceptor errors (handshake failures) so
        // the composed service is Infallible (the HTTP server requires it). The
        // DEFAULT variant logs consumed errors at ERROR, but for this
        // fail-closed proxy every TLS-acceptor error is an *expected
        // adversarial* outcome (unknown/missing SNI rejected by the cert
        // resolver, or a corrupt ClientHello from a scanner) — not a sign that
        // cauterp itself is broken. Trace them at WARN instead, so ERROR stays
        // reserved for real faults (backend unreachable, config load failure).
        // The cert resolver in `tls.rs` already logs a specific WARN per
        // fail-closed case; this layer's WARN is the catch-all for any other
        // handshake error (e.g. a malformed ClientHello that fails before SNI
        // resolution).
        let tls_and_http = (
            ConsumeErrLayer::trace_as_warning(),
            TlsAcceptorLayer::new(tls_config).with_store_client_hello(true),
        )
            .into_layer(http_svc);

        // Fingerprint logging sits *between* the ClientHello peeker and the TLS
        // acceptor. At this point we have the parsed ClientHello (for JA3/JA4)
        // and the TCP peer address (SocketInfo) — both available regardless of
        // whether the handshake will later succeed or fail. This is what lets us
        // fingerprint probing traffic, not just accepted requests.
        let domains = domain_names_for_serve.clone();
        let fp_svc = FingerprintService {
            inner: tls_and_http,
            domains,
        };

        // Non-TLS traffic on :443 is rejected by the peeker's default
        // fallback (RejectService / NoTlsRejectError) — nothing else speaks
        // plain HTTP on this port.
        let peek_svc = PeekTlsClientHelloService::new(fp_svc);

        // PROXY-protocol layer (optional). Sits OUTSIDE the TLS peeker: the
        // PROXY header arrives on the raw TCP stream BEFORE the TLS
        // ClientHello, so it must be consumed first. The HaProxy layer strips
        // the header and inserts a `Forwarded` extension (carrying the real
        // client IP+port) into the IO's extensions, which rama then propagates
        // to the request. The fingerprint service and proxy read that via
        // `Forwarded::client_socket_addr()` / `client_ip()` (falling back to
        // `SocketInfo` when no PROXY header was present, i.e. `off`/`peek`-no-
        // header). `peek` auto-detects the header (works with or without an
        // LB); `enforce` requires it (rejects if the LB stops sending it).
        //
        // The two arms produce different concrete service types, so we unify
        // them with `Service::boxed()` (rama's object-safe `BoxService`).
        let serve_svc = if proxy_protocol.enabled() {
            let mut haproxy = HaProxyLayer::new();
            if proxy_protocol.peek() {
                haproxy = haproxy.with_peek(true);
            }
            haproxy.into_layer(peek_svc).boxed()
        } else {
            peek_svc.boxed()
        };

        // Bind inside the graceful task; the port was pre-checked above, but a
        // TOCTOU race is still possible. On failure, log and exit — there
        // is nothing to gracefully shut down.
        match TcpListener::bind_address(&https_addr, exec).await {
            Ok(listener) => listener.serve(serve_svc).await,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    addr = %https_addr,
                    "failed to bind HTTPS listener",
                );
                eprintln!("fatal: failed to bind {https_addr}: {e}");
                std::process::exit(1);
            }
        }
    });

    // --- :80 plain-HTTP redirect to https -------------------------------------
    shutdown.spawn_task_fn(async move |guard| {
        let exec = Executor::graceful(guard);
        let redirect = service_fn(|req: Request| async move {
            // nginx-compatible http→https redirect: `return 301 https://$host$request_uri`.
            // `$host` is the Host header's hostname WITHOUT its port (so
            // `Host: a.com:80` → `https://a.com/...`, not `https://a.com:80/...`).
            // The path and query are preserved verbatim; the TLS port is implicit
            // 443 (the public port cauterp terminates TLS on — matching the
            // hardcoded `X-Forwarded-Port: 443` we send backends).
            let host = req
                .headers()
                .get("host")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
                .unwrap_or_default();
            let path = req.uri().path_or_root();
            let query = req.uri().query_or_empty();
            let location = https_redirect_location(&host, &path, &query);
            Ok::<Response, Infallible>(
                Response::builder()
                    .status(301)
                    .header("location", location)
                    .body(Body::empty())
                    .unwrap_or_else(|_| Response::new(Body::empty())),
            )
        });
        match TcpListener::bind_address(&http_addr, exec.clone()).await {
            Ok(listener) => {
                listener
                    .serve(HttpServer::auto(exec).service(redirect))
                    .await
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    addr = %http_addr,
                    "failed to bind HTTP listener",
                );
                eprintln!("fatal: failed to bind {http_addr}: {e}");
                std::process::exit(1);
            }
        }
    });

    // --- control socket (local admin channel) --------------------------------
    // A Unix domain socket for a future admin API (status, stats, drain, etc.).
    // Today it accepts connections and replies to a bare ping; the accept loop
    // and line framing are in place so adding commands is a localized change.
    // Plain `tokio::spawn` (not `shutdown.spawn_task_fn`): the accept loop is
    // cheap and is cancelled cleanly when the runtime drops at shutdown. An
    // empty `--control-socket` string disables it.
    let control_socket_path = cli.control_socket.clone();
    if !control_socket_path.is_empty() {
        match control::bind(&PathBuf::from(&control_socket_path)) {
            Ok(listener) => {
                tokio::spawn(async move {
                    if let Err(e) = control::serve(listener).await {
                        tracing::error!(error = %e, "control socket stopped");
                    }
                });
            }
            Err(e) => {
                // Non-fatal: the proxy's core job (terminate TLS, forward) does
                // not depend on the control socket. Log and continue rather
                // than taking the whole daemon down for a missing runtime dir.
                tracing::warn!(
                    error = %e,
                    control_socket = %control_socket_path,
                    "failed to bind control socket; continuing without it",
                );
            }
        }
    } else {
        tracing::info!("control socket disabled (--control-socket is empty)");
    }

    tracing::info!(
        https_addr = %https_addr_log,
        http_addr = %http_addr_log,
        "cauterp listening (https + http-redirect)",
    );

    // Bounded graceful drain: stop accepting, give in-flight requests this
    // long to finish, then exit. See `--shutdown-grace-secs` for why this is
    // deliberately short — a streamed download would otherwise pin the drain
    // (and the resulting downtime) to the full limit.
    let shutdown_grace = Duration::from_secs(cli.shutdown_grace_secs);
    shutdown
        .shutdown_with_limit(shutdown_grace)
        .await
        .context("graceful shutdown")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // --- host_without_port ---------------------------------------------------

    #[test]
    fn host_without_port_strips_port() {
        assert_eq!(host_without_port("example.com:80"), "example.com");
        assert_eq!(host_without_port("example.com:443"), "example.com");
        assert_eq!(host_without_port("example.com:8080"), "example.com");
    }

    #[test]
    fn host_without_port_keeps_portless_host() {
        assert_eq!(host_without_port("example.com"), "example.com");
        assert_eq!(host_without_port(""), "");
    }

    #[test]
    fn host_without_port_handles_ipv6_literal() {
        // Bracketed IPv6: the host ends at the closing `]`.
        assert_eq!(host_without_port("[::1]"), "[::1]");
        assert_eq!(host_without_port("[::1]:8080"), "[::1]");
        assert_eq!(host_without_port("[2001:db8::1]:80"), "[2001:db8::1]");
        // Malformed (no closing bracket): left unchanged.
        assert_eq!(host_without_port("[::1"), "[::1");
    }

    // --- https_redirect_location --------------------------------------------

    #[test]
    fn redirect_location_301_uses_https_no_port() {
        // nginx `return 301 https://$host$request_uri`: 443 implicit, no port.
        assert_eq!(
            https_redirect_location("example.com:80", "/", ""),
            "https://example.com/"
        );
        assert_eq!(
            https_redirect_location("example.com", "/path", ""),
            "https://example.com/path"
        );
    }

    #[test]
    fn redirect_location_preserves_path_and_query() {
        assert_eq!(
            https_redirect_location("example.com:80", "/search", "q=42"),
            "https://example.com/search?q=42"
        );
        assert_eq!(
            https_redirect_location("a.com", "/x/y", "a=1&b=2"),
            "https://a.com/x/y?a=1&b=2"
        );
    }

    #[test]
    fn redirect_location_handles_ipv6_host() {
        assert_eq!(
            https_redirect_location("[::1]:8080", "/", ""),
            "https://[::1]/"
        );
    }

    // --- normalize_domain_name ----------------------------------------------

    #[test]
    fn normalize_domain_name_lowercases() {
        assert_eq!(normalize_domain_name("Example.COM"), "example.com");
        assert_eq!(normalize_domain_name("EXAMPLE.LOCAL"), "example.local");
    }

    #[test]
    fn normalize_domain_name_strips_trailing_dot() {
        assert_eq!(normalize_domain_name("example.com."), "example.com");
        assert_eq!(normalize_domain_name("A."), "a");
        // Only a single trailing dot is stripped (per the impl: strip_suffix('.')).
        assert_eq!(normalize_domain_name("a.."), "a.");
    }

    #[test]
    fn normalize_domain_name_preserves_inner_dots() {
        assert_eq!(normalize_domain_name("a.b.c"), "a.b.c");
    }

    #[test]
    fn normalize_domain_name_keeps_wildcard_prefix() {
        assert_eq!(normalize_domain_name("*.Example.COM."), "*.example.com");
    }

    // --- validate_domain_pattern --------------------------------------------

    #[test]
    fn validate_domain_pattern_accepts_exact_and_wildcard() {
        assert!(validate_domain_pattern("example.com").is_ok());
        assert!(validate_domain_pattern("a-b.example.co.uk").is_ok());
        assert!(validate_domain_pattern("*.example.com").is_ok());
        assert!(validate_domain_pattern("*.eu.example.co.uk").is_ok());
    }

    #[test]
    fn validate_domain_pattern_rejects_malformed_wildcards() {
        // `*` must be a whole label, at the front.
        assert!(validate_domain_pattern("*example.com").is_err());
        assert!(validate_domain_pattern("a.*.com").is_err());
        assert!(validate_domain_pattern("a.b*.com").is_err());
        assert!(validate_domain_pattern("*").is_err());
        // A one-label suffix would claim a whole TLD.
        assert!(validate_domain_pattern("*.com").is_err());
        assert!(validate_domain_pattern("*.").is_err());
    }

    #[test]
    fn validate_domain_pattern_rejects_bad_labels() {
        assert!(validate_domain_pattern("").is_err());
        assert!(validate_domain_pattern("a..b").is_err());
        assert!(validate_domain_pattern(".a").is_err());
        assert!(validate_domain_pattern("a b.com").is_err());
        assert!(validate_domain_pattern("a/b.com").is_err());
    }

    // --- lookup_domain (wildcard-aware routing-table resolution) ------------

    fn backends_from(yaml: &str) -> HashMap<String, proxy::RouteConfig> {
        build_backend_map(&Config::from_str(yaml).unwrap()).unwrap()
    }

    #[test]
    fn lookup_domain_prefers_exact_over_wildcard() {
        let backends = backends_from(
            r#"
domains:
  - name: "*.example.com"
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
  - name: app.example.com
    locations:
      - proxy_pass: "http://127.0.0.1:6000"
"#,
        );
        assert_eq!(
            lookup_domain(&backends, "app.example.com"),
            Some("app.example.com")
        );
        assert_eq!(
            lookup_domain(&backends, "other.example.com"),
            Some("*.example.com")
        );
    }

    #[test]
    fn lookup_domain_picks_longest_wildcard_suffix() {
        let backends = backends_from(
            r#"
domains:
  - name: "*.example.com"
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
  - name: "*.eu.example.com"
    locations:
      - proxy_pass: "http://127.0.0.1:6000"
"#,
        );
        assert_eq!(
            lookup_domain(&backends, "a.eu.example.com"),
            Some("*.eu.example.com")
        );
        assert_eq!(
            lookup_domain(&backends, "a.us.example.com"),
            Some("*.example.com")
        );
    }

    #[test]
    fn lookup_domain_rejects_wildcard_deeper_than_one_label() {
        let backends = backends_from(
            r#"
domains:
  - name: "*.example.com"
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
"#,
        );
        assert_eq!(lookup_domain(&backends, "a.b.example.com"), None);
        assert_eq!(lookup_domain(&backends, "example.com"), None);
        assert_eq!(lookup_domain(&backends, "unrelated.invalid"), None);
    }

    #[test]
    fn lookup_domain_normalizes_case_and_trailing_dot() {
        let backends = backends_from(
            r#"
domains:
  - name: "*.Example.COM."
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
"#,
        );
        assert_eq!(
            lookup_domain(&backends, "Shop.EXAMPLE.com."),
            Some("*.example.com")
        );
    }

    #[test]
    fn config_from_str_parses_wildcard_tls_block() {
        let yaml = r#"
domains:
  - name: "*.Example.COM."
    tls:
      min_version: "1.3"
      alpn: ["http/1.1"]
      client_auth: require
      client_ca: /etc/cauterp/client-ca.pem
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert_eq!(cfg.domains[0].name, "*.example.com");
        let tls = cfg.domains[0].tls.as_ref().expect("tls block parsed");
        assert_eq!(tls.min_version.as_deref(), Some("1.3"));
        assert_eq!(tls.alpn, Some(vec!["http/1.1".to_string()]));
        assert_eq!(tls.client_auth, Some(crate::tls::ClientAuthMode::Require));
    }

    #[test]
    fn config_from_str_rejects_duplicate_wildcard_patterns() {
        let yaml = r#"
domains:
  - name: "*.example.com"
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
  - name: "*.Example.COM."
    locations:
      - proxy_pass: "http://127.0.0.1:6000"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("duplicate domain entry"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_bad_tls_min_version() {
        let yaml = r#"
domains:
  - name: example.local
    tls:
      min_version: "1.1"
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("min_version"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_bad_tls_alpn() {
        let yaml = r#"
domains:
  - name: example.local
    tls:
      alpn: ["h3"]
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("alpn"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_client_auth_without_client_ca() {
        let yaml = r#"
domains:
  - name: example.local
    tls:
      client_auth: require
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("client_ca"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_wildcard_service_name() {
        let yaml = r#"
service:
  name: "*.example.com"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("must not contain `*`"), "got: {err}");
    }

    // --- normalize_path_prefix ---------------------------------------------

    #[test]
    fn normalize_path_prefix_strips_trailing_slash() {
        assert_eq!(normalize_path_prefix("/api", "x").unwrap(), "/api");
        assert_eq!(normalize_path_prefix("/api/", "x").unwrap(), "/api");
        assert_eq!(normalize_path_prefix("/a/b/", "x").unwrap(), "/a/b");
    }

    #[test]
    fn normalize_path_prefix_keeps_root() {
        // The root `/` is kept as-is (it matches every path).
        assert_eq!(normalize_path_prefix("/", "x").unwrap(), "/");
    }

    #[test]
    fn normalize_path_prefix_rejects_no_leading_slash() {
        assert!(normalize_path_prefix("api", "x").is_err());
        assert!(normalize_path_prefix("", "x").is_err());
        assert!(normalize_path_prefix("admin", "x").is_err());
        // Error message mentions the domain for easy diagnosis.
        let err = normalize_path_prefix("api", "example.local")
            .unwrap_err()
            .to_string();
        assert!(err.contains("example.local"), "got: {err}");
        assert!(err.contains("must start with '/'"), "got: {err}");
    }

    // --- Config::from_str (parse + validate + normalize) -------------------
    //
    // Integration-level checks of the full parse -> resolve -> sort pipeline.
    // The low-level `proxy::resolve_location` validation (both/neither action,
    // bad scheme, missing host, bad status) and `RouteConfig::select_location`
    // matching are unit-tested in `proxy::tests`; here we exercise them *through*
    // `Config::from_str` and `build_route_config` (normalization, sorting,
    // duplicate detection, owner-named error messages).

    /// The embedded default config is written to disk on a fresh install, so a
    /// syntax or schema error in it would break every zero-setup start. Parse it
    /// through the full pipeline (parse + normalize + resolve locations).
    #[test]
    fn default_config_parses() {
        let cfg = Config::from_str(DEFAULT_CONFIG).expect("DEFAULT_CONFIG must parse");
        assert_eq!(cfg.domains.len(), 1);
        assert_eq!(cfg.domains[0].name, "example.local");
    }

    /// A domain that proxies every path (a single `locations` entry with
    /// `path: /` -- the common, minimal case) parses and resolves.
    #[test]
    fn config_from_str_minimal_proxy_domain() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert_eq!(cfg.domains.len(), 1);
        assert_eq!(cfg.domains[0].name, "example.local");
        assert_eq!(cfg.domains[0].locations.len(), 1);
        assert_eq!(cfg.domains[0].locations[0].path, "/"); // defaulted
        assert_eq!(
            cfg.domains[0].locations[0].proxy_pass.as_deref(),
            Some("http://127.0.0.1:8080")
        );
        // forward_* default to false.
        assert!(!cfg.domains[0].forward_host);
        assert!(!cfg.domains[0].forward_port);
    }

    /// A domain with no `locations` is valid: it answers 404 for
    /// every path (like nginx with no `location`).
    #[test]
    fn config_from_str_domain_with_no_locations_is_404_for_everything() {
        let yaml = r#"
domains:
  - name: example.local
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert_eq!(cfg.domains.len(), 1);
        assert!(cfg.domains[0].locations.is_empty());
    }

    #[test]
    fn config_from_str_normalizes_domain_and_sorts_locations() {
        let yaml = r#"
domains:
  - name: Example.COM
    locations:
      - path: /api/
        proxy_pass: "http://127.0.0.1:5000"
      - path: /admin
        proxy_pass: "http://127.0.0.1:6000"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert_eq!(cfg.domains[0].name, "example.com");
        assert_eq!(cfg.domains[0].locations.len(), 2);
        assert_eq!(cfg.domains[0].locations[0].path, "/api/");
        assert_eq!(cfg.domains[0].locations[1].path, "/admin");
        let rc = build_route_config(
            &cfg.domains[0].locations,
            cfg.domains[0].forward_host,
            cfg.domains[0].forward_port,
            &cfg.domains[0].name,
        )
        .expect("route config");
        assert_eq!(rc.locations.len(), 2);
        assert_eq!(rc.locations[0].path, "/admin");
        assert_eq!(rc.locations[1].path, "/api");
    }

    /// `path` defaults to `/` when omitted, so a bare `proxy_pass` location
    /// proxies every path.
    #[test]
    fn config_from_str_location_path_defaults_to_root() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert_eq!(cfg.domains[0].locations[0].path, "/");
    }

    /// `proxy_pass` scheme selects plain HTTP vs TLS: `https://` resolves to
    /// an `Action::Proxy` with `https: true`.
    #[test]
    fn config_from_str_https_proxy_pass_resolves_to_tls_action() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "https://10.0.0.5:8443"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let rc = build_route_config(
            &cfg.domains[0].locations,
            cfg.domains[0].forward_host,
            cfg.domains[0].forward_port,
            &cfg.domains[0].name,
        )
        .unwrap();
        match &rc.locations[0].action {
            proxy::Action::Proxy { https, authority } => {
                assert!(*https, "https:// -> https=true");
                assert_eq!(authority, "10.0.0.5:8443");
            }
            proxy::Action::Return { .. } => panic!("expected Proxy"),
        }
    }

    /// `return: 404` resolves to an `Action::Return` with no Location header.
    #[test]
    fn config_from_str_return_status_resolves() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - return: 404
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let rc = build_route_config(
            &cfg.domains[0].locations,
            cfg.domains[0].forward_host,
            cfg.domains[0].forward_port,
            &cfg.domains[0].name,
        )
        .unwrap();
        match &rc.locations[0].action {
            proxy::Action::Return { status, location } => {
                assert_eq!(*status, 404);
                assert!(location.is_none());
            }
            proxy::Action::Proxy { .. } => panic!("expected Return"),
        }
    }

    /// `return: { status: 301, location: "..." }` resolves to a redirect.
    #[test]
    fn config_from_str_return_redirect_resolves() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - return: { status: 301, location: "https://elsewhere/" }
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let rc = build_route_config(
            &cfg.domains[0].locations,
            cfg.domains[0].forward_host,
            cfg.domains[0].forward_port,
            &cfg.domains[0].name,
        )
        .unwrap();
        match &rc.locations[0].action {
            proxy::Action::Return { status, location } => {
                assert_eq!(*status, 301);
                assert_eq!(location.as_deref(), Some("https://elsewhere/"));
            }
            proxy::Action::Proxy { .. } => panic!("expected Return"),
        }
    }

    #[test]
    fn config_from_str_forward_defaults_false() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert!(!cfg.domains[0].forward_host);
        assert!(!cfg.domains[0].forward_port);
    }

    #[test]
    fn config_from_str_forward_opts_in() {
        let yaml = r#"
domains:
  - name: example.local
    forward_host: true
    forward_port: true
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert!(cfg.domains[0].forward_host);
        assert!(cfg.domains[0].forward_port);
    }

    // --- `default` catch-all ------------------------------------------------

    #[test]
    fn config_from_str_parses_default_section() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"

default:
  forward_host: true
  locations:
    - path: /api/
      proxy_pass: "http://127.0.0.1:5000"
    - path: /admin
      proxy_pass: "http://127.0.0.1:6000"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let default = cfg.default.as_ref().expect("default present");
        assert!(default.forward_host);
        assert!(!default.forward_port);
        assert_eq!(default.locations.len(), 2);
        let rc = build_default_route_config(&cfg)
            .expect("default route")
            .unwrap();
        assert_eq!(rc.locations[0].path, "/admin");
        assert_eq!(rc.locations[1].path, "/api");
        // No default_backend fallback: an unmatched path -> None -> 404.
        assert!(rc.select_location("/other").is_none());
        match &rc.select_location("/admin/x").unwrap().action {
            proxy::Action::Proxy { https, authority } => {
                assert!(!*https);
                assert_eq!(authority, "127.0.0.1:6000");
            }
            proxy::Action::Return { .. } => panic!("expected Proxy"),
        }
        match &rc.select_location("/api/users").unwrap().action {
            proxy::Action::Proxy { https, authority } => {
                assert!(!*https);
                assert_eq!(authority, "127.0.0.1:5000");
            }
            proxy::Action::Return { .. } => panic!("expected Proxy"),
        }
    }

    #[test]
    fn config_from_str_allows_only_default_catch_all() {
        let yaml = r#"
default:
  locations:
    - proxy_pass: "http://127.0.0.1:9999"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert!(cfg.domains.is_empty());
        assert!(cfg.default.is_some());
        assert!(build_domain_names(&cfg).is_empty());
    }

    #[test]
    fn config_from_str_default_with_no_locations_is_404_for_everything() {
        let yaml = r#"
default: {}
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert!(cfg.default.as_ref().unwrap().locations.is_empty());
        let rc = build_default_route_config(&cfg).unwrap().unwrap();
        assert!(rc.select_location("/").is_none());
        assert!(rc.select_location("/anything").is_none());
    }

    #[test]
    fn build_default_route_config_none_without_default() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert!(build_default_route_config(&cfg).unwrap().is_none());
    }

    #[test]
    fn config_from_str_rejects_default_bad_path() {
        let yaml = r#"
default:
  locations:
    - path: api
      proxy_pass: "http://127.0.0.1:5000"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("must start with '/'"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_default_duplicate_path() {
        let yaml = r#"
default:
  locations:
    - path: /api
      proxy_pass: "http://127.0.0.1:5000"
    - path: /api
      proxy_pass: "http://127.0.0.1:6000"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(
            err.contains("duplicate location path \"/api\" in the default section"),
            "got: {err}"
        );
    }

    // --- `service` reserved domain ------------------------------------------

    #[test]
    fn config_from_str_parses_service_section() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"

service:
  name: "Service.Example.COM."
  reserve_default: true
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let svc = cfg.service.as_ref().expect("service present");
        assert_eq!(svc.name.as_deref(), Some("service.example.com"));
        assert!(svc.reserve_default);
        let names = build_domain_names(&cfg);
        assert!(names.contains("service.example.com"));
        assert!(names.contains("example.local"));
    }

    #[test]
    fn config_from_str_allows_service_only() {
        let yaml = r#"
service:
  name: service.local
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert!(cfg.domains.is_empty());
        assert!(cfg.default.is_none());
        assert_eq!(
            cfg.service.as_ref().unwrap().name.as_deref(),
            Some("service.local")
        );
    }

    #[test]
    fn config_from_str_rejects_service_reserving_nothing() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"

service: {}
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("reserves nothing"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_service_domain_collision() {
        let yaml = r#"
domains:
  - name: service.example.com
    locations:
      - proxy_pass: "http://127.0.0.1:8080"

service:
  name: service.example.com
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(
            err.contains("cannot be both proxied and reserved"),
            "got: {err}"
        );
    }

    #[test]
    fn config_from_str_rejects_service_cert_without_name() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"

service:
  reserve_default: true
  cert_path: /etc/certs/service/fullchain.pem
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("require a `name`"), "got: {err}");
    }

    // --- top-level / general validation -------------------------------------

    #[test]
    fn config_from_str_rejects_empty_domains() {
        assert!(Config::from_str("").is_err());
    }

    #[test]
    fn config_from_str_rejects_duplicate_domain() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8081"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("duplicate domain entry"), "got: {err}");
        assert!(err.contains("example.local"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_duplicate_domain_after_normalization() {
        let yaml = r#"
domains:
  - name: Example.COM
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
  - name: example.com.
    locations:
      - proxy_pass: "http://127.0.0.1:8081"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("duplicate domain entry"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_bad_path() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: api
        proxy_pass: "http://127.0.0.1:5000"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("must start with '/'"), "got: {err}");
        assert!(err.contains("example.local"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_duplicate_location_path() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: /api
        proxy_pass: "http://127.0.0.1:5000"
      - path: /api
        proxy_pass: "http://127.0.0.1:6000"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("duplicate location path"), "got: {err}");
        assert!(err.contains("/api"), "got: {err}");
        assert!(err.contains("example.local"), "got: {err}");
    }

    #[test]
    fn config_from_str_duplicate_location_path_caught_after_normalization() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: /api
        proxy_pass: "http://127.0.0.1:5000"
      - path: /api/
        proxy_pass: "http://127.0.0.1:6000"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("duplicate location path"), "got: {err}");
        assert!(err.contains("/api\""), "got: {err}");
    }

    #[test]
    fn config_from_str_allows_same_path_in_different_domains() {
        let yaml = r#"
domains:
  - name: a.local
    locations:
      - path: /api
        proxy_pass: "http://127.0.0.1:5000"
  - name: b.local
    locations:
      - path: /api
        proxy_pass: "http://127.0.0.1:5000"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert_eq!(cfg.domains.len(), 2);
        assert_eq!(cfg.domains[0].locations[0].path, "/api");
        assert_eq!(cfg.domains[1].locations[0].path, "/api");
    }

    // --- location action validation (through Config::from_str) --------------

    #[test]
    fn config_from_str_rejects_location_with_both_proxy_pass_and_return() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: /api
        proxy_pass: "http://127.0.0.1:5000"
        return: 404
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(
            err.contains("either `proxy_pass` or `return`"),
            "got: {err}"
        );
    }

    #[test]
    fn config_from_str_rejects_location_with_neither_proxy_pass_nor_return() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: /api
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(
            err.contains("either `proxy_pass` or `return`"),
            "got: {err}"
        );
    }

    #[test]
    fn config_from_str_rejects_proxy_pass_missing_scheme() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: /api
        proxy_pass: "127.0.0.1:5000"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("missing scheme"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_proxy_pass_bad_scheme() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: /api
        proxy_pass: "ftp://127.0.0.1:5000"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("missing scheme"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_proxy_pass_missing_host() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: /api
        proxy_pass: "http://"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("missing host"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_proxy_pass_with_path() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: /api
        proxy_pass: "http://127.0.0.1:5000/v1"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("path is not allowed"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_return_status_out_of_range() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: /api
        return: 99
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("not a valid HTTP status"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_return_redirect_with_empty_location() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: /old
        return: { status: 301, location: "" }
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("non-empty `location`"), "got: {err}");
    }
}
