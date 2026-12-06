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

mod access;
mod control;
mod files;
mod fingerprint;
mod logging;
mod metrics;
mod ports;
mod proxy;
mod ratelimit;
mod tls;
mod upstream;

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
use std::io::Write as _;

use serde::{Deserialize, Serialize};
use x509_parser::prelude::ASN1Time;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------
//
// Three properties of this layer exist purely to make a broken config easy to
// diagnose, because that is where operators lose the most time:
//
//   1. Every struct denies unknown fields. Without it a misspelled key
//      (`proxy_pas`) is silently dropped and the proxy happily serves the
//      previous default, which looks like a routing bug rather than a typo.
//   2. Every error names its location: a `serde_norway` parse error carries
//      the line/column of the entry it failed on (`config.yaml:12:5: unknown
//      field ...`), and validation errors name the entry they are about
//      (`domains[2] "app.example.com": ...`).
//   3. `--dump-config` prints the effective configuration — normalised,
//      sorted, defaults filled in — so "what is it *actually* running" is one
//      command rather than an inference from the file.

/// Maximum length of a presentation-form DNS name, in bytes: the 255-octet
/// wire-format limit minus the root label and the length octets (RFC 1035
/// §2.3.4, RFC 1123 §2.1).
const MAX_HOSTNAME_LEN: usize = 253;

/// Maximum length of one DNS label (RFC 1035 §2.3.4).
const MAX_LABEL_LEN: usize = 63;

/// One entry in the top-level `domains` list of `config.yaml`.
///
/// Unknown keys are a parse error: the schema is closed so that a typo such as
/// `location:` for `locations:` is reported with the field name and the
/// accepted alternatives instead of being silently ignored.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Optional `error_page` table: HTTP status -> absolute file path. The
    /// file's body is served with that status for errors this domain produces
    /// itself (`404` from a location or a static miss) and for upstream
    /// `500`/`502`/`503`/`504`. Keys are strings because YAML map keys are;
    /// they are validated as 4xx/5xx codes at load time. Empty = the historical
    /// empty error responses.
    #[serde(default)]
    pub error_page: HashMap<String, String>,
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
///
/// Unknown keys are a parse error, as for [`DomainConfig`].
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Optional `error_page` table for the catch-all host. Same semantics as
    /// [`DomainConfig::error_page`].
    #[serde(default)]
    pub error_page: HashMap<String, String>,
}

/// The optional `service` section of `config.yaml`: a reserved domain the
/// proxy answers *itself*, instead of forwarding to a backend.
///
/// The reserved domain is where the built-in observability surface lives:
/// `/metrics` (Prometheus exposition), `/health` (liveness) and `/status` (JSON
/// summary) — see [`crate::proxy::ProxyService`] and `docs/observability.md`.
/// Any other path there keeps the hello page at `/` and answers 404.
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
///
/// Unknown keys are a parse error, as for [`DomainConfig`]. `Default` is
/// implemented by hand below, because the derived one would zero `metrics`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Serve the built-in observability endpoints (`/metrics` and `/status`) on
    /// the reserved domain. Default true: a proxy nobody can scrape is a proxy
    /// nobody can operate, and the endpoints expose counters only — no paths,
    /// no client addresses, no hostnames beyond the configured ones.
    #[serde(default = "default_true")]
    pub metrics: bool,
    /// Path of the Prometheus exposition on the reserved domain. Configurable
    /// because a scrape is often routed by path through an ingress that
    /// rewrites it; must start with `/` and must not be `/` or `/status`.
    #[serde(default = "default_metrics_path")]
    pub metrics_path: String,
    /// Path of the liveness probe on the reserved domain. Served even when
    /// [`ServiceConfig::metrics`] is false — a probe is not a metrics endpoint.
    #[serde(default = "default_health_path")]
    pub health_path: String,
}

fn default_true() -> bool {
    true
}

fn default_metrics_path() -> String {
    "/metrics".to_string()
}

fn default_health_path() -> String {
    "/health".to_string()
}

impl Default for ServiceConfig {
    /// Matches the serde defaults exactly. Derived `Default` cannot: it would
    /// make every field's zero value — `metrics: false` — the default, silently
    /// turning the observability surface off for any code that builds a
    /// `ServiceConfig` without a config file.
    fn default() -> Self {
        Self {
            name: None,
            reserve_default: false,
            cert_path: None,
            key_path: None,
            metrics: true,
            metrics_path: default_metrics_path(),
            health_path: default_health_path(),
        }
    }
}

/// The optional `health_check` table of a location with `upstreams`: cauterp
/// probes each member itself instead of waiting for real traffic to fail.
///
/// This is the safe direction for a proxy that would otherwise only learn a
/// backend is gone from a client's failed request: a dead member keeps taking
/// its share of the cycle until three real requests time out. A probe loop
/// notices in `interval` seconds and parks the member before a client is sent
/// there. It is opt-in because it is real traffic to the backend — every round
/// is one `GET` per member, which a rate-limited or metered backend should not
/// receive unless asked for.
///
/// The defaults are what an ordinary web backend wants: probe `/` every 5s,
/// give a probe 2s, and take three failures to mean the member is down.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheckConfig {
    /// Absolute path to request on every member. `/` by default; point it at a
    /// cheap endpoint (`/healthz`) rather than the application itself.
    #[serde(default = "default_probe_path")]
    pub path: String,
    /// Seconds between rounds (default 5). Also the length of a park a failed
    /// probe writes, so a parked member is re-tested at the next round.
    #[serde(default = "default_probe_interval")]
    pub interval: u64,
    /// Seconds one probe may take before it counts as a failure (default 2).
    #[serde(default = "default_probe_timeout")]
    pub timeout: u64,
    /// Consecutive failed probes before the member is parked (default 3).
    #[serde(default = "default_probe_unhealthy_after")]
    pub unhealthy_after: u32,
}

fn default_probe_path() -> String {
    "/".to_string()
}

fn default_probe_interval() -> u64 {
    5
}

fn default_probe_timeout() -> u64 {
    2
}

fn default_probe_unhealthy_after() -> u32 {
    3
}

/// The full `config.yaml`.
///
/// The schema is closed at every level: an unknown key anywhere fails the
/// parse and names the field, so a typo cannot silently do nothing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// TCP peers whose `X-Forwarded-For` chain may be trusted (nginx
    /// `set_real_ip_from`). Only a connection whose peer falls inside one of
    /// these CIDRs has its chain believed; everything else is matched on the
    /// peer address, so an empty list (the default) keeps the previous
    /// behaviour exactly. See [`access::real_client_ip`].
    #[serde(default)]
    trusted_proxies: Vec<access::CidrRange>,
    /// Optional admission control: a process-wide concurrency cap, a per-client-IP
    /// concurrency cap, and a per-client-IP request rate. Absent = no limits, the
    /// historical behaviour. Locations may additionally carry their own
    /// `limit_req` (see [`crate::proxy::Location`]).
    #[serde(default)]
    limits: Option<ratelimit::Limits>,
}

/// Resolve a host's raw [`proxy::Location`] list into the sorted, validated
/// [`proxy::RouteConfig`] form: normalize each location's path, resolve its
/// `proxy_pass`/`return` action, validate the resolved backend authority, sort
/// longest-path-first, and reject duplicate paths. Shared by the startup load
/// and SIGHUP reload.
///
/// `owner` names the host in every error (`domains[0] "app.example.com"`, or
/// `the default section`), and each location error carries its own index on top
/// of that (`locations[1]: ...`) so a message identifies exactly one entry
/// without quoting a line number. All locations are checked before returning,
/// so one run reports every mistake in a host instead of only the first.
/// Resolve a domain's (or the `default` section's) raw [`proxy::Location`]
/// list into the sorted, validated [`proxy::RouteConfig`] form: normalize each
/// location's path, resolve its `proxy_pass`/`return`/`root` action, sort
/// longest-path-first, and reject duplicate paths. The domain's `error_page`
/// table is resolved alongside it. Shared by the startup load and SIGHUP reload.
fn build_route_config(
    locations: &[proxy::Location],
    error_page: &HashMap<String, String>,
    forward_host: bool,
    forward_port: bool,
    owner: &str,
) -> Result<proxy::RouteConfig, BoxError> {
    let mut resolved: Vec<proxy::ResolvedLocation> = Vec::with_capacity(locations.len());
    let mut problems: Vec<String> = Vec::new();
    for (i, loc) in locations.iter().enumerate() {
        let at = format!("{owner}: locations[{i}]");
        let normalized = match normalize_path_prefix(&loc.path, owner) {
            Ok(p) => p,
            Err(e) => {
                problems.push(format!("{at}: {e}"));
                continue;
            }
        };
        let location = match proxy::resolve_location(loc, &normalized) {
            Ok(l) => l,
            Err(e) => {
                problems.push(format!("{at}: {e}"));
                continue;
            }
        };
        // The authority is stored verbatim as the connection target, so a port
        // that is not a port (or a `user:pass@` prefix, which nothing here
        // understands) has to be rejected now rather than at the first request.
        if let proxy::Action::Proxy { group } = &location.action {
            let authority = group.authority(0);
            if let Err(why) = validate_backend_authority(authority) {
                problems.push(format!("{at}: proxy_pass authority {authority:?}: {why}"));
                continue;
            }
        }
        resolved.push(location);
    }
    if !problems.is_empty() {
        return Err(problems.join("\n").into());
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
        // Overridden with the domain's own slot in `build_backend_map`; the
        // `default` catch-all keeps `(unmatched)` because it has no name.
        metrics_index: metrics::UNMATCHED_INDEX,
        error_pages: Arc::new(files::resolve_error_pages(error_page, owner)?),
    })
}

/// Build the per-domain routing map from a parsed config. Shared by the
/// initial startup load and the SIGHUP hot-reload path so both produce the
/// exact same structure.
fn build_backend_map(config: &Config) -> Result<HashMap<String, proxy::RouteConfig>, BoxError> {
    let mut map = HashMap::with_capacity(config.domains.len());
    for (i, d) in config.domains.iter().enumerate() {
        let owner = domain_label(i, d);
        let mut rc = build_route_config(
            &d.locations,
            &d.error_page,
            d.forward_host,
            d.forward_port,
            &owner,
        )?;
        // Resolve the domain's metrics label slot once, here, so the request
        // path reads a `u16` instead of hashing a hostname into the registry.
        rc.metrics_index = metrics::domain_index(&d.name);
        map.insert(d.name.clone(), rc);
    }
    Ok(map)
}

/// How a `domains` entry is named in an error: its index in the YAML list plus
/// the host it configures (`domains[2] "app.example.com"`). The index survives
/// name normalisation, and the name says which host the repair concerns.
fn domain_label(index: usize, domain: &DomainConfig) -> String {
    format!("domains[{index}] {:?}", domain.name)
}

/// Build the set of known domain names from a parsed config. Used by the
/// fingerprint service to decide whether an SNI is "known" (for the
/// `resolved` field in the fingerprint log line). Includes the reserved
/// service domain, which the proxy serves itself (no backend).
fn build_domain_names(config: &Config) -> HashSet<String> {
    let mut names: HashSet<String> = config.domains.iter().map(|d| d.name.clone()).collect();
    if let Some(svc) = &config.service
        && let Some(name) = &svc.name
    {
        names.insert(name.clone());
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
            &HashMap::new(),
            default.forward_host,
            default.forward_port,
            "the default section",
        )?)),
        None => Ok(None),
    }
}

/// Every upstream group in one routing snapshot that asked to be probed.
///
/// Called at startup and after every successful reload to hand the probe
/// supervisor a generation's groups. The loops it starts hold a `Weak` on their
/// group, so the snapshot's own lifetime decides when they stop: a reload that
/// swaps the map drops the old groups and their loops exit on their own, which
/// is why this list never has to be cancelled or reconciled with the old one.
fn probe_groups(
    backends: &HashMap<String, proxy::RouteConfig>,
    default_route: &Option<proxy::RouteConfig>,
) -> Vec<Arc<upstream::UpstreamGroup>> {
    backends
        .values()
        .chain(default_route.iter())
        .flat_map(|route| route.locations.iter())
        .filter_map(|location| match &location.action {
            proxy::Action::Proxy { group } if group.probe_spec().is_some() => Some(group.clone()),
            _ => None,
        })
        .collect()
}

impl Config {
    /// Read, parse, validate and normalise the config at `path`. Every error
    /// names the file (and, for a parse error, the line and column), because a
    /// config error is only ever actionable in terms of the file on disk.
    fn load(path: &Path) -> Result<Self, BoxError> {
        let label = path.display().to_string();
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("{label}: cannot read config file: {e}"))?;
        Self::from_str_labelled(&text, &label)
    }

    /// Parse a config from a YAML string, then validate and normalize it.
    /// Extracted from [`load`] so the parse/validate/normalize pipeline is
    /// testable without touching the filesystem (see the `#[cfg(test)]`
    /// module at the bottom of this file). Errors are prefixed with the
    /// placeholder path `config.yaml`, since a string has no path; [`load`]
    /// passes the real one so operators always see the file to open.
    #[cfg(test)]
    fn from_str(text: &str) -> Result<Self, BoxError> {
        Self::from_str_labelled(text, "config.yaml")
    }

    /// The one parse + validate + normalise pipeline, labelled with the source
    /// the text came from (`config.yaml`, or the real path for a disk load).
    ///
    /// Steps:
    ///   - parse with a closed schema and render any parse error as
    ///     `<label>:<line>:<col>: <message>` (see [`locate_parse_error`]);
    ///   - normalize each hostname to canonical lowercase, stripping any
    ///     trailing FQDN dot — done once here so the cert store's SNI lookup,
    ///     the backends map, the fingerprint logger, and the proxy's Host/SNI
    ///     comparison all share one canonical key (RFC 1035 §3.1, RFC 6066 §3);
    ///   - validate everything that can be validated without touching disk
    ///     (hostname syntax, the `default`/`service` rules, duplicate names,
    ///     every location's path and action) and report *all* the problems at
    ///     once rather than one per restart.
    fn from_str_labelled(text: &str, label: &str) -> Result<Self, BoxError> {
        let mut cfg: Config = serde_norway::from_str(text)
            .map_err(|e| format!("{label}:{}", locate_parse_error(&e)))?;
        cfg.normalize_names();
        let problems = cfg.validate();
        if problems.is_empty() {
            return Ok(cfg);
        }
        Err(problems
            .iter()
            .map(|p| format!("{label}: {p}"))
            .collect::<Vec<_>>()
            .join("\n")
            .into())
    }

    /// Canonicalize every configured hostname in place. Doing it once, here,
    /// is what lets every later consumer (cert store, backends map, fingerprint
    /// log, Host/SNI comparison) key off the same string.
    fn normalize_names(&mut self) {
        for d in &mut self.domains {
            d.name = normalize_domain_name(&d.name);
        }
        if let Some(service) = &mut self.service
            && let Some(name) = &mut service.name
        {
            *name = normalize_domain_name(name);
        }
    }

    /// Every problem with this (already normalised) config, in file order:
    /// `domains[2] "app.example.com": ...`. Shared by the startup load, a
    /// SIGHUP reload and `--validate`, so all three report identical messages.
    fn validate(&self) -> Vec<String> {
        let mut problems: Vec<String> = Vec::new();

        // Refuse to serve nothing. Startup would otherwise bind :443 and
        // terminate TLS for no host at all: a config must define at least one
        // proxied domain, a `default` catch-all, or a reserved `service` name.
        let routable = !self.domains.is_empty()
            || self.default.is_some()
            || self
                .service
                .as_ref()
                .and_then(|s| s.name.as_deref())
                .is_some();
        if !routable {
            problems.push(
                "no routable domain: add a `domains` entry, a `default` section, \
                 or a `service.name`"
                    .to_string(),
            );
        }

        // Hostname syntax first: a name with a scheme or a port can never
        // match an SNI, so it is a typo, and everything below assumes a real
        // hostname.
        for (i, d) in self.domains.iter().enumerate() {
            let at = domain_label(i, d);
            if let Err(why) = validate_hostname(&d.name) {
                problems.push(format!("{at}: {why}"));
            } else if let Err(why) = validate_domain_pattern(&d.name) {
                problems.push(format!("{at}: {why}"));
            }
            if let Err(why) = crate::tls::validate_domain_tls(d.tls.as_ref(), &d.name) {
                problems.push(format!("{at}: {why}"));
            }
        }

        // Two `domains` entries with the same name would silently last-wins in
        // the backends HashMap. (Checked after normalization so `Example.COM`
        // and `example.com.` are caught as the same domain.)
        let mut seen = HashSet::new();
        for (i, d) in self.domains.iter().enumerate() {
            if !seen.insert(d.name.as_str()) {
                problems.push(format!(
                    "{}: duplicate domain entry: each domain name must be unique",
                    domain_label(i, d)
                ));
            }
        }

        // The reserved `service` section: it must reserve something, its name
        // must be a hostname no proxied domain claims, and its cert paths only
        // mean anything with a name to serve.
        if let Some(service) = &self.service {
            let name = service.name.as_deref();
            if let Some(name) = name {
                if name.contains('*') {
                    problems.push(format!(
                        "service.name {name:?}: must not contain `*`: the reserved domain \
                         is matched exactly"
                    ));
                } else if let Err(why) = validate_hostname(name) {
                    problems.push(format!("service.name {name:?}: {why}"));
                }
                if self.domains.iter().any(|d| d.name == name) {
                    problems.push(format!(
                        "service.name {name:?}: also configured as a proxied domain: a \
                         domain cannot be both proxied and reserved"
                    ));
                }
            } else {
                if service.reserve_default {
                    problems.push(
                        "service: `reserve_default: true` requires a `name` to serve".to_string(),
                    );
                } else {
                    problems.push(
                        "service: reserves nothing: set `name`, `reserve_default`, or both"
                            .to_string(),
                    );
                }
                if service.cert_path.is_some() || service.key_path.is_some() {
                    problems
                        .push("service: cert_path/key_path require a `name` to serve".to_string());
                }
                // The reserved domain is answered by the proxy itself for one
                // exact hostname; a wildcard there would make "which requests
                // the proxy answers itself" depend on matching, so it is not
                // accepted.
                if let Some(name) = name {
                    if name.contains('*') {
                        problems.push(format!(
                            "service.name {name:?}: must not contain `*`: the reserved \
                             domain is matched exactly"
                        ));
                    } else if let Err(why) = validate_domain_name(name) {
                        problems.push(format!("service.name {name:?}: {why}"));
                    }
                }
            }

            // The observability paths must be answerable and unambiguous: a
            // path that does not start with `/` can never match a request URI,
            // `/` is the hello page, and `/status` is the fixed JSON path — a
            // config may move `metrics_path` and `health_path`, not collide.
            for (field, path) in [
                ("metrics_path", service.metrics_path.as_str()),
                ("health_path", service.health_path.as_str()),
            ] {
                if !path.starts_with('/') || path == "/" {
                    problems.push(format!(
                        "service {field} must be a path starting with `/` (not \"/\"): {path:?}"
                    ));
                }
                if path == metrics::STATUS_PATH {
                    problems.push(format!(
                        "service {field} must not be {status:?}: that path is the fixed JSON status page",
                        status = metrics::STATUS_PATH
                    ));
                }
            }
            if service.metrics_path == service.health_path {
                problems.push("service metrics_path and health_path must differ".to_string());
            }
        }

        // Locations: normalize the path, resolve the action, validate the
        // backend authority, reject duplicate paths.
        for (i, d) in self.domains.iter().enumerate() {
            let owner = domain_label(i, d);
            if let Err(e) = build_route_config(
                &d.locations,
                &d.error_page,
                d.forward_host,
                d.forward_port,
                &owner,
            ) {
                problems.extend(e.to_string().lines().map(str::to_string));
            }
        }

        // The optional `limits` section is validated here so a bad cap or rate
        // fails config load (including `--validate`) instead of silently not
        // limiting.
        if let Some(limits) = &self.limits
            && let Err(why) = limits.validate()
        {
            problems.push(format!("limits: {why}"));
        }
        if let Some(default) = &self.default
            && let Err(e) = build_route_config(
                &default.locations,
                &HashMap::new(),
                default.forward_host,
                default.forward_port,
                "the default section",
            )
        {
            problems.extend(e.to_string().lines().map(str::to_string));
        }

        problems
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

/// Render a `serde_norway` parse error with its position in front:
/// `12:5: unknown field \`proxy_pas\`, expected one of ...`. serde appends the
/// position to the message itself ("... at line 12 column 5"); hoisting it into
/// the prefix is what makes the error read like a compiler diagnostic, and lets
/// [`Config::load`] put the file name in front of one consistent shape.
///
/// The position is the start of the YAML node that failed — the mapping holding
/// the unknown key — not the key's own line, because that is the mark serde
/// records while scanning.
fn locate_parse_error(err: &serde_norway::Error) -> String {
    let Some(location) = err.location() else {
        return err.to_string();
    };
    let (line, column) = (location.line(), location.column());
    let suffix = format!(" at line {line} column {column}");
    let message = err.to_string();
    let message = message.strip_suffix(&suffix).unwrap_or(&message);
    format!("{line}:{column}: {message}")
}

/// Validate one hostname as it may appear in an SNI and an HTTP `Host` value.
///
/// The rules are the DNS hostname rules of RFC 1123 §2.1 (a letter or digit
/// first and last in each label, letters/digits/hyphens inside, at most 63
/// bytes per label and 253 in total), plus the two shapes this proxy accepts on
/// top of them:
///
///   - a leading `*.` wildcard label (`*.example.com`), which the route lookup
///     matches against one leftmost label;
///   - nothing else. No scheme, no port, no path, no trailing dot (the caller
///     strips that one before normalisation), no underscore.
///
/// The name passed in must already be normalised (lowercase, no trailing dot);
/// [`Config::normalize_names`] does that before validation runs.
fn validate_hostname(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("hostname must not be empty".to_string());
    }
    // A name is an SNI hostname and an HTTP Host value, never a URL. A scheme
    // or path here silently never matches any client, so it is always a typo.
    if name.contains("://") || name.contains('/') {
        return Err("must be a bare hostname (no scheme, no path)".to_string());
    }
    if name.contains(':') {
        return Err("must not include a port (the public port is always 443)".to_string());
    }
    if name.len() > MAX_HOSTNAME_LEN {
        return Err(format!(
            "is {} bytes long; the RFC 1123 limit is {MAX_HOSTNAME_LEN}",
            name.len()
        ));
    }
    let labels = match name.strip_prefix("*.") {
        Some(suffix) => {
            if suffix.is_empty() {
                return Err("a wildcard needs a suffix (`*.example.com`)".to_string());
            }
            suffix
        }
        None => {
            if name.contains('*') {
                return Err(
                    "only a whole left-most label may be a wildcard (`*.example.com`)".to_string(),
                );
            }
            name
        }
    };
    for label in labels.split('.') {
        if label.is_empty() {
            return Err("has an empty label (leading, trailing or doubled '.')".to_string());
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(format!(
                "label {label:?} is {} bytes long; the RFC 1123 limit is {MAX_LABEL_LEN}",
                label.len()
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("label {label:?} must not start or end with '-'"));
        }
        if let Some(bad) = label
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || *c == '-'))
        {
            return Err(format!(
                "label {label:?} contains {bad:?}, which is not a letter, digit or '-'"
            ));
        }
    }
    Ok(())
}

/// Validate the `host[:port]` authority of a resolved `proxy_pass`.
///
/// The authority is used verbatim as the connection target, so anything that is
/// not an address is a runtime failure waiting to happen: a non-numeric or
/// out-of-range port, a second `:` (an unbracketed IPv6 literal), or HTTP
/// userinfo, which rama's client would either ignore or send as a credential.
/// A missing port is allowed — the client's default for the scheme applies.
fn validate_backend_authority(authority: &str) -> Result<(), String> {
    if authority.contains('@') {
        return Err(
            "must not contain userinfo (`user:pass@`); backend credentials are not supported"
                .to_string(),
        );
    }
    if authority.chars().any(char::is_whitespace) {
        return Err("must not contain whitespace".to_string());
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((literal, after)) = rest.split_once(']') else {
            return Err("unterminated IPv6 literal (missing ']')".to_string());
        };
        if literal.is_empty() {
            return Err("empty IPv6 literal".to_string());
        }
        match after {
            "" => (literal, None),
            after => match after.strip_prefix(':') {
                Some(port) => (literal, Some(port)),
                None => return Err("unexpected characters after the IPv6 literal".to_string()),
            },
        }
    } else if authority.matches(':').count() > 1 {
        return Err(
            "contains more than one ':'; bracket IPv6 literals (`http://[::1]:8080`)".to_string(),
        );
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host, Some(port))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        return Err("missing host".to_string());
    }
    if let Some(port) = port {
        if port.is_empty() {
            return Err("missing port after ':'".to_string());
        }
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("port {port:?} is not a number"));
        }
        match port.parse::<u16>() {
            Ok(0) => return Err("port 0 is not a connectable port".to_string()),
            Ok(_) => {}
            Err(_) => return Err(format!("port {port} is out of range (1-65535)")),
        }
    }
    Ok(())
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
    validate_hostname(name)?;
    if let Some(suffix) = name.strip_prefix("*.")
        && !suffix.contains('.')
    {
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
// Config reporting: --dump-config and --validate
// ---------------------------------------------------------------------------

/// The `--dump-config` view of the configuration the process would serve.
///
/// It uses the same schema `config.yaml` uses, so a dump can be diffed against
/// the file or fed straight back in as a config, but everything the loader
/// would otherwise resolve silently is spelled out: hostnames normalised,
/// domains sorted by name, locations longest-path-first, `path` and the
/// `forward_*` booleans defaulted, and each `proxy_pass` rewritten from the
/// *resolved* action — the scheme and authority the proxy will connect to, not
/// the string that was typed.
#[derive(Debug, PartialEq, Serialize)]
struct EffectiveConfig {
    /// Trusted proxy hops, in the order configured.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    trusted_proxies: Vec<String>,
    domains: Vec<EffectiveDomain>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default: Option<EffectiveDefault>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<EffectiveService>,
}

/// One `domains` entry in a [`EffectiveConfig`] dump.
#[derive(Debug, PartialEq, Serialize)]
struct EffectiveDomain {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cert_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_path: Option<String>,
    forward_host: bool,
    forward_port: bool,
    locations: Vec<EffectiveLocation>,
}

/// The `default` catch-all in a [`EffectiveConfig`] dump.
#[derive(Debug, PartialEq, Serialize)]
struct EffectiveDefault {
    #[serde(skip_serializing_if = "Option::is_none")]
    cert_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_path: Option<String>,
    forward_host: bool,
    forward_port: bool,
    locations: Vec<EffectiveLocation>,
}

/// The `service` section in a [`EffectiveConfig`] dump.
#[derive(Debug, PartialEq, Serialize)]
struct EffectiveService {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    reserve_default: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    cert_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_path: Option<String>,
}

/// One location in a [`EffectiveConfig`] dump: the normalized path plus the
/// action it resolved to, in the schema's own two spellings.
#[derive(Debug, PartialEq, Serialize)]
struct EffectiveLocation {
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    proxy_pass: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root: Option<String>,
    #[serde(rename = "return", skip_serializing_if = "Option::is_none")]
    return_: Option<EffectiveReturn>,
}

/// A resolved `return` action in the schema's shape: a bare status, or a status
/// plus a redirect target.
#[derive(Debug, PartialEq, Serialize)]
#[serde(untagged)]
enum EffectiveReturn {
    Status(u16),
    Redirect {
        status: u16,
        location: String,
    },
    Body {
        status: u16,
        body: String,
        content_type: Option<String>,
    },
}

/// Build the effective view of a validated config. Resolving the locations
/// again is the point of the dump: the `proxy_pass` it prints is derived from
/// [`proxy::Action`], so it shows what the URL was resolved *to*.
fn effective_config(config: &Config) -> Result<EffectiveConfig, BoxError> {
    let mut domains = Vec::with_capacity(config.domains.len());
    for (i, d) in config.domains.iter().enumerate() {
        let owner = domain_label(i, d);
        let route = build_route_config(
            &d.locations,
            &d.error_page,
            d.forward_host,
            d.forward_port,
            &owner,
        )?;
        domains.push(EffectiveDomain {
            name: d.name.clone(),
            cert_path: d.cert_path.clone(),
            key_path: d.key_path.clone(),
            forward_host: d.forward_host,
            forward_port: d.forward_port,
            locations: effective_locations(&route),
        });
    }
    // Sorted by name so a diff of two dumps shows a config change, never a
    // reordering: `domains` order carries no meaning at runtime.
    domains.sort_by(|a, b| a.name.cmp(&b.name));
    let default = match &config.default {
        Some(default) => Some(EffectiveDefault {
            cert_path: default.cert_path.clone(),
            key_path: default.key_path.clone(),
            forward_host: default.forward_host,
            forward_port: default.forward_port,
            locations: effective_locations(&build_route_config(
                &default.locations,
                &default.error_page,
                default.forward_host,
                default.forward_port,
                "the default section",
            )?),
        }),
        None => None,
    };
    let service = config.service.as_ref().map(|s| EffectiveService {
        name: s.name.clone(),
        reserve_default: s.reserve_default,
        cert_path: s.cert_path.clone(),
        key_path: s.key_path.clone(),
    });
    Ok(EffectiveConfig {
        trusted_proxies: config
            .trusted_proxies
            .iter()
            .map(|c| c.to_string())
            .collect(),
        domains,
        default,
        service,
    })
}

/// Render a resolved route's locations, longest path first (the order the
/// proxy matches in).
fn effective_locations(route: &proxy::RouteConfig) -> Vec<EffectiveLocation> {
    route
        .locations
        .iter()
        .map(|l| match &l.action {
            proxy::Action::Proxy { group } => EffectiveLocation {
                path: l.path.clone(),
                proxy_pass: Some(proxy_pass_url(group.https(0), group.authority(0))),
                root: None,
                return_: None,
            },
            proxy::Action::Files(files) => EffectiveLocation {
                path: l.path.clone(),
                proxy_pass: None,
                root: Some(files.root.display().to_string()),
                return_: None,
            },
            proxy::Action::Return {
                status,
                location,
                body,
                content_type,
            } => EffectiveLocation {
                path: l.path.clone(),
                proxy_pass: None,
                root: None,
                return_: Some(match (location, body) {
                    (Some(target), _) => EffectiveReturn::Redirect {
                        status: *status,
                        location: target.clone(),
                    },
                    (None, Some(text)) => EffectiveReturn::Body {
                        status: *status,
                        body: text.clone(),
                        content_type: content_type.clone(),
                    },
                    (None, None) => EffectiveReturn::Status(*status),
                }),
            },
        })
        .collect()
}

/// The `proxy_pass` URL that corresponds to a resolved backend action. The dump
/// and the `--validate` report both render through it, so neither can disagree
/// with what the proxy actually connects to.
fn proxy_pass_url(https: bool, authority: &str) -> String {
    let scheme = if https { "https" } else { "http" };
    format!("{scheme}://{authority}")
}

/// Serialize the effective config as YAML for `--dump-config`.
///
/// A two-line comment header explains what the document is; comments cost
/// nothing at parse time, so the output stays valid config that can be fed
/// back in, while a human diffing it knows the `proxy_pass` values are the
/// resolved backends rather than an echo of the file.
fn dump_effective_config(config: &Config) -> Result<String, BoxError> {
    let effective = effective_config(config)?;
    let body = serde_norway::to_string(&effective)
        .map_err(|e| format!("cannot render the effective config as YAML: {e}"))?;
    Ok(format!(
        "# cauterp effective configuration (cauterp --dump-config).\n\
         # Normalised: sorted, defaults filled in, proxy_pass shown as resolved.\n\
         {body}"
    ))
}

/// Render a resolved action for the `--validate` report.
fn describe_action(action: &proxy::Action) -> String {
    match action {
        proxy::Action::Proxy { group } => {
            format!(
                "proxy {} ({} members, {} retries)",
                proxy_pass_url(group.https(0), group.authority(0)),
                group.member_count(),
                group.retries(),
            )
        }
        proxy::Action::Files(files) => format!("root {}", files.root.display()),
        proxy::Action::Return {
            status, location, ..
        } => match location {
            Some(target) => format!("return {status} -> {target}"),
            None => format!("return {status}"),
        },
    }
}

/// Resolve a cert/key file the way the cert store does (explicit path wins,
/// otherwise the `<certs_dir>/<host>/<file>` convention), so the report names
/// the file that will actually be read.
fn resolve_cert_file(explicit: Option<&str>, certs_dir: &Path, host: &str, file: &str) -> PathBuf {
    match explicit {
        Some(path) => PathBuf::from(path),
        None => certs_dir.join(host).join(file),
    }
}

/// Format a certificate's not-after as `YYYY-MM-DD (N days left)`.
///
/// The absolute date is what `openssl x509 -enddate` shows, so it can be
/// compared with the cert on disk; the remaining days are the number an
/// operator acts on. UTC, so the report reads the same everywhere.
fn describe_expiry(not_after: &ASN1Time) -> String {
    let expiry = not_after.timestamp();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let days = (expiry - now).div_euclid(86_400);
    let format = time::macros::format_description!("[year]-[month]-[day]");
    let date = time::OffsetDateTime::from_unix_timestamp(expiry)
        .ok()
        .and_then(|dt| dt.format(&format).ok())
        .unwrap_or_else(|| not_after.to_string());
    if days < 0 {
        format!("{date} (EXPIRED)")
    } else {
        format!("{date} ({days} days left)")
    }
}

/// The shared front half of `--validate` and `--dump-config`: load the existing
/// config, then either print the effective config or the validation report.
///
/// A config that does not parse or validate is the entire output of these modes
/// — the message already names the file and, for a parse error, the line and
/// column — so it is printed as-is and the process exits non-zero.
fn inspect_config(cli: &Cli) -> Result<(), BoxError> {
    let config = match Config::load(&cli.config) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("config INVALID: {e}");
            std::process::exit(1);
        }
    };
    if cli.dump_config {
        match dump_effective_config(&config) {
            Ok(yaml) => print!("{yaml}"),
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }
    report_validation(&config, &cli.config, &cli.certs_dir)
}

/// `--validate`: render the report, print any failures, and return an error
/// when anything is wrong (so the exit code is non-zero).
///
/// The caller only gets here with a config that already parsed and validated
/// (any config problem was printed individually before this ran), and the cert
/// check comes after the config facts rather than instead of them — so a
/// missing certs directory can never hide a config error.
fn report_validation(
    config: &Config,
    config_path: &Path,
    certs_dir: &Path,
) -> Result<(), BoxError> {
    let mut out = std::io::stdout();
    let errors = render_validation(&mut out, config, config_path, certs_dir);
    // Flush before the error lines: when stdout is a pipe it is block-buffered,
    // and a report that arrives after its own failures reads as a contradiction.
    let _ = out.flush();
    if errors.is_empty() {
        return Ok(());
    }
    for e in &errors {
        eprintln!("error: {e}");
    }
    Err(format!("{} problem(s) found; not safe to deploy", errors.len()).into())
}

/// Write the `--validate` report and return everything that failed.
///
/// Takes the sink as a parameter (rather than printing directly) so the report
/// text is testable without a certificate directory, and so the error list is
/// separate from the report body: the report goes to stdout — it describes what
/// the config resolved to even when certs are missing — and the errors reach
/// stderr as a list, all of them, not the first one.
fn render_validation(
    out: &mut impl std::io::Write,
    config: &Config,
    config_path: &Path,
    certs_dir: &Path,
) -> Vec<String> {
    let location_count: usize = config.domains.iter().map(|d| d.locations.len()).sum();
    let _ = writeln!(out, "config OK: {}", config_path.display());
    let _ = writeln!(
        out,
        "domains: {}, locations: {}{}{}",
        config.domains.len(),
        location_count,
        if config.default.is_some() {
            ", default: yes"
        } else {
            ""
        },
        if config.service.is_some() {
            ", service: yes"
        } else {
            ""
        },
    );

    let mut errors: Vec<String> = Vec::new();
    let mut loaded = 0usize;

    // Each host's certificate is loaded through the same `CertStore::load` the
    // serving path uses, but one host at a time: that way a broken cert is
    // reported against its own domain and every other cert is still checked, so
    // one `--validate` run lists every unreadable or unparsable cert rather than
    // stopping at the first.
    for (i, d) in config.domains.iter().enumerate() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", d.name);
        let cert = resolve_cert_file(d.cert_path.as_deref(), certs_dir, &d.name, "fullchain.pem");
        let _ = writeln!(out, "  cert: {}", cert.display());
        match tls::CertStore::load(std::slice::from_ref(d), certs_dir, None, None) {
            Ok(store) => {
                loaded += 1;
                let mut expiry = store.loaded_expiry_snapshot();
                if let Some(not_after) = expiry.remove(&d.name) {
                    let _ = writeln!(out, "  expires: {}", describe_expiry(&not_after));
                }
            }
            Err(e) => {
                let _ = writeln!(out, "  expires: NOT LOADED");
                errors.push(format!("{}: {e}", d.name));
            }
        }
        if let Ok(route) = build_route_config(
            &d.locations,
            &d.error_page,
            d.forward_host,
            d.forward_port,
            &domain_label(i, d),
        ) {
            for l in &route.locations {
                let _ = writeln!(out, "  {:<12} {}", l.path, describe_action(&l.action));
            }
        }
    }

    if let Some(default) = &config.default {
        let _ = writeln!(out);
        let _ = writeln!(out, "default (catch-all)");
        match tls::CertStore::load(&[], certs_dir, Some(default), None) {
            Ok(store) => {
                loaded += 1;
                if let Some((path, not_after)) = store.default_expiry.load().as_ref() {
                    let _ = writeln!(out, "  cert: {}", path.display());
                    let _ = writeln!(out, "  expires: {}", describe_expiry(not_after));
                }
            }
            Err(e) => {
                let cert = resolve_cert_file(
                    default.cert_path.as_deref(),
                    certs_dir,
                    "default",
                    "fullchain.pem",
                );
                let _ = writeln!(out, "  cert: {}", cert.display());
                let _ = writeln!(out, "  expires: NOT LOADED");
                errors.push(format!("default certificate: {e}"));
            }
        }
    }

    if let Some(service) = &config.service
        && let Some(name) = service.name.as_deref()
    {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "service (reserved domain, proxy answers itself): {name}"
        );
        let cert = resolve_cert_file(
            service.cert_path.as_deref(),
            certs_dir,
            name,
            "fullchain.pem",
        );
        let _ = writeln!(out, "  cert: {}", cert.display());
        match tls::CertStore::load(&[], certs_dir, None, Some(service)) {
            Ok(store) => {
                loaded += 1;
                let mut expiry = store.loaded_expiry_snapshot();
                if let Some(not_after) = expiry.remove(name) {
                    let _ = writeln!(out, "  expires: {}", describe_expiry(&not_after));
                }
            }
            Err(e) => {
                let _ = writeln!(out, "  expires: NOT LOADED");
                errors.push(format!("service domain {name}: {e}"));
            }
        }
    }

    let _ = writeln!(out);
    if errors.is_empty() {
        let _ = writeln!(out, "OK: config valid, {loaded} certificate(s) loaded");
    } else {
        let _ = writeln!(
            out,
            "FAILED: {} certificate(s) failed to load",
            errors.len()
        );
    }
    errors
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

    /// Access-log line format:
    /// - `text` (default): `key=value` fields after a `request` message.
    /// - `json`: one structured JSON object per request (for aggregation).
    /// - `combined`: an Apache/NCSA combined-log line, extended with request
    ///   and upstream milliseconds and the request id, so tooling such as
    ///   goaccess reads the file without a custom log format.
    ///
    /// The error log follows `json` only; it is always text otherwise.
    #[arg(
        long,
        env = "LOG_FORMAT",
        value_enum,
        default_value_t = logging::LogFormat::Text
    )]
    log_format: logging::LogFormat,

    /// Delete archived (`.gz`) log files once they are this many days old. The
    /// current day's file and anything inside the window are kept. `0` keeps
    /// archives forever (only compression is applied). Default 14.
    #[arg(
        long,
        env = "CAUTERP_LOG_RETAIN_DAYS",
        default_value_t = logging::DEFAULT_LOG_RETAIN_DAYS
    )]
    log_retain_days: u32,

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
    /// The socket answers one-line commands (`ping`, `help`, `version`,
    /// `ports`, `listen close|open`) and is never exposed over the network.
    /// `cauterp <COMMAND>` connects to this path, so a release or a rebind
    /// works without a config file, a certificate or a log directory. Set to
    /// the empty string to disable the control socket entirely.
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

    /// Validate config and certificates, print a report, then exit (do not
    /// bind or serve). Exits 0 if config + certs load cleanly, non-zero on any
    /// error, and prints every problem it found rather than only the first.
    /// Useful for CI: catch a bad config before it reaches the box. The config
    /// file must already exist (`--validate` does NOT auto-create a default
    /// config, unlike a normal start). Port availability is NOT checked (that's
    /// runtime state, not config correctness).
    #[arg(long)]
    validate: bool,

    /// Print the effective configuration as YAML on stdout and exit 0 (do not
    /// bind or serve). The dump shows what the process would actually run:
    /// hostnames normalised, domains sorted, locations longest-path-first,
    /// defaults filled in, and every `proxy_pass` rendered from the action it
    /// resolved to. It is valid config in the same schema, so it can be diffed
    /// against the file or fed back in with `--config`. Like `--validate`, it
    /// requires the config file to exist and does not auto-create one.
    /// Certificates are not read.
    #[arg(long, conflicts_with = "validate")]
    dump_config: bool,

    /// A control-socket command to run against a running daemon instead of
    /// starting one. The words are joined into one line, sent to
    /// `--control-socket`, and the daemon's reply is printed:
    ///
    ///   cauterp ports
    ///   cauterp listen close 80
    ///   cauterp listen open 80
    ///   cauterp listen close https
    ///
    /// The exit status is 0 for an `OK` reply and 1 for `ERR` or an
    /// unreachable socket.
    #[arg(value_name = "COMMAND")]
    command: Vec<String>,
}

/// The default config written to disk when `--config` points at a non-existent
/// path. Contains a single example domain so the binary can start without manual
/// setup (the domain's cert must still be provided before it will serve).
const DEFAULT_CONFIG: &str = "\
# cauterp configuration file (YAML).
#
# Unknown keys are an error: a misspelled key is reported with its line and
# column instead of being silently ignored. Two read-only checks help:
#   cauterp --validate     check this file and the certificates, then exit
#   cauterp --dump-config  print the configuration as cauterp resolved it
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
# --- Admission control (OPTIONAL) -----------------------------------------
# Concurrency is counted in in-flight requests, not TCP connections; a request
# over either cap is rejected with 503 rather than queued. `rate` is one token
# bucket per client IP, applied before routing.
#
#   limits:
#     max_connections: 5000
#     connections_per_ip: 200
#     rate: { rps: 100, burst: 200 }
#
# --- Trusted proxies (OPTIONAL) -------------------------------------------
# Without this, the client is the TCP peer and any client-supplied
# X-Forwarded-For is ignored. Listing a CIDR trusts the chain from a peer inside
# it and walks it right-to-left to the first address that is not itself a
# trusted proxy.
#
#   trusted_proxies: [\"127.0.0.1/32\", \"10.0.0.0/8\"]
#
# --- Location blocks (nginx-style) ----------------------------------------
# Each entry under a domain's `locations` matches a URL path prefix and either
# proxies, answers directly, or serves files. `path` defaults to `/` (match
# every path) when omitted. Longest matching prefix wins; a path that matches no
# location gets a 404. Segment-boundary match: `/api` matches `/api` and
# `/api/...` but not `/api-v2`. The request path is forwarded unmodified.
#
# Exactly one action per location:
#
#   domains:
#     - name: app.example.com
#       locations:
#         - proxy_pass: \"http://127.0.0.1:4000\"   # or \"https://host:port\"
#         - path: /api
#           proxy_pass: \"http://127.0.0.1:5000\"
#         - path: /admin
#           return: 403                           # or a redirect / body:
#           # return: { status: 301, location: \"https://elsewhere/\" }
#           # return: { status: 200, body: \"ok\\n\", content_type: \"text/plain\" }
#         - path: /static
#           root: /srv/www/site
#           index: [index.html]
#           spa: false
#           autoindex: false
#
# --- Upstream groups and balancing (OPTIONAL) ------------------------------
# `weight` shares out the round-robin cycle; `strategy` is round_robin
# (default), least_conn or ip_hash. `retries` (0..5) retries a transport
# failure on a different member, only for an idempotent request whose body is
# complete. `upstream_tls` applies to https:// members.
#
# `health_check` (optional, only with `upstreams`) makes cauterp probe the
# members itself instead of waiting for real requests to fail: every `interval`
# seconds it sends one GET to `path` on each member and parks a member after
# `unhealthy_after` consecutive failures. A passing probe brings it back on the
# next round, where passive parking waits out a 1s..30s cooldown.
#
#   locations:
#     - path: /
#       upstreams:
#         - proxy_pass: \"http://10.0.0.1:8080\"
#           weight: 3
#         - proxy_pass: \"https://10.0.0.2:8443\"
#       strategy: round_robin
#       retries: 1
#       health_check:
#         path: /healthz            # default \"/\"
#         interval: 5               # seconds between rounds
#         timeout: 2                # seconds per probe
#         unhealthy_after: 3        # consecutive failures before parking
#       upstream_tls:
#         verify: true
#         trusted_ca: /etc/cauterp/ca.pem
#         server_name: backend.internal
#         # client_cert: /etc/cauterp/client.pem
#         # client_key:  /etc/cauterp/client.key
#
# --- Access control (OPTIONAL, per location) -------------------------------
# Every `allow` entry is consulted before every `deny` entry; the first match
# wins and no match allows. `basic_auth.users_file` holds `user:secret` lines
# (hex SHA-256, or `{plain}password` for testing). `max_body_bytes` answers 413
# above the cap; `add_header` overwrites backend values.
#
#   locations:
#     - path: /admin
#       proxy_pass: \"http://127.0.0.1:9000\"
#       allow: [\"10.0.0.0/8\"]
#       deny: [\"all\"]
#       basic_auth: { realm: \"admin\", users_file: /etc/cauterp/users }
#       max_body_bytes: 1048576
#       add_header: { X-Frame-Options: DENY }
#       limit_req: { rps: 20, burst: 40, key: ip, status: 429 }
#
# --- Error pages (OPTIONAL, per domain) ------------------------------------
# Status code -> absolute file path, for local 404s and upstream
# 500/502/503/504.
#
#   domains:
#     - name: static.example.com
#       error_page: { \"404\": /srv/www/404.html, \"502\": /srv/www/502.html }
#
# --- Per-domain TLS policy (OPTIONAL) --------------------------------------
# A `*.example.com` name matches exactly one label; an exact name wins over a
# pattern, and the longest wildcard suffix wins among patterns.
#
#   domains:
#     - name: \"*.example.com\"
#       tls:
#         min_version: \"1.2\"                      # or \"1.3\"
#         alpn: [\"h2\", \"http/1.1\"]
#         client_auth: require                    # none | request | require
#         client_ca: /etc/cauterp/client-ca.pem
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
# proxy answers ITSELF instead of forwarding to a backend. It serves the
# built-in observability endpoints — GET /metrics (Prometheus text), GET
# /health (200 ok), GET /status (JSON summary) — and the hello page at `/`
# (anything else is 404). `name` needs a certificate under <certs_dir>/<name>/
# (or explicit cert_path/key_path) and must NOT also be listed under `domains`.
# `reserve_default: true` also reserves the no-domain default route (unmatched
# hosts get the service page instead of the next-hop or 444).
#
#   service:
#     name: service.local
#     reserve_default: false
#     metrics: true                 # /metrics + /status (default true)
#     metrics_path: /metrics        # where the scrape lives
#     health_path: /health          # liveness probe, always served
#     # cert_path: /path/to/service/fullchain.pem
#     # key_path: /path/to/service/privkey.pem
#
# The one live domain below is an example: change its name to a host you
# control, point proxy_pass at a real service, and provide its certificate
# under <certs_dir>/<name>/{fullchain,privkey}.pem.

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

    // A control command makes the binary a client of a running daemon: it needs
    // no config, no certificate and no writable log directory, so it runs
    // before any of that is loaded.
    if !cli.command.is_empty() {
        let code =
            control::run_client(Path::new(&cli.control_socket), &cli.command.join(" ")).await;
        std::process::exit(code);
    }

    // `--dump-config` and `--validate` are read-only inspections of an existing
    // file: they run before logging is initialised, so a log directory the
    // caller cannot write (the default is /var/log/cauterp) never stands
    // between an operator and a config report.
    if cli.dump_config || cli.validate {
        return inspect_config(&cli);
    }

    // Initialise logging (daily-rotating access.log + error.log, gzip archival
    // and retention). The guards must live for the duration of the program. If
    // the log directory is not writable, exit with a clear message to
    // stderr/journald instead of a panic (which truncates in journald and causes
    // a restart-loop).
    let _log_guards = logging::init_logging(&cli.log_dir, cli.log_format, cli.log_retain_days)
        .unwrap_or_else(|e| {
            eprintln!("fatal: {e:#}");
            std::process::exit(1);
        });

    // Parse the bind addresses before the startup line so it can name them. Only
    // parsing happens here; the ports are checked for availability after the
    // config and certs load, so a bad listener is still reported as late as
    // possible before anything binds.
    let https_addr: SocketAddr = cli
        .https_addr
        .parse()
        .context(format!("invalid --https-addr: {}", cli.https_addr))?;
    let http_addr: SocketAddr = cli
        .http_addr
        .parse()
        .context(format!("invalid --http-addr: {}", cli.http_addr))?;

    // The one startup line: everything an operator needs to tell *which* build
    // with *which* files and listeners is running, and where it logs.
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        config_path = %cli.config.display(),
        certs_dir = %cli.certs_dir.display(),
        log_dir = %cli.log_dir.display(),
        log_format = %cli.log_format,
        https_addr = %https_addr,
        http_addr = %http_addr,
        "cauterp starting",
    );

    // A normal start auto-creates a default config on a fresh system (zero
    // setup); the inspection modes above never create one.
    let config = Config::load_or_create(&cli.config)?;

    let domain_names: HashSet<String> = build_domain_names(&config);
    let backends: HashMap<String, proxy::RouteConfig> =
        build_backend_map(&config).context("build routing config")?;
    let backends = Arc::new(ArcSwap::from_pointee(backends));
    // The optional `default` catch-all routing config (`None` = fail-closed).
    let default_route = Arc::new(ArcSwap::from_pointee(
        build_default_route_config(&config).context("build default routing config")?,
    ));
    // Groups with a `health_check`, and the channel that hands each config
    // generation's list to the probe supervisor below. Unbounded because its
    // depth is one message per config generation, not one per request.
    let (probe_tx, mut probe_rx) =
        tokio::sync::mpsc::unbounded_channel::<Vec<Arc<upstream::UpstreamGroup>>>();
    let _ = probe_tx.send(probe_groups(
        &backends.load_full(),
        &default_route.load_full(),
    ));
    // The optional `service` reserved-domain config (`None` = no reserved routes).
    let service = Arc::new(ArcSwap::from_pointee(config.service.clone()));
    // Admission control (concurrency caps + rate buckets). Built once here and
    // rebuilt on SIGHUP, so a reload resets every counter — see
    // `docs/rate-limiting.md`.
    let limits = Arc::new(ArcSwap::from_pointee(ratelimit::Limiter::new(
        config
            .limits
            .as_ref()
            .unwrap_or(&ratelimit::Limits::default()),
    )));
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
    let limits_for_reload = limits.clone();
    let probe_tx_for_reload = probe_tx.clone();
    let trusted_proxies = Arc::new(ArcSwap::from_pointee(access::TrustedProxies::new(
        config.trusted_proxies.clone(),
    )));
    let trusted_proxies_for_reload = trusted_proxies.clone();
    let trusted_proxies_for_serve = trusted_proxies.clone();
    let backends_for_serve = backends.clone();
    let domain_names_for_serve = domain_names.clone();
    let default_route_for_serve = default_route.clone();
    let service_for_serve = service.clone();
    let limits_for_serve = limits.clone();

    let tls_config = tls::build_server_config(cert_store);

    // Pre-check port availability. Doing this before entering the
    // graceful-shutdown runtime lets us exit with a clear error message instead
    // of panicking inside a spawned task.
    check_port_available(https_addr, "HTTPS").context("cannot bind HTTPS port")?;
    check_port_available(http_addr, "HTTP").context("cannot bind HTTP port")?;

    // Keep copies for the "cauterp listening" line; the originals move into the
    // spawn closures below.
    let https_addr_log = https_addr;
    let http_addr_log = http_addr;

    // Each listener is registered before its task starts so the control socket
    // holds a handle to it: the supervisor inside the task owns the bound
    // socket and can release it to another process, then bind it again, without
    // restarting the daemon or touching the other listener.
    let (https_port, https_supervisor) = ports::register("https", https_addr);
    let (http_port, http_supervisor) = ports::register("http", http_addr);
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

    // --- Active upstream health probes ----------------------------------------
    // One loop per group that configured a `health_check`, started from the list
    // this task receives — the groups of a routing snapshot, at startup and
    // after every successful reload. A loop holds a `Weak` on its group, so it
    // ends by itself once a reload drops that generation; the channel carries
    // generations, not requests, so it is unbounded by design.
    //
    // Runs on the listener's graceful executor: `spawn_cancellable_task` aborts
    // a sleeping or in-flight probe at shutdown instead of letting it hold the
    // drain, and waiting on the guard lets this task end at shutdown rather than
    // sleeping through the whole grace window.
    shutdown.spawn_task_fn(async move |guard| {
        let exec = Executor::graceful(guard.clone());
        // One pooled client for every probe loop, built on first use so a config
        // with no `health_check` never pays for it. It is created here rather
        // than borrowed from the :443 task because the routing map is built and
        // reloaded outside that task's scope; a group with its own upstream TLS
        // still probes through its own client (`pooled_client`), and the cost is
        // one keepalive connection per member that request traffic never sees.
        let mut client: Option<proxy::BackendClient> = None;
        while let Some(groups) = tokio::select! {
            batch = probe_rx.recv() => batch,
            () = guard.cancelled() => None,
        } {
            if groups.is_empty() {
                continue;
            }
            let probe_client = match client.clone() {
                Some(client) => client,
                None => match proxy::build_backend_client(exec.clone()) {
                    Ok(built) => {
                        client = Some(built.clone());
                        built
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %error,
                            "cannot build the health-check client; upstream probes stay off",
                        );
                        continue;
                    }
                },
            };
            for group in &groups {
                upstream::spawn_probe(&exec, probe_client.clone(), group);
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
            //
            // Every failure below names the stage that gave up and the path it
            // was reading. "reload failed" on its own has cost hours of guessing
            // between a YAML typo and an unreadable certificate; a config parse
            // message already carries `<path>:<line>:<column>:`, so the stage
            // field is what separates the two halves of the reload.
            let new_config = match Config::load(&reload_config_path) {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(
                        stage = "config parse",
                        path = %reload_config_path.display(),
                        error = %e,
                        "config reload failed; continuing with previous config and certificates",
                    );
                    metrics::record_config_reload(false);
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
                        stage = "routing build",
                        path = %reload_config_path.display(),
                        error = %e,
                        "routing config reload failed; continuing with previous config and certificates",
                    );
                    metrics::record_config_reload(false);
                    continue;
                }
            };
            let new_domain_names = build_domain_names(&new_config);
            let new_default_route = match build_default_route_config(&new_config) {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!(
                        stage = "routing build",
                        path = %reload_config_path.display(),
                        error = %e,
                        "default routing config reload failed; continuing with previous config and certificates",
                    );
                    metrics::record_config_reload(false);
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
                        stage = "cert load",
                        certs_dir = %reload_certs_dir.display(),
                        error = %e,
                        "cert reload failed; continuing with previous config and certificates",
                    );
                    metrics::record_config_reload(false);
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
                        stage = "cert load",
                        certs_dir = %reload_certs_dir.display(),
                        error = %e,
                        "default-cert reload failed; continuing with previous config and certificates",
                    );
                    metrics::record_config_reload(false);
                    continue;
                }
            };

            // The groups that need probing in the new generation. Collected
            // before the swap below consumes the map and sent after it, so a new
            // loop never runs beside one whose group is already gone.
            let new_probe_groups = probe_groups(&new_backends, &new_default_route);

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
            // Rebuild the admission state from the new config: every bucket and
            // per-IP concurrency slot starts fresh (a reload resets counters).
            limits_for_reload.store(Arc::new(ratelimit::Limiter::new(
                new_config
                    .limits
                    .as_ref()
                    .unwrap_or(&ratelimit::Limits::default()),
            )));
            trusted_proxies_for_reload.store(Arc::new(access::TrustedProxies::new(
                new_config.trusted_proxies.clone(),
            )));
            metrics::record_config_reload(true);

            // Start the new generation's probe loops. The previous ones end on
            // their own: the swap above dropped the map's reference to their
            // groups, so a `Weak` upgrades again only while a request still
            // holds the old snapshot — and never to a member of the new config.
            let _ = probe_tx_for_reload.send(new_probe_groups);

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
                    error_page: Default::default(),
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
        let exec = Executor::graceful(guard.clone());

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
            limits_for_serve.clone(),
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
        // Publish the trusted-proxy list to the whole request path: the access
        // rules (`allow`/`deny`) and the rate limiter both resolve the real
        // client IP through `access::real_client_ip`, which reads this
        // extension. Outermost on the listener so upgrade handshakes — which
        // the tunnel re-enters the proxy with — carry it too.
        let proxy_svc = access::TrustedProxiesService::new(proxy_svc, trusted_proxies_for_serve);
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
        //
        // `SilentCloseService` goes *under* the acceptor, on the TLS-terminated
        // stream: writes happen there, so a `444` has to be gated there. A gate
        // above the acceptor would see the encrypted handshake stream and could
        // only cut the connection; this one discards the response and still
        // sends `close_notify`.
        let tls_and_http = (
            ConsumeErrLayer::trace_as_warning(),
            TlsAcceptorLayer::new(tls_config).with_store_client_hello(true),
        )
            .into_layer(proxy::SilentCloseService::new(http_svc));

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
        match TcpListener::bind_address(&https_addr, exec.clone()).await {
            Ok(listener) => {
                https_supervisor
                    .serve(listener, exec, guard, serve_svc)
                    .await
            }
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
        let exec = Executor::graceful(guard.clone());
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
                let service = HttpServer::auto(exec.clone()).service(redirect);
                http_supervisor.serve(listener, exec, guard, service).await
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
    // A Unix domain socket for the local admin API. It answers the read-only
    // vocabulary plus `listen close|open`, which releases a listening port to
    // another process and takes it back — the reason a certificate client can
    // borrow :80 without a restart.
    // Plain `tokio::spawn` (not `shutdown.spawn_task_fn`): the accept loop is
    // cheap and is cancelled cleanly when the runtime drops at shutdown. An
    // empty `--control-socket` string disables it.
    let control_socket_path = cli.control_socket.clone();
    let control_handle = control::Handle::new(vec![https_port, http_port]);
    if !control_socket_path.is_empty() {
        match control::bind(&PathBuf::from(&control_socket_path)) {
            Ok(listener) => {
                tokio::spawn(async move {
                    if let Err(e) = control::serve(listener, control_handle).await {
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
            None,
            "a wildcard covers one label, so a deeper name is a different host"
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
            &cfg.domains[0].error_page,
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

    /// `proxy_pass` scheme selects plain HTTP vs TLS: `https://` resolves to a
    /// one-member upstream group whose only member is reached over TLS.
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
            &cfg.domains[0].error_page,
            cfg.domains[0].forward_host,
            cfg.domains[0].forward_port,
            &cfg.domains[0].name,
        )
        .unwrap();
        match &rc.locations[0].action {
            proxy::Action::Proxy { group } => {
                assert_eq!(group.member_count(), 1);
                assert!(group.https(0), "https:// -> https member");
                assert_eq!(group.authority(0), "10.0.0.5:8443");
            }
            other => panic!("expected Proxy, got {other:?}"),
        }
    }

    // --- active health checks (`health_check` on an `upstreams` group) ------

    /// The only action that needs a probe plan; `location[0]`'s group is it.
    fn probed_group_from(yaml: &str) -> Arc<upstream::UpstreamGroup> {
        let backends = backends_from(yaml);
        let route = backends.values().next().expect("one domain");
        match &route.locations[0].action {
            proxy::Action::Proxy { group } => group.clone(),
            other => panic!("expected Proxy, got {other:?}"),
        }
    }

    #[test]
    fn config_from_str_parses_health_check_on_an_upstream_group() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: /api
        upstreams:
          - proxy_pass: "http://10.0.0.1:8080"
          - proxy_pass: "https://10.0.0.2:8443"
        health_check:
          path: /healthz
          interval: 10
          timeout: 1
          unhealthy_after: 5
"#;
        let group = probed_group_from(yaml);
        let spec = group.probe_spec().expect("a probe plan");
        assert_eq!(spec.path, "/healthz");
        assert_eq!(spec.interval, Duration::from_secs(10));
        assert_eq!(spec.timeout, Duration::from_secs(1));
        assert_eq!(spec.unhealthy_after, 5);
    }

    /// A bare `health_check: {}` gets the documented defaults, and a location
    /// without one keeps the passive-only behaviour.
    #[test]
    fn config_from_str_defaults_a_bare_health_check() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - upstreams:
          - proxy_pass: "http://10.0.0.1:8080"
        health_check: {}
      - path: /plain
        upstreams:
          - proxy_pass: "http://10.0.0.1:8080"
"#;
        let backends = backends_from(yaml);
        let route = &backends["example.local"];
        // Longer paths sort first, so `/plain` (no table) precedes `/`.
        let proxy::Action::Proxy { group } = &route.locations[0].action else {
            panic!("expected Proxy");
        };
        assert!(group.probe_spec().is_none(), "no table means no probes");

        let proxy::Action::Proxy { group } = &route.locations[1].action else {
            panic!("expected Proxy");
        };
        let spec = group.probe_spec().expect("a probe plan");
        assert_eq!(spec.path, "/");
        assert_eq!(spec.interval, Duration::from_secs(5));
        assert_eq!(spec.timeout, Duration::from_secs(2));
        assert_eq!(spec.unhealthy_after, 3);
    }

    #[test]
    fn config_from_str_rejects_health_check_without_upstreams() {
        // A single `proxy_pass` is a one-member group, and a probe there could
        // only park the member the location needs; `return` and `root` have no
        // group at all.
        for action in [
            r#"proxy_pass: "http://127.0.0.1:8080""#,
            "return: 403",
            "root: /srv/www/site",
        ] {
            let yaml = format!(
                r#"
domains:
  - name: example.local
    locations:
      - {action}
        health_check: {{ path: /healthz }}
"#
            );
            let err = Config::from_str(&yaml)
                .expect_err(&format!("{action} must reject health_check"))
                .to_string();
            assert_located(&err);
            assert!(
                err.contains(r#"domains[0] "example.local": locations[0]"#),
                "got: {err}"
            );
            assert!(err.contains("health_check"), "got: {err}");
            assert!(err.contains("upstreams"), "got: {err}");
        }
    }

    #[test]
    fn config_from_str_rejects_non_positive_health_check_numbers() {
        for (table, needle) in [
            ("{ interval: 0 }", "interval"),
            ("{ timeout: 0 }", "timeout"),
            ("{ unhealthy_after: 0 }", "unhealthy_after"),
        ] {
            let yaml = format!(
                r#"
domains:
  - name: example.local
    locations:
      - upstreams:
          - proxy_pass: "http://10.0.0.1:8080"
        health_check: {table}
"#
            );
            let err = Config::from_str(&yaml)
                .expect_err(&format!("{table} must be rejected"))
                .to_string();
            assert!(err.contains("health_check"), "got: {err}");
            assert!(err.contains(needle), "got: {err}");
        }
    }

    #[test]
    fn config_from_str_rejects_a_bad_health_check_path() {
        for path in [r#""healthz""#, r#""/healthz?x=1""#, r#""/healthz#frag""#] {
            let yaml = format!(
                r#"
domains:
  - name: example.local
    locations:
      - upstreams:
          - proxy_pass: "http://10.0.0.1:8080"
        health_check: {{ path: {path} }}
"#
            );
            let err = Config::from_str(&yaml)
                .expect_err(&format!("path {path} must be rejected"))
                .to_string();
            assert!(err.contains("location health_check: path"), "got: {err}");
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
            &cfg.domains[0].error_page,
            cfg.domains[0].forward_host,
            cfg.domains[0].forward_port,
            &cfg.domains[0].name,
        )
        .unwrap();
        match &rc.locations[0].action {
            proxy::Action::Return {
                status, location, ..
            } => {
                assert_eq!(*status, 404);
                assert!(location.is_none());
            }
            other => panic!("expected Return, got {other:?}"),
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
            &cfg.domains[0].error_page,
            cfg.domains[0].forward_host,
            cfg.domains[0].forward_port,
            &cfg.domains[0].name,
        )
        .unwrap();
        match &rc.locations[0].action {
            proxy::Action::Return {
                status, location, ..
            } => {
                assert_eq!(*status, 301);
                assert_eq!(location.as_deref(), Some("https://elsewhere/"));
            }
            other => panic!("expected Return, got {other:?}"),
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

    // --- static files: `root` locations, `return` bodies, `error_page` ------

    /// A `root` location parses into `Action::Files` with every option, and
    /// `index` defaults to `["index.html"]`.
    #[test]
    fn config_from_str_parses_root_location() {
        let yaml = r#"
domains:
  - name: static.example.com
    locations:
      - path: /
        root: /srv/www/site
        spa: true
        autoindex: true
      - path: /assets
        root: /srv/www/assets
        index: [main.css]
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let rc = build_route_config(
            &cfg.domains[0].locations,
            &cfg.domains[0].error_page,
            cfg.domains[0].forward_host,
            cfg.domains[0].forward_port,
            &cfg.domains[0].name,
        )
        .unwrap();
        let site = rc.select_location("/deep/route").expect("root match");
        match &site.action {
            proxy::Action::Files(files) => {
                assert_eq!(files.root, PathBuf::from("/srv/www/site"));
                assert_eq!(files.index, vec!["index.html".to_string()]);
                assert!(files.spa);
                assert!(files.autoindex);
            }
            other => panic!("expected Files, got {other:?}"),
        }
        match &rc.select_location("/assets/x.css").unwrap().action {
            proxy::Action::Files(files) => {
                assert_eq!(files.index, vec!["main.css".to_string()]);
                assert!(!files.spa);
            }
            other => panic!("expected Files, got {other:?}"),
        }
    }

    #[test]
    fn config_from_str_rejects_relative_root() {
        let yaml = r#"
domains:
  - name: static.example.com
    locations:
      - root: www/site
"#;
        assert!(Config::from_str(yaml).is_err());
    }

    #[test]
    fn config_from_str_rejects_spa_with_no_index() {
        let yaml = r#"
domains:
  - name: static.example.com
    locations:
      - root: /srv/www/site
        index: []
        spa: true
"#;
        assert!(Config::from_str(yaml).is_err());
    }

    #[test]
    fn config_from_str_rejects_index_without_root() {
        let yaml = r#"
domains:
  - name: static.example.com
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
        index: [index.html]
"#;
        assert!(Config::from_str(yaml).is_err());
    }

    /// `return` with a body parses into the body form; a `content_type` with no
    /// body is rejected rather than silently guessed at.
    #[test]
    fn config_from_str_parses_return_body_and_rejects_a_bodyless_content_type() {
        let yaml = r#"
domains:
  - name: static.example.com
    locations:
      - path: /forms
        return: { status: 200, body: "ok\n", content_type: "text/plain" }
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let rc = build_route_config(
            &cfg.domains[0].locations,
            &cfg.domains[0].error_page,
            cfg.domains[0].forward_host,
            cfg.domains[0].forward_port,
            &cfg.domains[0].name,
        )
        .unwrap();
        match &rc.locations[0].action {
            proxy::Action::Return {
                status,
                body,
                content_type,
                ..
            } => {
                assert_eq!(*status, 200);
                assert_eq!(body.as_deref(), Some("ok\n"));
                assert_eq!(content_type.as_deref(), Some("text/plain"));
            }
            other => panic!("expected Return, got {other:?}"),
        }

        let bad = r#"
domains:
  - name: static.example.com
    locations:
      - return: { status: 404, content_type: "text/html" }
"#;
        assert!(Config::from_str(bad).is_err());
    }

    /// `error_page` keys are status strings, validated at load.
    #[test]
    fn config_from_str_parses_error_page_and_rejects_bad_statuses() {
        let yaml = r#"
domains:
  - name: static.example.com
    error_page:
      "404": /404.html
      "502": /502.html
    locations:
      - root: /srv/www/site
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let rc = build_route_config(
            &cfg.domains[0].locations,
            &cfg.domains[0].error_page,
            cfg.domains[0].forward_host,
            cfg.domains[0].forward_port,
            &cfg.domains[0].name,
        )
        .unwrap();
        assert_eq!(rc.error_pages.len(), 2);
        assert_eq!(rc.error_pages[&404], PathBuf::from("/404.html"));

        let bad_status = r#"
domains:
  - name: static.example.com
    error_page:
      "nope": /404.html
    locations:
      - root: /srv/www/site
"#;
        assert!(Config::from_str(bad_status).is_err());

        let relative_file = r#"
domains:
  - name: static.example.com
    error_page:
      "404": 404.html
    locations:
      - root: /srv/www/site
"#;
        assert!(Config::from_str(relative_file).is_err());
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
            proxy::Action::Proxy { group } => {
                assert!(!group.https(0));
                assert_eq!(group.authority(0), "127.0.0.1:6000");
            }
            other => panic!("expected Proxy, got {other:?}"),
        }
        match &rc.select_location("/api/users").unwrap().action {
            proxy::Action::Proxy { group } => {
                assert!(!group.https(0));
                assert_eq!(group.authority(0), "127.0.0.1:5000");
            }
            other => panic!("expected Proxy, got {other:?}"),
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

    // --- `service` observability endpoints ----------------------------------

    #[test]
    fn config_from_str_defaults_metrics_on_with_standard_paths() {
        let yaml = r#"
service:
  name: service.local
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let svc = cfg.service.as_ref().unwrap();
        assert!(svc.metrics, "metrics are on unless a config turns them off");
        assert_eq!(svc.metrics_path, "/metrics");
        assert_eq!(svc.health_path, "/health");
    }

    #[test]
    fn service_config_default_matches_the_serde_defaults() {
        let svc = ServiceConfig::default();
        assert!(svc.metrics);
        assert_eq!(svc.metrics_path, "/metrics");
        assert_eq!(svc.health_path, "/health");
    }

    #[test]
    fn config_from_str_parses_disabled_metrics_and_custom_paths() {
        let yaml = r#"
service:
  name: service.local
  metrics: false
  metrics_path: /-/prom
  health_path: /-/live
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let svc = cfg.service.as_ref().unwrap();
        assert!(!svc.metrics);
        assert_eq!(svc.metrics_path, "/-/prom");
        assert_eq!(svc.health_path, "/-/live");
    }

    #[test]
    fn config_from_str_rejects_service_path_without_leading_slash() {
        for (field, yaml) in [
            (
                "metrics_path",
                "service:\n  name: service.local\n  metrics_path: metrics\n",
            ),
            (
                "health_path",
                "service:\n  name: service.local\n  health_path: health\n",
            ),
        ] {
            let err = Config::from_str(yaml).unwrap_err().to_string();
            assert!(err.contains(field), "got: {err}");
            assert!(err.contains("must be a path starting with"), "got: {err}");
        }
    }

    #[test]
    fn config_from_str_rejects_service_path_of_root() {
        let yaml = r#"
service:
  name: service.local
  metrics_path: /
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("metrics_path"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_service_path_colliding_with_status() {
        let yaml = r#"
service:
  name: service.local
  health_path: /status
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("fixed JSON status page"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_service_paths_that_collide() {
        let yaml = r#"
service:
  name: service.local
  metrics_path: /probe
  health_path: /probe
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("must differ"), "got: {err}");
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

    // --- closed schema: a typo is a startup error ---------------------------

    /// Assert the error carries the `config.yaml:<line>:<column>: ` prefix that
    /// [`locate_parse_error`] builds from serde's position — a typo is only
    /// cheap to fix when the message says where it is.
    fn assert_located(err: &str) {
        let rest = err
            .strip_prefix("config.yaml:")
            .unwrap_or_else(|| panic!("missing file prefix: {err}"));
        assert!(!rest.trim().is_empty(), "empty message: {err}");
        // A parse error carries `<line>:<column>: message`; a validation error
        // names the offending block instead (`domains[0] "host": ...`), since
        // it has no single position to point at. Both must name the file.
        if let Some((position, message)) = rest.trim_start().split_once(": ")
            && position.split_once(':').is_some_and(|(line, column)| {
                line.parse::<usize>().is_ok() && column.parse::<usize>().is_ok()
            })
        {
            assert!(!message.is_empty(), "empty message: {err}");
        }
    }

    #[test]
    fn config_rejects_unknown_top_level_key() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
defualt:
  locations: []
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("unknown field `defualt`"), "got: {err}");
        assert_located(&err);
    }

    #[test]
    fn config_rejects_unknown_domain_key() {
        let yaml = r#"
domains:
  - name: example.local
    proxy_pas: "http://127.0.0.1:8080"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("unknown field `proxy_pas`"), "got: {err}");
        assert!(err.contains("`locations`"), "no alternatives: {err}");
        assert_located(&err);
    }

    #[test]
    fn config_rejects_unknown_default_key() {
        let yaml = r#"
domains:
  - name: example.local
default:
  forward_hots: true
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("unknown field `forward_hots`"), "got: {err}");
        assert_located(&err);
    }

    #[test]
    fn config_rejects_unknown_service_key() {
        let yaml = r#"
domains:
  - name: example.local
service:
  nameeee: service.local
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("unknown field `nameeee`"), "got: {err}");
        assert!(err.contains("`reserve_default`"), "no alternatives: {err}");
        assert_located(&err);
    }

    #[test]
    fn config_rejects_unknown_location_key() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pas: "http://127.0.0.1:8080"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("unknown field `proxy_pas`"), "got: {err}");
        assert!(err.contains("`proxy_pass`"), "no alternatives: {err}");
        assert_located(&err);
    }

    /// `return` is an untagged enum, so an unknown key inside it rejects the
    /// redirect variant as a whole: the message can only name the enum, but the
    /// position still points at the offending mapping.
    #[test]
    fn config_rejects_unknown_return_key() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - return: { status: 301, locaton: "https://elsewhere/" }
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.starts_with("config.yaml:"), "got: {err}");
        assert!(err.contains("did not match any variant"), "got: {err}");
        assert!(err.contains("Return"), "got: {err}");
    }

    // --- hostname syntax (RFC 1123) -----------------------------------------

    #[test]
    fn validate_hostname_accepts_valid_names() {
        for name in [
            "example.local",
            "app.example.com",
            "a",
            "a-b.example.com",
            "xn--bcher-kva.example",
            "127.0.0.1",
            "*.example.com",
        ] {
            assert!(
                validate_hostname(name).is_ok(),
                "should accept {name:?}: {:?}",
                validate_hostname(name)
            );
        }
    }

    #[test]
    fn validate_hostname_rejects_bad_names() {
        let long_label = "a".repeat(MAX_LABEL_LEN + 1);
        let long_name = vec!["a".repeat(MAX_LABEL_LEN); 4].join(".");
        for name in [
            "",
            "exa mple.com",
            "-example.com",
            "example-.com",
            "example..com",
            ".example.com",
            "example.com.",
            "exa_mple.com",
            "example.com:443",
            "https://example.com",
            "example.com/path",
            "*",
            "*.",
            "app*.example.com",
            "*.*.example.com",
        ] {
            assert!(validate_hostname(name).is_err(), "should reject {name:?}");
        }
        assert!(validate_hostname(&long_label).is_err(), "64-byte label");
        assert!(validate_hostname(&long_name).is_err(), "255-byte name");
    }

    #[test]
    fn config_from_str_rejects_domain_with_port() {
        let yaml = r#"
domains:
  - name: "app.example.com:443"
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("domains[0]"), "got: {err}");
        assert!(err.contains("must not include a port"), "got: {err}");
        assert_located(&err);
    }

    #[test]
    fn config_from_str_rejects_domain_with_scheme() {
        let yaml = r#"
domains:
  - name: "https://app.example.com"
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("must be a bare hostname"), "got: {err}");
    }

    /// The `*.suffix` form the route lookup matches on is accepted (and
    /// normalised like any other name); a wildcard anywhere else is not.
    #[test]
    fn config_from_str_accepts_wildcard_domain() {
        let yaml = r#"
domains:
  - name: "*.App.Example.COM."
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert_eq!(cfg.domains[0].name, "*.app.example.com");
    }

    #[test]
    fn config_from_str_rejects_bare_wildcard_domain() {
        let yaml = r#"
domains:
  - name: "*"
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("wildcard"), "got: {err}");
    }

    // --- proxy_pass authority -----------------------------------------------

    #[test]
    fn config_from_str_rejects_proxy_pass_with_userinfo() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://user:pass@127.0.0.1:8080"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("userinfo"), "got: {err}");
        assert!(err.contains("locations[0]"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_proxy_pass_with_non_numeric_port() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:http"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("is not a number"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_proxy_pass_with_out_of_range_port() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:65536"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("out of range"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_proxy_pass_with_empty_port() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("missing port"), "got: {err}");
    }

    #[test]
    fn config_from_str_accepts_portless_and_ipv6_authorities() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://backend.local"
      - path: /v6
        proxy_pass: "https://[2001:db8::1]:8443"
"#;
        let cfg = Config::from_str(yaml).expect("portless and bracketed authorities are valid");
        assert_eq!(cfg.domains[0].locations.len(), 2);
    }

    // --- service: reserve_default needs a name ------------------------------

    #[test]
    fn config_from_str_rejects_reserve_default_without_name() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"

service:
  reserve_default: true
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("reserve_default"), "got: {err}");
        assert!(err.contains("requires a `name`"), "got: {err}");
    }

    // --- every problem at once ----------------------------------------------

    /// One run reports every problem instead of stopping at the first: the
    /// point of `--validate` is to fix a config in one pass, not one restart
    /// per mistake.
    #[test]
    fn config_from_str_reports_every_problem_at_once() {
        let yaml = r#"
domains:
  - name: "bad:443"
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
  - name: second.local
    locations:
      - path: api
        proxy_pass: "http://127.0.0.1:8080"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("domains[0]"), "got: {err}");
        assert!(err.contains("domains[1]"), "got: {err}");
        assert!(err.contains("must not include a port"), "got: {err}");
        assert!(err.contains("must start with '/'"), "got: {err}");
        assert_eq!(err.matches("config.yaml: ").count(), 2, "got: {err}");
    }

    // --- --dump-config -------------------------------------------------------

    #[test]
    fn dump_config_round_trips_into_an_equal_config() {
        let yaml = r#"
domains:
  - name: "App.Example.COM."
    forward_host: true
    forward_port: true
    cert_path: /certs/app/fullchain.pem
    key_path: /certs/app/privkey.pem
    locations:
      - path: /api/
        proxy_pass: "https://10.0.0.5:8443/"
      - path: /admin
        return: 403
      - path: /
        return: { status: 301, location: "https://elsewhere/" }
default:
  locations:
    - proxy_pass: "http://127.0.0.1:9999"
service:
  name: Service.Local
  reserve_default: true
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let dumped = dump_effective_config(&cfg).unwrap();
        let reparsed = Config::from_str(&dumped).expect("a dump is valid config");
        assert_eq!(
            effective_config(&reparsed).unwrap(),
            effective_config(&cfg).unwrap(),
        );
    }

    #[test]
    fn dump_config_shows_resolved_actions_and_effective_order() {
        let yaml = r#"
domains:
  - name: z.example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
  - name: a.example.local
    locations:
      - path: /
        proxy_pass: "https://10.0.0.5:8443/"
      - path: /admin
        return: 403
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let dumped = dump_effective_config(&cfg).unwrap();
        // Domains sorted by name, so two dumps diff by config change only.
        assert!(
            dumped.find("a.example.local").unwrap() < dumped.find("z.example.local").unwrap(),
            "domains not sorted: {dumped}"
        );
        // Locations longest path first: the order the proxy matches in.
        let admin = dumped
            .lines()
            .position(|l| l.trim_start().starts_with("- path: /admin"))
            .expect("admin location in dump");
        let root = dumped
            .lines()
            .position(|l| l.trim() == "- path: /")
            .expect("root location in dump");
        assert!(admin < root, "locations not longest-first: {dumped}");
        // The action, not the typed string: the trailing `/` of the configured
        // `proxy_pass` was resolved away, so only the authority it became is
        // left in the dump.
        assert!(!dumped.contains("8443/"), "unresolved proxy_pass: {dumped}");
        assert!(dumped.contains(":8443"), "missing authority: {dumped}");
        // Defaults filled in.
        assert!(dumped.contains("forward_host: false"), "got: {dumped}");
        assert!(dumped.contains("return: 403"), "got: {dumped}");
    }

    // --- --validate report ---------------------------------------------------

    /// The report describes the config even when every certificate is missing:
    /// a missing certs dir must never hide a config problem, and the cert
    /// failures are collected beside the config facts rather than instead of
    /// them.
    #[test]
    fn validate_report_names_domains_actions_and_cert_failures() {
        let yaml = r#"
domains:
  - name: app.example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
      - path: /admin
        return: 403
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let mut out = Vec::new();
        let errors = render_validation(
            &mut out,
            &cfg,
            Path::new("config.yaml"),
            Path::new("/nonexistent/certs"),
        );
        let out = String::from_utf8(out).expect("report is UTF-8");
        assert!(out.contains("config OK: config.yaml"), "got: {out}");
        assert!(out.contains("domains: 1, locations: 2"), "got: {out}");
        assert!(out.contains("app.example.local"), "got: {out}");
        assert!(
            out.contains("cert: /nonexistent/certs/app.example.local/fullchain.pem"),
            "got: {out}"
        );
        assert!(out.contains("proxy http://127.0.0.1:8080"), "got: {out}");
        assert!(out.contains("return 403"), "got: {out}");
        assert!(out.contains("FAILED"), "got: {out}");
        assert!(!errors.is_empty(), "missing certs must be an error");
    }
    // --- access control: trusted_proxies + per-location directives ----------

    /// Write a users file for a `basic_auth` test and return its path.
    fn users_file(tag: &str, contents: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("cauterp-main-test-{}-{tag}", std::process::id()));
        std::fs::write(&path, contents).expect("write users file");
        path
    }

    fn basic_authorization(user: &str, secret: &str) -> rama::http::HeaderValue {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{secret}"));
        rama::http::HeaderValue::from_str(&format!("Basic {encoded}")).unwrap()
    }

    #[test]
    fn config_from_str_parses_trusted_proxies() {
        let yaml = r#"
trusted_proxies: ["127.0.0.1/32", "::1/128", "10.0.0.0/8"]
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert_eq!(cfg.trusted_proxies.len(), 3);
        let trusted = access::TrustedProxies::new(cfg.trusted_proxies.clone());
        assert!(trusted.contains("127.0.0.1".parse().unwrap()));
        assert!(trusted.contains("::1".parse().unwrap()));
        assert!(trusted.contains("10.9.9.9".parse().unwrap()));
        assert!(!trusted.contains("192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn config_from_str_trusted_proxies_default_to_empty() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert!(cfg.trusted_proxies.is_empty());
    }

    #[test]
    fn config_from_str_rejects_a_bad_trusted_proxy_cidr() {
        let yaml = r#"
trusted_proxies: ["127.0.0.1/32", "10.0.0.0/99"]
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("longer than a 32-bit address"), "got: {err}");

        let yaml = r#"
trusted_proxies: ["not-a-cidr"]
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("is not a CIDR range"), "got: {err}");
    }

    #[test]
    fn config_enables_no_limit_unless_one_is_configured() {
        let cfg = Config::from_str(
            r#"
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
"#,
        )
        .expect("minimal config");
        assert!(cfg.limits.is_none(), "no `limits` section means no caps");
        assert!(
            cfg.domains[0].locations[0].limit_req.is_none(),
            "no `limit_req` on the location means no rate limit"
        );
        let route = build_route_config(
            &cfg.domains[0].locations,
            &cfg.domains[0].error_page,
            cfg.domains[0].forward_host,
            cfg.domains[0].forward_port,
            &cfg.domains[0].name,
        )
        .expect("route config");
        assert!(
            route.locations[0].limit.is_none(),
            "a resolved location carries no limit unless configured"
        );
    }

    #[test]
    fn config_from_str_parses_every_location_access_directive() {
        let users = users_file("every-directive", "admin:{plain}s3cret\n");
        let yaml = format!(
            r#"
domains:
  - name: app.example.com
    locations:
      - path: /admin
        proxy_pass: "http://127.0.0.1:9000"
        allow: ["10.0.0.0/8", "192.168.1.0/24"]
        deny: ["all"]
        basic_auth:
          realm: "admin"
          users_file: {users:?}
        max_body_bytes: 1048576
        add_header:
          X-Frame-Options: DENY
"#,
            users = users.display().to_string(),
        );
        let cfg = Config::from_str(&yaml).unwrap();
        let loc = &cfg.domains[0].locations[0];
        assert_eq!(loc.max_body_bytes, Some(1_048_576));
        assert!(loc.basic_auth.is_some());
        assert_eq!(loc.basic_auth.as_ref().unwrap().realm, "admin");
        assert_eq!(
            loc.add_header
                .as_ref()
                .unwrap()
                .get("X-Frame-Options")
                .map(String::as_str),
            Some("DENY")
        );

        let rc = build_route_config(
            &cfg.domains[0].locations,
            &cfg.domains[0].error_page,
            cfg.domains[0].forward_host,
            cfg.domains[0].forward_port,
            &cfg.domains[0].name,
        )
        .expect("route config");
        let access = rc.locations[0].access.as_ref().expect("access control");

        // The matching LAN source passes the IP rules, the credentials are
        // required, and the header is applied to the response.
        let mut headers = rama::http::HeaderMap::new();
        headers.insert(
            rama::http::header::AUTHORIZATION,
            basic_authorization("admin", "s3cret"),
        );
        assert_eq!(
            access.evaluate(&headers, Some("10.1.2.3".parse().unwrap())),
            Ok(())
        );
        let empty = rama::http::HeaderMap::new();
        assert_eq!(
            access.evaluate(&empty, Some("10.1.2.3".parse().unwrap())),
            Err(access::Denial::Unauthorized)
        );
        assert_eq!(
            access.evaluate(&headers, Some("8.8.8.8".parse().unwrap())),
            Err(access::Denial::Forbidden)
        );
        let resp = access.denial_response(access::Denial::Forbidden);
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        let _ = std::fs::remove_file(&users);
    }

    #[test]
    fn config_from_str_rejects_a_bad_allow_cidr() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: /admin
        proxy_pass: "http://127.0.0.1:9000"
        allow: ["10.0.0.0/8", "nonsense"]
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("is not a CIDR range"), "got: {err}");
    }

    #[test]
    fn config_from_str_rejects_an_unreadable_users_file() {
        let yaml = r#"
domains:
  - name: example.local
    locations:
      - path: /admin
        proxy_pass: "http://127.0.0.1:9000"
        basic_auth:
          realm: "admin"
          users_file: "/nonexistent/cauterp/users"
"#;
        let err = Config::from_str(yaml).unwrap_err().to_string();
        assert!(err.contains("users_file"), "got: {err}");
        assert!(err.contains("/nonexistent/cauterp/users"), "got: {err}");
    }

    /// SIGHUP re-runs `Config::from_str`, which re-reads the users file: a
    /// changed file is picked up without a restart, because nothing is cached
    /// between loads.
    #[test]
    fn config_from_str_rereads_the_users_file_on_every_load() {
        let users = users_file("reread", "alice:{plain}one\n");
        let yaml = format!(
            r#"
domains:
  - name: example.local
    locations:
      - path: /admin
        proxy_pass: "http://127.0.0.1:9000"
        basic_auth:
          realm: "admin"
          users_file: {users:?}
"#,
            users = users.display().to_string(),
        );

        let first = Config::from_str(&yaml).unwrap();
        let first = build_route_config(
            &first.domains[0].locations,
            &first.domains[0].error_page,
            false,
            false,
            &first.domains[0].name,
        )
        .unwrap();
        let first_access = first.locations[0].access.as_ref().unwrap();
        let mut headers = rama::http::HeaderMap::new();
        headers.insert(
            rama::http::header::AUTHORIZATION,
            basic_authorization("alice", "one"),
        );
        assert_eq!(first_access.evaluate(&headers, None), Ok(()));

        std::fs::write(&users, "bob:{plain}two\n").unwrap();
        let second = Config::from_str(&yaml).unwrap();
        let second = build_route_config(
            &second.domains[0].locations,
            &second.domains[0].error_page,
            false,
            false,
            &second.domains[0].name,
        )
        .unwrap();
        let second_access = second.locations[0].access.as_ref().unwrap();
        assert_eq!(
            second_access.evaluate(&headers, None),
            Err(access::Denial::Unauthorized),
            "the old user is gone after the reload"
        );
        let mut bob = rama::http::HeaderMap::new();
        bob.insert(
            rama::http::header::AUTHORIZATION,
            basic_authorization("bob", "two"),
        );
        assert_eq!(second_access.evaluate(&bob, None), Ok(()));
        let _ = std::fs::remove_file(&users);
    }
}
