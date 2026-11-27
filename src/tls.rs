//! SNI-driven certificate selection and per-domain TLS policy, fail-closed.
//!
//! On the rustls backend, per-ClientHello certificate selection is done by
//! implementing [`DynamicConfigProvider`]: for each incoming handshake rama
//! hands us the parsed `rustls::server::ClientHello` and asks for an
//! `Arc<rustls::ServerConfig>`.
//!
//! We keep one pre-built `rustls::ServerConfig` per configured domain in an
//! [`ArcSwap`]-backed map keyed by the domain name exactly as `config.yaml`
//! spells it: an exact hostname, the reserved `service` domain, or a
//! `*.suffix` wildcard pattern. Each config carries that domain's own TLS
//! policy — minimum protocol version, ALPN list, and whether a client
//! certificate is requested or required — together with its certificate chain
//! and key. [`DynamicConfigProvider::get_config`] loads the *current* snapshot
//! on every handshake, resolves the SNI, and returns the matching config.
//!
//! ## Wildcard patterns
//!
//! A pattern is `*.` followed by a suffix of at least two labels (enforced by
//! `crate::validate_domain_pattern`). `*` matches exactly one label:
//! `*.example.com` serves `a.example.com`, but never `example.com` itself and
//! never `a.b.example.com`. An exact configured name always beats a wildcard,
//! and between wildcards the longest suffix wins — see [`matched_pattern`].
//!
//! The HTTP routing table resolves with the same precedence
//! (`crate::lookup_domain`), so a request cannot terminate TLS on a wildcard
//! certificate and then fail its own routing lookup (444) for lack of an exact
//! entry. SNI/Host *equality* in `proxy.rs` is still compared on the exact
//! request values — never on the pattern — so the anti-smuggling check is
//! unaffected.
//!
//! ## Fail-closed (the default)
//!
//!   1. No SNI in the ClientHello → return `Err`. The handshake aborts before
//!      any certificate is sent. The scanner gets nothing usable.
//!   2. SNI present but no matching certificate (exact or wildcard) → return
//!      `Err`. Same outcome: no cert, no fallback, no default.
//!   3. `client_auth: require` and the client presents no certificate → rustls
//!      aborts the handshake. No HTTP request is ever read.
//!
//! By default there is deliberately *no* default/fallback certificate. A bot
//! that connects to our IP on :443 without SNI, or with an SNI we don't serve,
//! must never receive a certificate or a domain name from us.
//!
//! A `default` section in `config.yaml` **opt-in** relaxes this: when a
//! default certificate is configured, connections whose SNI is absent or
//! unmatched are served that default certificate (and then routed to the
//! default backend by the proxy layer) instead of failing closed. See
//! [`CertStore`] and `crate::DefaultConfig`. Without a `default` section,
//! behaviour is exactly the fail-closed default described above.
//!
//! ## Load-time verification
//!
//! Every PEM is checked at load: the private key must match the leaf
//! certificate's SubjectPublicKeyInfo (compared byte-for-byte), and the leaf's
//! `subjectAltName` DNS entries must cover the configured name — or contain the
//! configured wildcard pattern itself. Either mismatch is a hard error, in
//! `--validate`, at startup, and on the SIGHUP reload alike. Without the check
//! a mismatched pair would load fine and then abort every handshake at
//! runtime, which looks like "the domain is down" rather than "the config is
//! wrong".
//!
//! ## Hot-reload (SIGHUP)
//!
//! Because the configs map lives behind [`ArcSwap`], replacing it is a single
//! atomic store. The SIGHUP handler in `main.rs` re-reads `config.yaml`,
//! rebuilds the backend routing table + domain-name set, calls
//! [`build_cert_maps`] to rebuild the cert maps, and swaps all three via
//! `ArcSwap::store`. Every *new* handshake/request immediately sees the
//! updated config and certs, while in-flight connections keep their existing
//! snapshot — zero downtime, no restart. This is the nginx-equivalent:
//! `systemctl reload cauterp` re-reads the full config. Certificates, TLS
//! options and wildcard patterns are all part of that snapshot, so they reload
//! together; a failure anywhere swaps nothing.
//!
//! What CANNOT be reloaded (requires restart): listen addresses, log dir,
//! certs dir, proxy-protocol mode, log format — these are CLI args bound at
//! startup.
//!
//! Note: rama's rustls backend resolves certs via [`DynamicConfigProvider`]
//! (which returns a full `rustls::ServerConfig`), not via the
//! `DynamicCertIssuer`/`ServerCertIssuerData` path used by the BoringSSL
//! backend. We follow the rustls-native path rather than fighting the API.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use serde::Deserialize;

use rama::error::{BoxError, ErrorContext};
use rama::tls::rustls::dep::rustls;
use rama::tls::rustls::dep::rustls::crypto::KeyProvider;
use rama::tls::rustls::dep::rustls::pki_types::PrivateKeyDer;
use rama::tls::rustls::dep::rustls::pki_types::pem::PemObject;
use rama::tls::rustls::dep::rustls::server::danger::ClientCertVerifier;
use rama::tls::rustls::server::{DynamicConfigProvider, RustlsServerConfigExt};
use rama::tls::server::TlsServerConfig;

use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

use crate::DomainConfig;

/// Warn when a certificate is within this many days of expiry.
const CERT_WARN_DAYS: i64 = 30;

/// The per-domain cert configs map and their loaded expiry timestamps, built
/// together by [`build_cert_maps`] and stored in the `ArcSwap` fields of
/// [`CertStore`]. Keys are canonical (lowercase) configured names, exact or
/// `*.suffix` wildcard patterns.
type CertMaps = (
    HashMap<String, Arc<rustls::ServerConfig>>,
    HashMap<String, ASN1Time>,
);

/// A loaded `default` catch-all certificate: the optional `rustls` server
/// config, plus (when present) its resolved disk path and loaded not-after
/// timestamp for the expiry monitor.
type DefaultCertBundle = (
    Option<Arc<rustls::ServerConfig>>,
    Option<(PathBuf, ASN1Time)>,
);

// ---------------------------------------------------------------------------
// Per-domain TLS policy (`tls:` block)
// ---------------------------------------------------------------------------

/// The optional `tls` block of a `domains` entry: the TLS policy this domain
/// terminates with. Absent (or empty) means the process defaults — TLS 1.2
/// minimum, ALPN `h2` then `http/1.1`, no client-certificate authentication —
/// which is exactly what every domain got before this block existed.
///
/// ```yaml
/// domains:
///   - name: "*.example.com"
///     tls:
///       min_version: "1.2"          # "1.2" (default) | "1.3"
///       alpn: ["h2", "http/1.1"]    # default; only these two are supported
///       client_auth: require        # none (default) | request | require
///       client_ca: /etc/cauterp/client-ca.pem
/// ```
///
/// The values are validated by [`validate_domain_tls`] at config load (so a
/// typo fails `--validate`), and resolved into [`TlsOptions`] when the
/// certificate is loaded. Whether the CA *file* parses is a cert-load error,
/// not a config-parse error, because `--validate` and the SIGHUP reload both
/// load the certificates anyway and a config-only check could not see the
/// file.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DomainTlsConfig {
    /// Minimum accepted protocol version: `"1.2"` (default) or `"1.3"`.
    #[serde(default)]
    pub min_version: Option<String>,
    /// ALPN protocols to advertise, in preference order. Default
    /// `["h2", "http/1.1"]`; the only supported values are `h2` and
    /// `http/1.1` (the proxy cannot serve `h3`, and there is no QUIC listener).
    #[serde(default)]
    pub alpn: Option<Vec<String>>,
    /// Client-certificate policy: `none` (default), `request` (ask, but let a
    /// client without a certificate through — for optional mTLS), or
    /// `require` (abort the handshake when no valid client certificate is
    /// presented).
    #[serde(default)]
    pub client_auth: Option<ClientAuthMode>,
    /// PEM file holding the client-certificate root(s) the presented chain
    /// must verify against. Required whenever `client_auth` is not `none`;
    /// rejected when it is `none` (a CA with no verifier is a typo, and
    /// silently ignoring it would leave a domain that looks mTLS-protected
    /// and is not).
    #[serde(default)]
    pub client_ca: Option<String>,
}

/// Client-certificate policy for a domain. Lowercase in YAML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientAuthMode {
    /// No client certificate is requested (the default).
    None,
    /// Request a certificate, verify it if presented, but also accept clients
    /// that present none.
    Request,
    /// Require a certificate that verifies against `client_ca`; a client that
    /// presents none gets a handshake abort and no HTTP response.
    Require,
}

impl ClientAuthMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Request => "request",
            Self::Require => "require",
        }
    }
}

/// Minimum accepted TLS protocol version for a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MinTlsVersion {
    Tls12,
    Tls13,
}

/// A domain's TLS policy after resolution: owned, validated, and ready to be
/// applied to a `rustls::ServerConfig`. Built by [`TlsOptions::resolve`] from
/// the raw [`DomainTlsConfig`], or [`Default`] for the reserved `service`
#[derive(Debug, Clone, PartialEq, Eq)]
/// domain and the `default` catch-all (which have no `tls` block).
struct TlsOptions {
    min_version: MinTlsVersion,
    /// Wire values (`b"h2"`, `b"http/1.1"`), in preference order.
    alpn: Vec<Vec<u8>>,
    client_auth: ClientAuthMode,
    /// Resolved path of the client CA PEM; `Some` exactly when `client_auth`
    /// is not [`ClientAuthMode::None`].
    client_ca: Option<PathBuf>,
}

impl Default for TlsOptions {
    fn default() -> Self {
        Self {
            min_version: MinTlsVersion::Tls12,
            alpn: default_alpn(),
            client_auth: ClientAuthMode::None,
            client_ca: None,
        }
    }
}

impl TlsOptions {
    /// Resolve and validate the raw `tls` block of `owner` (a domain name, for
    /// error messages). `None` yields the process defaults. Every unsupported
    /// value is an error here rather than a silent fallback: a typo in
    /// `min_version` must not quietly leave a domain at the weaker version.
    fn resolve(raw: Option<&DomainTlsConfig>, owner: &str) -> Result<Self, BoxError> {
        let Some(raw) = raw else {
            return Ok(Self::default());
        };

        let min_version = match raw.min_version.as_deref() {
            None | Some("1.2") => MinTlsVersion::Tls12,
            Some("1.3") => MinTlsVersion::Tls13,
            Some(other) => {
                return Err(format!(
                    "unsupported tls.min_version {other:?} for {owner}: \
                     expected \"1.2\" or \"1.3\""
                )
                .into());
            }
        };

        let alpn = match &raw.alpn {
            None => default_alpn(),
            Some(protocols) => {
                if protocols.is_empty() {
                    return Err(format!(
                        "tls.alpn for {owner} is empty: list at least one of \
                         \"h2\" or \"http/1.1\""
                    )
                    .into());
                }
                let mut resolved: Vec<Vec<u8>> = Vec::with_capacity(protocols.len());
                for protocol in protocols {
                    let wire = match protocol.as_str() {
                        "h2" => b"h2".to_vec(),
                        "http/1.1" => b"http/1.1".to_vec(),
                        other => {
                            return Err(format!(
                                "unsupported tls.alpn {other:?} for {owner}: \
                                 allowed values are \"h2\" and \"http/1.1\""
                            )
                            .into());
                        }
                    };
                    if resolved.contains(&wire) {
                        return Err(format!(
                            "duplicate tls.alpn {protocol:?} for {owner}: each \
                             protocol may be listed only once"
                        )
                        .into());
                    }
                    resolved.push(wire);
                }
                resolved
            }
        };

        let client_auth = raw.client_auth.unwrap_or(ClientAuthMode::None);
        let client_ca = match (client_auth, raw.client_ca.as_deref()) {
            (ClientAuthMode::None, None) => None,
            (ClientAuthMode::None, Some(_)) => {
                return Err(format!(
                    "tls.client_ca for {owner} requires tls.client_auth: set \
                     `request` or `require`, or remove the CA"
                )
                .into());
            }
            (mode, None) => {
                return Err(format!(
                    "tls.client_auth {} for {owner} requires tls.client_ca: the \
                     client certificate is verified against those roots",
                    mode.as_str()
                )
                .into());
            }
            (_, Some(ca)) => Some(PathBuf::from(ca)),
        };

        Ok(Self {
            min_version,
            alpn,
            client_auth,
            client_ca,
        })
    }
}

/// The default ALPN list: HTTP/2 first, then HTTP/1.1 — matches what a browser
/// expects, and lets the proxy speak h2 to clients while talking h1 to a plain
/// backend.
fn default_alpn() -> Vec<Vec<u8>> {
    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
}

/// Validate a domain's raw `tls` block at config-parse time. Errors name the
/// domain, so `--validate` points at the offending entry. The certificate and
/// CA files themselves are checked when the certificates are loaded.
pub fn validate_domain_tls(raw: Option<&DomainTlsConfig>, owner: &str) -> Result<(), BoxError> {
    TlsOptions::resolve(raw, owner).map(|_| ())
}

// ---------------------------------------------------------------------------
// Wildcard matching
// ---------------------------------------------------------------------------

/// `pattern` matches `name` when `pattern` is `*.` + `suffix` and `name` is
/// exactly one label followed by `.` + `suffix`. Matching is ASCII
/// case-insensitive, and `*` never matches more than one label — the security
/// property that keeps `*.example.com` from serving `a.b.example.com` (or
/// anything above the suffix at all).
///
/// A pattern that is not in `*.` form (an exact name) never matches here;
/// exact lookups are plain map hits.
pub(crate) fn wildcard_matches(pattern: &str, name: &str) -> bool {
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    // Split `name` at the position where the one wildcard label must end.
    let Some(dot) = name.len().checked_sub(suffix.len() + 1) else {
        return false;
    };
    let Some((label, rest)) = name.split_at_checked(dot) else {
        return false;
    };
    !label.is_empty()
        && !label.contains('.')
        && rest.as_bytes().first() == Some(&b'.')
        && rest[1..].eq_ignore_ascii_case(suffix)
}

/// Resolve `name` against a map keyed by configured domain names, with the
/// wildcard precedence used everywhere in cauterp: an exact key wins, otherwise
/// the wildcard pattern with the longest suffix. Returns the *key* (the
/// configured name as written, canonicalized at config load), never the
/// request value, so callers can index the map with it.
///
/// `name` is canonicalized here (ASCII-lowercase, one trailing `.` stripped),
/// so callers may pass the raw SNI or `Host` value.
pub(crate) fn matched_pattern<'a, V>(map: &'a HashMap<String, V>, name: &str) -> Option<&'a str> {
    let name = crate::normalize_domain_name(name);
    if let Some((key, _)) = map.get_key_value(name.as_str()) {
        return Some(key.as_str());
    }
    map.keys()
        .filter(|pattern| wildcard_matches(pattern, &name))
        .max_by_key(|pattern| pattern.len())
        .map(String::as_str)
}

// ---------------------------------------------------------------------------
// Cert store
// ---------------------------------------------------------------------------

/// A directory of pre-built rustls server configs, one per configured domain,
/// addressable by SNI hostname or wildcard pattern. The configs map lives
/// behind [`ArcSwap`] so it can be swapped atomically for zero-downtime cert
/// hot-reload.
pub struct CertStore {
    pub configs: ArcSwap<HashMap<String, Arc<rustls::ServerConfig>>>,
    /// The not-after timestamp of each domain's *loaded* (served) certificate,
    /// captured at load time. The cert-expiry monitor checks these against the
    /// current time and against the cert files on disk (renewal detection).
    /// Also `ArcSwap`-backed so it stays in sync after a hot-reload.
    pub loaded_expiry: ArcSwap<HashMap<String, ASN1Time>>,
    /// Optional `default` catch-all certificate, served for connections whose
    /// SNI is absent or matches no configured domain. `None` (no `default`
    /// section in config) = fail-closed: unknown/missing SNI is rejected. Also
    /// `ArcSwap`-backed so it stays in sync after a hot-reload.
    pub default_config: ArcSwap<Option<Arc<rustls::ServerConfig>>>,
    /// The loaded not-after timestamp of the default certificate plus the
    /// resolved path it was read from, for the cert-expiry monitor. `None`
    /// when no default certificate is configured.
    pub default_expiry: ArcSwap<Option<(PathBuf, ASN1Time)>>,
}

impl CertStore {
    /// Load a certificate + key for every domain in `config`, building a
    /// `rustls::ServerConfig` for each, plus the optional `default`
    /// catch-all certificate.
    ///
    /// If a domain entry specifies explicit `cert_path` / `key_path`, those are
    /// used directly. Otherwise we fall back to the conventional layout:
    /// `<certs_dir>/<domain>/fullchain.pem` and
    /// `<certs_dir>/<domain>/privkey.pem`. A domain listed in config but
    /// missing on disk (or unreadable) is a startup error: we refuse to run
    /// rather than silently failing closed for that domain at handshake time.
    /// The same applies to the default certificate when a `default` section
    /// is configured (it resolves to `<certs_dir>/default/...` by default).
    pub fn load(
        config: &[DomainConfig],
        certs_dir: &Path,
        default: Option<&crate::DefaultConfig>,
        service: Option<&crate::ServiceConfig>,
    ) -> Result<Self, BoxError> {
        // Install aws-lc-rs as the default rustls crypto provider. Idempotent:
        // rama's own acceptor calls this again later and tolerates "already
        // installed". Doing it here lets us use the simple
        // `ServerConfig::builder()` path below.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let (configs, loaded_expiry) = build_cert_maps(config, certs_dir, service)?;
        let (default_config, default_expiry) = build_default_cert_config(default, certs_dir)?;
        Ok(Self {
            configs: ArcSwap::from_pointee(configs),
            loaded_expiry: ArcSwap::from_pointee(loaded_expiry),
            default_config: ArcSwap::from_pointee(default_config),
            default_expiry: ArcSwap::from_pointee(default_expiry),
        })
    }

    /// A snapshot of the not-after timestamps of each domain's loaded (served)
    /// certificate. Used by the cert-expiry monitor to check the *served*
    /// cert's health and to detect on-disk renewals.
    ///
    /// Returns an owned `HashMap` (cloned from the `ArcSwap` snapshot) so the
    /// caller doesn't need to hold a guard across an `await` point.
    pub fn loaded_expiry_snapshot(&self) -> HashMap<String, ASN1Time> {
        self.loaded_expiry.load().as_ref().clone()
    }
}

/// Build the per-domain `ServerConfig` and `loaded_expiry` maps by reading
/// every cert+key from disk. Shared by both the initial [`CertStore::load`]
/// and the SIGHUP [`CertStore::reload`] path.
pub fn build_cert_maps(
    config: &[DomainConfig],
    certs_dir: &Path,
    service: Option<&crate::ServiceConfig>,
) -> Result<CertMaps, BoxError> {
    let mut configs = HashMap::new();
    let mut loaded_expiry = HashMap::new();
    for domain in config {
        // Explicit paths win; otherwise fall back to the certs_dir convention.
        let cert_path = match domain.cert_path.as_deref() {
            Some(p) => Path::new(p).to_path_buf(),
            None => certs_dir.join(&domain.name).join("fullchain.pem"),
        };
        let key_path = match domain.key_path.as_deref() {
            Some(p) => Path::new(p).to_path_buf(),
            None => certs_dir.join(&domain.name).join("privkey.pem"),
        };
        let options = TlsOptions::resolve(domain.tls.as_ref(), &domain.name)?;
        let (cfg, not_after) =
            build_single_cert_config(&cert_path, &key_path, Some(&domain.name), &options)
                .context(format!("load cert for domain {}", domain.name))?;
        configs.insert(domain.name.clone(), Arc::new(cfg));
        loaded_expiry.insert(domain.name.clone(), not_after);
    }
    // The reserved `service` domain is served by the proxy itself (no
    // backend), but still needs a certificate for its hostname. Load it into
    // the same config map keyed by SNI, so TLS termination and the cert-expiry
    // monitor treat it exactly like a domain — the only difference is that the
    // proxy short-circuits requests to it in `serve_inner` rather than
    // forwarding them. Explicit `cert_path`/`key_path` win; otherwise the
    // certs_dir convention is used (keyed by the service domain name). The
    // service domain is an exact name (never a wildcard), so it carries the
    // default TLS policy rather than a `tls` block.
    if let Some(svc) = service
        && let Some(name) = svc.name.as_deref()
    {
        let cert_path = match svc.cert_path.as_deref() {
            Some(p) => Path::new(p).to_path_buf(),
            None => certs_dir.join(name).join("fullchain.pem"),
        };
        let key_path = match svc.key_path.as_deref() {
            Some(p) => Path::new(p).to_path_buf(),
            None => certs_dir.join(name).join("privkey.pem"),
        };
        let (cfg, not_after) =
            build_single_cert_config(&cert_path, &key_path, Some(name), &TlsOptions::default())
                .context(format!("load cert for service domain {name}"))?;
        configs.insert(name.to_string(), Arc::new(cfg));
        loaded_expiry.insert(name.to_string(), not_after);
    }
    Ok((configs, loaded_expiry))
}

/// Build the optional `default` catch-all certificate: a single
/// `rustls::ServerConfig` served for connections whose SNI is absent or
/// matches no configured domain. Returns `(None, None)` when no `default`
/// section is configured (fail-closed remains in effect).
///
/// The certificate files resolve identically to a domain's (explicit
/// `cert_path` / `key_path` win; otherwise `<certs_dir>/default/`), so a
/// missing/unreadable default cert is a startup error just like a domain cert.
///
/// Also returns the default cert's resolved path + loaded not-after, for the
/// cert-expiry monitor. Shared by [`CertStore::load`] and the SIGHUP reload
/// path.
pub fn build_default_cert_config(
    default: Option<&crate::DefaultConfig>,
    certs_dir: &Path,
) -> Result<DefaultCertBundle, BoxError> {
    let Some(default) = default else {
        return Ok((None, None));
    };
    let cert_path = match default.cert_path.as_deref() {
        Some(p) => Path::new(p).to_path_buf(),
        None => certs_dir.join("default").join("fullchain.pem"),
    };
    let key_path = match default.key_path.as_deref() {
        Some(p) => Path::new(p).to_path_buf(),
        None => certs_dir.join("default").join("privkey.pem"),
    };
    // The catch-all has no name of its own to check the certificate against.
    let (cfg, not_after) =
        build_single_cert_config(&cert_path, &key_path, None, &TlsOptions::default())
            .context("load default (catch-all) certificate")?;
    Ok((Some(Arc::new(cfg)), Some((cert_path, not_after))))
}

/// Parse a PEM cert chain + key and build a `rustls::ServerConfig` that serves
/// exactly that identity under `options` (protocol version, ALPN, client
/// authentication).
///
/// Verifies, before building anything, that the key matches the leaf
/// certificate and — when `name` is given — that the leaf actually covers that
/// name (exactly, or as a wildcard pattern in its `subjectAltName`).
///
/// Also returns the leaf (end-entity) certificate's `not-after` timestamp, for
/// the cert-expiry monitor.
fn build_single_cert_config(
    cert_path: &Path,
    key_path: &Path,
    name: Option<&str>,
    options: &TlsOptions,
) -> Result<(rustls::ServerConfig, ASN1Time), BoxError> {
    let cert_bytes =
        std::fs::read(cert_path).context(format!("read cert file {}", cert_path.display()))?;
    let key_bytes =
        std::fs::read(key_path).context(format!("read key file {}", key_path.display()))?;

    let cert_chain: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<Vec<_>, _>>()
        .context("parse PEM certificate chain")?;
    if cert_chain.is_empty() {
        return Err("certificate chain is empty".into());
    }
    let private_key = PrivateKeyDer::from_pem_slice(&key_bytes).context("parse PEM private key")?;

    let (_, leaf) = X509Certificate::from_der(cert_chain[0].as_ref())
        .context("parse leaf certificate (expiry, key and name checks)")?;
    let not_after = leaf.validity().not_after;

    verify_key_matches_cert(&leaf, &private_key, cert_path, key_path)?;
    if let Some(name) = name {
        verify_cert_covers_name(&leaf, name, cert_path)?;
    }

    let verifier = build_client_verifier(options)?;
    // "1.2" keeps rustls' default protocol set (TLS 1.2 + 1.3) rather than
    // naming TLS12 explicitly, so this does not depend on the `tls12` feature
    // being compiled in. "1.3" is unambiguous.
    let builder = match options.min_version {
        MinTlsVersion::Tls12 => rustls::ServerConfig::builder(),
        MinTlsVersion::Tls13 => {
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        }
    };
    let builder = match verifier {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut cfg = builder
        .with_single_cert(cert_chain, private_key)
        .context("build rustls ServerConfig")?;
    cfg.alpn_protocols = options.alpn.clone();
    Ok((cfg, not_after))
}

/// Refuse a private key whose public half is not the certificate's public key.
///
/// The comparison is on the DER SubjectPublicKeyInfo: rustls derives it from
/// the private key (`SigningKey::public_key`), x509-parser returns the raw SPKI
/// bytes of the leaf certificate. Comparing encodings rather than "does
/// rustls accept the pair" is deliberate — it is byte-exact, and it fails at
/// load time with the two file names instead of at every handshake.
fn verify_key_matches_cert(
    leaf: &X509Certificate<'_>,
    key: &PrivateKeyDer<'static>,
    cert_path: &Path,
    key_path: &Path,
) -> Result<(), BoxError> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let signing_key = KeyProvider::load_private_key(provider.key_provider, key.clone_key())
        .context(format!(
            "parse private key {} (certificate {})",
            key_path.display(),
            cert_path.display()
        ))?;
    let Some(key_spki) = signing_key.public_key() else {
        return Err(format!(
            "private key {}: its type has no derivable SubjectPublicKeyInfo, so it \
             cannot be checked against certificate {}",
            key_path.display(),
            cert_path.display()
        )
        .into());
    };
    let key_spki: &[u8] = key_spki.as_ref();
    if key_spki != leaf.public_key().raw {
        return Err(format!(
            "private key {} does not match certificate {}: their SubjectPublicKeyInfo \
             differs, so every handshake for this domain would fail",
            key_path.display(),
            cert_path.display()
        )
        .into());
    }
    Ok(())
}

/// Refuse a certificate that cannot serve the configured name.
///
/// `configured` is an exact hostname or a `*.suffix` pattern. A SAN DNS entry
/// covers it when the entry equals the configured value (so a wildcard rule
/// needs a wildcard certificate, and an exact rule needs that exact name) or,
/// for an exact name, when the entry is a wildcard pattern matching it — which
/// is the ordinary "one wildcard cert, several exact rules" setup.
fn verify_cert_covers_name(
    leaf: &X509Certificate<'_>,
    configured: &str,
    cert_path: &Path,
) -> Result<(), BoxError> {
    let configured = crate::normalize_domain_name(configured);
    let mut dns_names: Vec<String> = Vec::new();
    if let Some(san) = leaf
        .subject_alternative_name()
        .context("parse leaf certificate subjectAltName")?
    {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name {
                dns_names.push(crate::normalize_domain_name(dns));
            }
        }
    }
    let covered = dns_names
        .iter()
        .any(|dns| dns == &configured || wildcard_matches(dns, &configured));
    if !covered {
        return Err(format!(
            "certificate {} does not cover the configured name {configured:?}: its \
             subjectAltName DNS entries are {dns_names:?}",
            cert_path.display()
        )
        .into());
    }
    Ok(())
}

/// Build the client-certificate verifier for `options`, or `None` when the
/// domain does not authenticate clients.
///
/// Root(s) come from `client_ca`. `request` allows clients that present no
/// certificate (rustls still verifies one that is presented); `require` aborts
/// the handshake when none is presented, before any HTTP request is read.
fn build_client_verifier(
    options: &TlsOptions,
) -> Result<Option<Arc<dyn ClientCertVerifier>>, BoxError> {
    if options.client_auth == ClientAuthMode::None {
        return Ok(None);
    }
    let Some(ca_path) = options.client_ca.as_deref() else {
        // Unreachable through `TlsOptions::resolve`, which rejects a
        // client-auth mode without a CA. Kept as an error rather than a panic
        // so a future caller cannot silently degrade to no client auth.
        return Err(format!(
            "client_auth {} without tls.client_ca",
            options.client_auth.as_str()
        )
        .into());
    };

    let ca_bytes =
        std::fs::read(ca_path).context(format!("read client CA file {}", ca_path.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    let mut added = 0usize;
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&ca_bytes) {
        let cert = cert.context(format!("parse client CA file {}", ca_path.display()))?;
        roots
            .add(cert)
            .context(format!("load client CA certificate {}", ca_path.display()))?;
        added += 1;
    }
    if added == 0 {
        return Err(format!(
            "client CA file {} contains no PEM certificates",
            ca_path.display()
        )
        .into());
    }

    let builder = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots));
    let builder = match options.client_auth {
        ClientAuthMode::Request => builder.allow_unauthenticated(),
        ClientAuthMode::Require => builder,
        ClientAuthMode::None => unreachable!("handled above"),
    };
    let verifier = builder
        .build()
        .context("build client-certificate verifier")?;
    Ok(Some(verifier))
}

impl DynamicConfigProvider for CertStore {
    fn get_config(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> impl std::future::Future<Output = Result<Arc<rustls::ServerConfig>, BoxError>> + Send {
        // Resolve eagerly (no I/O) so the returned future borrows nothing.
        //
        // These are connection-level rejects — expected adversarial traffic
        // (scanners probing with no/wrong SNI), not application faults — so they
        // are logged at WARN, not ERROR. ERROR is reserved for states that mean
        // cauterp itself is broken. The per-connection fingerprint INFO line in
        // `fingerprint.rs` still records the SNI/source for these same
        // connections; this WARN line records the *reject decision*.
        let result: Result<Arc<rustls::ServerConfig>, BoxError> = {
            // Load the *current* snapshot of the configs map and the optional
            // `default` catch-all cert. This is what makes SIGHUP hot-reload
            // work: after a reload swaps the `ArcSwap`s, every new handshake
            // reads the fresh maps here, while in-flight connections still hold
            // their old `Arc<ServerConfig>`.
            let configs = self.configs.load();
            let default = self.default_config.load();
            match client_hello.server_name() {
                // Exact name first, then the longest matching wildcard pattern;
                // the resolved key indexes the map. A wildcard hit still serves
                // only this one handshake — the SNI is never rewritten and never
                // compared against a pattern anywhere else.
                Some(sni) => match matched_pattern(&configs, sni)
                    .and_then(|key| configs.get(key))
                    .cloned()
                {
                    Some(cfg) => Ok(cfg),
                    None => match default.as_ref() {
                        Some(cfg) => {
                            tracing::info!(
                                sni = ?sni,
                                "SNI not configured; serving default (catch-all) certificate",
                            );
                            Ok(cfg.clone())
                        }
                        None => {
                            tracing::warn!(sni = ?sni, "reject handshake: unknown SNI");
                            Err(format!("no certificate configured for SNI {sni}").into())
                        }
                    },
                },
                None => match default.as_ref() {
                    Some(cfg) => {
                        tracing::info!(
                            "ClientHello carried no SNI; serving default (catch-all) certificate",
                        );
                        Ok(cfg.clone())
                    }
                    None => {
                        tracing::warn!("reject handshake: ClientHello carried no SNI");
                        Err("ClientHello carried no SNI; failing closed".into())
                    }
                },
            }
        };
        async move { result }
    }
}

/// Build the rama [`TlsServerConfig`] that wires [`CertStore`] in as the
/// per-ClientHello config resolver.
///
/// Takes `Arc<CertStore>` (not `CertStore` by value) so the caller can keep a
/// clone of the same `Arc` for the SIGHUP hot-reload handler — both the
/// acceptor and the handler share the same `ArcSwap`-backed maps.
///
/// Because `dynamic_config` takes over cert resolution entirely, any static ALPN set
/// on the `TlsServerConfig` itself is ignored — ALPN, protocol versions and
/// client authentication are set on each per-domain `rustls::ServerConfig`
/// instead (see [`build_single_cert_config`]).
pub fn build_server_config(store: Arc<CertStore>) -> TlsServerConfig {
    TlsServerConfig::new().with_dynamic_config(store)
}

// ---------------------------------------------------------------------------
// Cert-expiry monitor
// ---------------------------------------------------------------------------

/// Resolve the cert file path for a domain, applying the same explicit-path /
/// `certs_dir/<domain>/fullchain.pem` convention as [`CertStore::load`].
fn resolve_cert_path(domain: &DomainConfig, certs_dir: &Path) -> std::path::PathBuf {
    match domain.cert_path.as_deref() {
        Some(p) => std::path::Path::new(p).to_path_buf(),
        None => certs_dir.join(&domain.name).join("fullchain.pem"),
    }
}

/// Read a cert file and return the leaf (end-entity) certificate's not-after
/// timestamp. Only the cert chain is parsed (not the key), so this is safe to
/// call on a read-only cert file.
fn read_cert_not_after(cert_path: &Path) -> Result<ASN1Time, BoxError> {
    let cert_bytes =
        std::fs::read(cert_path).context(format!("read cert file {}", cert_path.display()))?;
    let cert_chain: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<Vec<_>, _>>()
        .context("parse PEM certificate chain")?;
    if cert_chain.is_empty() {
        return Err("certificate chain is empty".into());
    }
    let (_, leaf) =
        X509Certificate::from_der(cert_chain[0].as_ref()).context("parse leaf certificate")?;
    Ok(leaf.validity().not_after)
}

/// Check every domain's certificate expiry and log the result.
///
/// Two things are checked per domain:
///
/// 1. **Served cert health** — the `loaded_expiry` map holds the not-after of
///    the certificate currently loaded into the rustls `ServerConfig` (what
///    clients actually see). This is checked against the current time:
///    - ERROR if already expired (clients are rejecting it right now),
///    - WARN if within [`CERT_WARN_DAYS`] of expiry,
///    - INFO (only when `log_healthy`) if healthy.
///
///    Checking the *loaded* cert — not the disk cert — is what catches the
///    "operator renewed the cert on disk but forgot to reload cauterp" case:
///    the disk cert is fresh but the served cert is still the old one, and this
///    check will keep WARNing until a reload (or restart) picks up the new cert.
///
/// 2. **Renewal detection** — the cert file on disk is re-read and its not-after
///    compared with the loaded one. If they differ, a cert renewal happened on
///    disk but cauterp is still serving the old cert → WARN "reload or restart
///    required".
///
/// `log_healthy` should be `true` at startup (so the operator sees the initial
/// state of every cert) and `false` for periodic checks (to avoid a healthy-cert
/// INFO line every interval).
pub fn check_cert_expiry(
    domains: &[DomainConfig],
    certs_dir: &Path,
    loaded_expiry: &HashMap<String, ASN1Time>,
    log_healthy: bool,
) {
    let now = ASN1Time::now();
    for domain in domains {
        let cert_path = resolve_cert_path(domain, certs_dir);

        // 1. Served-cert health (the cert actually being served to clients).
        if let Some(&loaded) = loaded_expiry.get(&domain.name) {
            if loaded <= now {
                tracing::error!(
                    domain = %domain.name,
                    expires = %loaded,
                    "served certificate is EXPIRED; clients will reject it",
                );
            } else {
                // loaded > now, so the subtraction yields a positive duration.
                let days = (loaded - now).map(|d| d.whole_days()).unwrap_or(0);
                if days < CERT_WARN_DAYS {
                    tracing::warn!(
                        domain = %domain.name,
                        days,
                        expires = %loaded,
                        "served certificate expires soon",
                    );
                } else if log_healthy {
                    tracing::info!(
                        domain = %domain.name,
                        days,
                        expires = %loaded,
                        "certificate is valid",
                    );
                }
            }
        }

        // 2. Renewal detection (disk cert vs loaded cert). At startup this is a
        // no-op (disk == loaded); in periodic checks it catches renewals.
        match read_cert_not_after(&cert_path) {
            Ok(disk) => {
                if let Some(&loaded) = loaded_expiry.get(&domain.name)
                    && loaded.timestamp() != disk.timestamp()
                {
                    tracing::warn!(
                        domain = %domain.name,
                        disk_expires = %disk,
                        loaded_expires = %loaded,
                        "certificate renewed on disk; reload or restart required to serve the new cert",
                    );
                }
            }
            Err(e) => {
                // The cert was loadable at startup (or we wouldn't be running),
                // so a read failure here is transient or the file was moved.
                // WARN (not ERROR) — the served cert is still working; only
                // the monitor's renewal detection is degraded.
                tracing::warn!(
                    domain = %domain.name,
                    error = %e,
                    "cert expiry monitor: cannot re-read cert file",
                );
            }
        }
    }
}

/// Check the `default` catch-all certificate's expiry, mirroring the
/// per-domain served-cert health + renewal-detection checks in
/// [`check_cert_expiry`], but for the single default cert with an explicit
/// path (the default cert isn't keyed by a domain name).
///
/// `loaded` is the not-after of the cert currently served (captured at
/// load/reload time); `cert_path` is where it was read from, so renewal
/// detection can re-read the disk cert. `log_healthy` should be `true` at
/// startup and `false` for periodic checks (same convention as
/// [`check_cert_expiry`]).
pub fn check_default_cert_expiry(cert_path: &Path, loaded: &ASN1Time, log_healthy: bool) {
    let now = ASN1Time::now();

    // 1. Served-cert health.
    if *loaded <= now {
        tracing::error!(
            cert = %cert_path.display(),
            expires = %loaded,
            "default certificate is EXPIRED; clients will reject it",
        );
    } else {
        let days = (*loaded - now).map(|d| d.whole_days()).unwrap_or(0);
        if days < CERT_WARN_DAYS {
            tracing::warn!(
                cert = %cert_path.display(),
                days,
                expires = %loaded,
                "default certificate expires soon",
            );
        } else if log_healthy {
            tracing::info!(
                cert = %cert_path.display(),
                days,
                expires = %loaded,
                "default certificate is valid",
            );
        }
    }

    // 2. Renewal detection (disk cert vs loaded cert).
    match read_cert_not_after(cert_path) {
        Ok(disk) => {
            if loaded.timestamp() != disk.timestamp() {
                tracing::warn!(
                    cert = %cert_path.display(),
                    disk_expires = %disk,
                    loaded_expires = %loaded,
                    "default certificate renewed on disk; reload or restart required to serve the new cert",
                );
            }
        }
        Err(e) => {
            tracing::warn!(
                cert = %cert_path.display(),
                error = %e,
                "cert expiry monitor: cannot re-read default cert file",
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// The body of a `tls:` block (the mappings only, not the `tls:` key), so
    /// `serde_norway` deserializes it as a [`DomainTlsConfig`].
    fn tls_block(
        min_version: Option<&str>,
        alpn: Option<&str>,
        auth: Option<&str>,
        ca: Option<&str>,
    ) -> String {
        let mut block = String::new();
        if let Some(v) = min_version {
            block.push_str(&format!("min_version: \"{v}\"\n"));
        }
        if let Some(a) = alpn {
            block.push_str(&format!("alpn: [{a}]\n"));
        }
        if let Some(a) = auth {
            block.push_str(&format!("client_auth: {a}\n"));
        }
        if let Some(c) = ca {
            block.push_str(&format!("client_ca: \"{c}\"\n"));
        }
        block
    }

    fn raw_tls(yaml_block: &str) -> DomainTlsConfig {
        serde_norway::from_str::<DomainTlsConfig>(yaml_block).expect("tls block must parse")
    }

    // --- wildcard_matches ---------------------------------------------------

    #[test]
    fn wildcard_matches_one_label_only() {
        assert!(wildcard_matches("*.example.com", "a.example.com"));
        // Deeper nesting is a different name, not the wildcard's.
        assert!(!wildcard_matches("*.example.com", "a.b.example.com"));
        // The bare suffix is not covered by its own wildcard.
        assert!(!wildcard_matches("*.example.com", "example.com"));
        assert!(!wildcard_matches("*.example.com", ".example.com"));
        // Not a suffix match: the wildcard does not glue onto a partial label.
        assert!(!wildcard_matches("*.example.com", "aexample.com"));
        assert!(!wildcard_matches("*.example.com", ""));
    }

    #[test]
    fn wildcard_matches_is_case_insensitive() {
        assert!(wildcard_matches("*.example.com", "A.Example.COM"));
        assert!(wildcard_matches("*.EXAMPLE.com", "a.example.com"));
        assert!(!wildcard_matches("*.example.com", "A.B.EXAMPLE.COM"));
    }

    #[test]
    fn wildcard_matches_rejects_non_wildcard_patterns() {
        // Exact names are resolved by plain map hits, never by this function.
        assert!(!wildcard_matches("example.com", "example.com"));
        assert!(!wildcard_matches("example.com", "a.example.com"));
        // A bare `*` or a middle wildcard is not a pattern shape we accept.
        assert!(!wildcard_matches("*example.com", "aexample.com"));
        assert!(!wildcard_matches("a.*.com", "a.b.com"));
    }

    // --- matched_pattern ----------------------------------------------------

    fn map_of(keys: &[&str]) -> HashMap<String, ()> {
        keys.iter().map(|k| (k.to_string(), ())).collect()
    }

    #[test]
    fn matched_pattern_prefers_exact_over_wildcard() {
        let map = map_of(&["*.example.com", "app.example.com"]);
        assert_eq!(
            matched_pattern(&map, "app.example.com"),
            Some("app.example.com")
        );
        assert_eq!(
            matched_pattern(&map, "other.example.com"),
            Some("*.example.com")
        );
    }

    #[test]
    fn matched_pattern_picks_longest_wildcard_suffix() {
        let map = map_of(&["*.example.com", "*.eu.example.com"]);
        assert_eq!(
            matched_pattern(&map, "a.eu.example.com"),
            Some("*.eu.example.com")
        );
        assert_eq!(
            matched_pattern(&map, "a.us.example.com"),
            None,
            "a wildcard covers one label, so a deeper name is a different host"
        );
    }

    #[test]
    fn matched_pattern_normalizes_request_name() {
        let map = map_of(&["*.example.com", "app.example.com"]);
        assert_eq!(
            matched_pattern(&map, "App.Example.COM."),
            Some("app.example.com")
        );
        assert_eq!(
            matched_pattern(&map, "B.EXAMPLE.com"),
            Some("*.example.com")
        );
    }

    #[test]
    fn matched_pattern_none_when_nothing_matches() {
        let map = map_of(&["*.example.com", "app.other.com"]);
        assert_eq!(matched_pattern(&map, "b.example.com.evil"), None);
        assert_eq!(matched_pattern(&map, "example.com"), None);
        assert_eq!(matched_pattern(&map, "a.b.example.com"), None);
    }

    // --- TlsOptions::resolve / validate_domain_tls --------------------------

    #[test]
    fn tls_options_default_when_block_absent() {
        let options = TlsOptions::resolve(None, "example.com").unwrap();
        assert!(matches!(options.min_version, MinTlsVersion::Tls12));
        assert_eq!(options.alpn, default_alpn());
        assert_eq!(options.client_auth, ClientAuthMode::None);
        assert!(options.client_ca.is_none());
    }

    #[test]
    fn tls_options_accept_min_version_13_and_custom_alpn() {
        let raw = raw_tls(&tls_block(
            Some("1.3"),
            Some("\"http/1.1\", \"h2\""),
            None,
            None,
        ));
        let options = TlsOptions::resolve(Some(&raw), "example.com").unwrap();
        assert!(matches!(options.min_version, MinTlsVersion::Tls13));
        assert_eq!(options.alpn, vec![b"http/1.1".to_vec(), b"h2".to_vec()]);
    }

    #[test]
    fn tls_options_reject_unknown_min_version() {
        let raw = raw_tls(&tls_block(Some("1.1"), None, None, None));
        let err = TlsOptions::resolve(Some(&raw), "example.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("min_version"), "got: {err}");
        assert!(err.contains("example.com"), "got: {err}");
    }

    #[test]
    fn tls_options_reject_unknown_alpn() {
        let raw = raw_tls(&tls_block(None, Some("\"h3\""), None, None));
        let err = TlsOptions::resolve(Some(&raw), "example.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("alpn"), "got: {err}");
        assert!(err.contains("h3"), "got: {err}");
    }

    #[test]
    fn tls_options_reject_empty_and_duplicate_alpn() {
        let empty = raw_tls(&tls_block(None, Some(""), None, None));
        assert!(TlsOptions::resolve(Some(&empty), "example.com").is_err());

        let dup = raw_tls(&tls_block(None, Some("\"h2\", \"h2\""), None, None));
        let err = TlsOptions::resolve(Some(&dup), "example.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate"), "got: {err}");
    }

    #[test]
    fn tls_options_require_ca_for_client_auth() {
        let raw = raw_tls(&tls_block(None, None, Some("require"), None));
        let err = TlsOptions::resolve(Some(&raw), "example.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("client_ca"), "got: {err}");
    }

    #[test]
    fn tls_options_reject_ca_without_client_auth() {
        let raw = raw_tls(&tls_block(None, None, None, Some("/etc/ca.pem")));
        let err = TlsOptions::resolve(Some(&raw), "example.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("client_auth"), "got: {err}");
    }

    #[test]
    fn tls_options_accept_client_auth_with_ca() {
        let raw = raw_tls(&tls_block(None, None, Some("request"), Some("/etc/ca.pem")));
        let options = TlsOptions::resolve(Some(&raw), "example.com").unwrap();
        assert_eq!(options.client_auth, ClientAuthMode::Request);
        assert_eq!(options.client_ca.as_deref(), Some(Path::new("/etc/ca.pem")));
    }

    // --- certificate loading (openssl-generated material) -------------------

    /// Skip return value for the certificate tests: they need `openssl` to
    /// mint throwaway key pairs. Returns `true` when the tool is usable.
    fn openssl_available() -> bool {
        std::process::Command::new("openssl")
            .arg("version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    /// A scratch directory that the test removes when it finishes.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("cauterp-tls-{}-{label}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Mint a self-signed cert/key pair for `san` (a DNS name or wildcard).
    /// Returns `(cert_path, key_path)`; `None` when openssl could not do it.
    fn make_self_signed(dir: &Path, label: &str, san: &str) -> Option<(PathBuf, PathBuf)> {
        let cert = dir.join(format!("{label}-cert.pem"));
        let key = dir.join(format!("{label}-key.pem"));
        let status = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=cauterp-test",
                "-addext",
            ])
            .arg(format!("subjectAltName=DNS:{san}"))
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .status()
            .ok()?;
        (status.success() && cert.exists() && key.exists()).then_some((cert, key))
    }

    #[test]
    fn certificate_matching_name_and_key_loads() {
        if !openssl_available() {
            eprintln!("skipping: openssl not available");
            return;
        }
        let dir = TempDir::new("match");
        let Some((cert, key)) = make_self_signed(dir.path(), "wild", "*.example.com") else {
            eprintln!("skipping: openssl could not mint a certificate");
            return;
        };
        let options = TlsOptions::default();
        let (cfg, _) = build_single_cert_config(&cert, &key, Some("*.example.com"), &options)
            .expect("matching pair must load");
        assert_eq!(cfg.alpn_protocols, default_alpn());
    }

    #[test]
    fn certificate_with_mismatched_key_is_rejected() {
        if !openssl_available() {
            eprintln!("skipping: openssl not available");
            return;
        }
        let dir = TempDir::new("mismatch");
        let Some((cert_a, _key_a)) = make_self_signed(dir.path(), "a", "a.example.com") else {
            eprintln!("skipping: openssl could not mint a certificate");
            return;
        };
        let Some((_cert_b, key_b)) = make_self_signed(dir.path(), "b", "b.example.com") else {
            eprintln!("skipping: openssl could not mint a certificate");
            return;
        };
        let err = build_single_cert_config(
            &cert_a,
            &key_b,
            Some("a.example.com"),
            &TlsOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("does not match certificate"), "got: {err}");
    }

    #[test]
    fn certificate_not_covering_configured_name_is_rejected() {
        if !openssl_available() {
            eprintln!("skipping: openssl not available");
            return;
        }
        let dir = TempDir::new("san");
        let Some((cert, key)) = make_self_signed(dir.path(), "a", "a.example.com") else {
            eprintln!("skipping: openssl could not mint a certificate");
            return;
        };
        // A single-host cert cannot serve a wildcard rule...
        let err =
            build_single_cert_config(&cert, &key, Some("*.example.com"), &TlsOptions::default())
                .unwrap_err()
                .to_string();
        assert!(err.contains("does not cover"), "got: {err}");
        // ...nor a different name.
        let err =
            build_single_cert_config(&cert, &key, Some("b.example.com"), &TlsOptions::default())
                .unwrap_err()
                .to_string();
        assert!(err.contains("does not cover"), "got: {err}");
    }

    #[test]
    fn client_ca_file_that_does_not_parse_is_rejected() {
        let dir = TempDir::new("badca");
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, b"not a certificate").expect("write fake CA");
        let options = TlsOptions {
            client_auth: ClientAuthMode::Require,
            client_ca: Some(ca.clone()),
            ..TlsOptions::default()
        };
        let err = build_client_verifier(&options).unwrap_err().to_string();
        assert!(err.contains("client CA"), "got: {err}");
    }
}
