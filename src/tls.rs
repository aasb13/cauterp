//! SNI-driven certificate resolution with fail-closed behaviour.
//!
//! On the rustls backend, per-ClientHello certificate selection is done by
//! implementing [`DynamicConfigProvider`]: for each incoming handshake rama
//! hands us the parsed `rustls::server::ClientHello` and asks for an
//! `Arc<rustls::ServerConfig>`.
//!
//! We keep one pre-built `rustls::ServerConfig` per configured domain (single
//! cert chain + key, ALPN h2/http1.1, no client auth), stored in an
//! [`ArcSwap`]-backed map. [`DynamicConfigProvider::get_config`] loads the
//! *current* snapshot on every handshake, looks the SNI up, and returns the
//! matching `Arc<ServerConfig>`. Two hard rules implement the "fail closed"
//! security property:
//!
//! We keep one pre-built `rustls::ServerConfig` per configured domain (single
//! cert chain + key, ALPN h2/http1.1, no client auth), stored in an
//! [`ArcSwap`]-backed map. [`DynamicConfigProvider::get_config`] loads the
//! *current* snapshot on every handshake, looks the SNI up, and returns the
//! matching `Arc<ServerConfig>`. Two hard rules implement the "fail closed"
//! security property (the default):
//!
//!   1. No SNI in the ClientHello  → return `Err`. The handshake aborts
//!      before any certificate is sent. The scanner gets nothing usable.
//!   2. SNI present but no matching certificate on disk → return `Err`. Same
//!      outcome: no cert, no fallback, no default.
//!
//! By default there is deliberately *no* default/fallback certificate. A bot
//! that connects to our IP on :443 without SNI, or with an SNI we don't serve,
//! must never receive a certificate or a domain name from us.
//!
//! A `[default]` section in `config.toml` **opt-in** relaxes this: when a
//! default certificate is configured, connections whose SNI is absent or
//! unmatched are served that default certificate (and then routed to the
//! default backend by the proxy layer) instead of failing closed. See
//! [`CertStore`] and `crate::DefaultConfig`. Without a `[default]` section,
//! behaviour is exactly the fail-closed default described above.
//!
//! ## Hot-reload (SIGHUP)
//!
//! Because the configs map lives behind [`ArcSwap`], replacing it is a single
//! atomic store. The SIGHUP handler in `main.rs` re-reads `config.toml`,
//! rebuilds the backend routing table + domain-name set, calls
//! [`build_cert_maps`] to rebuild the cert maps, and swaps all three via
//! `ArcSwap::store`. Every *new* handshake/request immediately sees the
//! updated config and certs, while in-flight connections keep their existing
//! snapshot — zero downtime, no restart. This is the nginx-equivalent:
//! `systemctl reload cauterp` re-reads the full config.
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

use rama::error::{BoxError, ErrorContext};
use rama::tls::rustls::dep::rustls;
use rama::tls::rustls::dep::rustls::pki_types::pem::PemObject;
use rama::tls::rustls::server::{DynamicConfigProvider, RustlsServerConfigExt};
use rama::tls::server::TlsServerConfig;

use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

use crate::DomainConfig;

/// Warn when a certificate is within this many days of expiry.
const CERT_WARN_DAYS: i64 = 30;

/// The per-domain cert configs map and their loaded expiry timestamps, built
/// together by [`build_cert_maps`] and stored in the `ArcSwap` fields of
/// [`CertStore`].
type CertMaps = (
    HashMap<String, Arc<rustls::ServerConfig>>,
    HashMap<String, ASN1Time>,
);

/// A loaded `[default]` catch-all certificate: the optional `rustls` server
/// config, plus (when present) its resolved disk path and loaded not-after
/// timestamp for the expiry monitor.
type DefaultCertBundle = (
    Option<Arc<rustls::ServerConfig>>,
    Option<(PathBuf, ASN1Time)>,
);

/// A directory of pre-built rustls server configs, one per configured domain,
/// addressable by SNI hostname. The configs map lives behind [`ArcSwap`] so
/// it can be swapped atomically for zero-downtime cert hot-reload.
pub struct CertStore {
    pub configs: ArcSwap<HashMap<String, Arc<rustls::ServerConfig>>>,
    /// The not-after timestamp of each domain's *loaded* (served) certificate,
    /// captured at load time. The cert-expiry monitor checks these against the
    /// current time and against the cert files on disk (renewal detection).
    /// Also `ArcSwap`-backed so it stays in sync after a hot-reload.
    pub loaded_expiry: ArcSwap<HashMap<String, ASN1Time>>,
    /// Optional `[default]` catch-all certificate, served for connections whose
    /// SNI is absent or matches no configured domain. `None` (no `[default]`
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
    /// `rustls::ServerConfig` for each, plus the optional `[default]`
    /// catch-all certificate (`default`).
    ///
    /// If a domain entry specifies explicit `cert_path` / `key_path`, those are
    /// used directly. Otherwise we fall back to the conventional layout:
    /// `<certs_dir>/<domain>/fullchain.pem` and
    /// `<certs_dir>/<domain>/privkey.pem`. A domain listed in config but
    /// missing on disk (or unreadable) is a startup error: we refuse to run
    /// rather than silently failing closed for that domain at handshake time.
    /// The same applies to the default certificate when a `[default]` section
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
        let (cfg, not_after) = build_single_cert_config(&cert_path, &key_path)
            .context(format!("load cert for domain {}", domain.name))?;
        configs.insert(domain.name.clone(), Arc::new(cfg));
        loaded_expiry.insert(domain.name.clone(), not_after);
    }
    // The reserved `[service]` domain is served by the proxy itself (no
    // backend), but still needs a certificate for its hostname. Load it into
    // the same config map keyed by SNI, so TLS termination and the cert-expiry
    // monitor treat it exactly like a domain — the only difference is that the
    // proxy short-circuits requests to it in `serve_inner` rather than
    // forwarding them. Explicit `cert_path`/`key_path` win; otherwise the
    // certs_dir convention is used (keyed by the service domain name).
    if let Some(svc) = service {
        if let Some(name) = svc.name.as_deref() {
            let cert_path = match svc.cert_path.as_deref() {
                Some(p) => Path::new(p).to_path_buf(),
                None => certs_dir.join(name).join("fullchain.pem"),
            };
            let key_path = match svc.key_path.as_deref() {
                Some(p) => Path::new(p).to_path_buf(),
                None => certs_dir.join(name).join("privkey.pem"),
            };
            let (cfg, not_after) = build_single_cert_config(&cert_path, &key_path)
                .context(format!("load cert for service domain {name}"))?;
            configs.insert(name.to_string(), Arc::new(cfg));
            loaded_expiry.insert(name.to_string(), not_after);
        }
    }
    Ok((configs, loaded_expiry))
}

/// Build the optional `[default]` catch-all certificate: a single
/// `rustls::ServerConfig` served for connections whose SNI is absent or
/// matches no configured domain. Returns `(None, None)` when no `[default]`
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
    let (cfg, not_after) = build_single_cert_config(&cert_path, &key_path)
        .context("load default (catch-all) certificate")?;
    Ok((Some(Arc::new(cfg)), Some((cert_path, not_after))))
}

/// Parse a PEM cert chain + key and build a `rustls::ServerConfig` that serves
/// exactly that identity, with ALPN advertising HTTP/2 then HTTP/1.1.
///
/// Also returns the leaf (end-entity) certificate's `not-after` timestamp, for
/// the cert-expiry monitor.
fn build_single_cert_config(
    cert_path: &Path,
    key_path: &Path,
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
    let private_key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key_bytes)
        .context("parse PEM private key")?;

    // Parse the leaf cert (first in the chain) to extract its not-after date.
    let (_, leaf) = X509Certificate::from_der(cert_chain[0].as_ref())
        .context("parse leaf certificate for expiry check")?;
    let not_after = leaf.validity().not_after;

    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .context("build rustls ServerConfig")?;
    // HTTP/2 first, then HTTP/1.1 — matches what a browser expects, and lets
    // the proxy speak h2 to clients while talking h1 to a plain backend.
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok((cfg, not_after))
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
            // `[default]` catch-all cert. This is what makes SIGHUP hot-reload
            // work: after a reload swaps the `ArcSwap`s, every new handshake
            // reads the fresh maps here, while in-flight connections still hold
            // their old `Arc<ServerConfig>`.
            let configs = self.configs.load();
            let default = self.default_config.load();
            match client_hello.server_name() {
                Some(sni) => match configs.get(sni) {
                    Some(cfg) => Ok(cfg.clone()),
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
/// on the `TlsServerConfig` itself is ignored — ALPN is set on each
/// per-domain `rustls::ServerConfig` instead (see [`build_single_cert_config`]).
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

/// Check the `[default]` catch-all certificate's expiry, mirroring the
/// per-domain served-cert health + renewal-detection checks in
/// [`check_cert_expiry`], but for the single default cert with an explicit
/// path (the default cert isn't keyed by a domain name).
///
/// `loaded` is the not-after of the cert currently served (captured at
/// load/reload time); `cert_path` is where it was read from, so renewal
/// detection can re-read the disk cert. `log_healthy` should be `true` at
/// startup and `false` for periodic checks (same convention as
/// [`check_cert_expiry`]).
pub fn check_default_cert_expiry(
    cert_path: &Path,
    loaded: &ASN1Time,
    log_healthy: bool,
) {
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
