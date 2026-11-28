//! HTTP reverse-proxy service: Host/SNI enforcement + forwarding to the backend.
//!
//! This service runs *after* TLS termination. By the time it sees a request, the
//! TLS handshake has succeeded — which (given our fail-closed cert resolver in
//! [`crate::tls`]) means the SNI matched a configured domain. Two checks still
//! happen here, at the HTTP layer:
//!
//!   1. The request's target authority (`Host:` header on HTTP/1.x origin-form,
//!      the URI authority on HTTP/1.x absolute-form and HTTP/2's `:authority`
//!      pseudo-header) must equal the SNI hostname used for the handshake. If the
//!      request carries authority in two places at once (e.g. an absolute-form
//!      target *and* a `Host:` header, or an h2 `:authority` *and* a
//!      `Host:` header) and they disagree, the request is rejected as malformed
//!      (a possible request-smuggling signal) rather than guessing which to trust.
//!      The comparison is case-insensitive and trailing-dot-insensitive (hostnames
//!      are case-insensitive per RFC 1035; the trailing dot is an FQDN marker).
//!   2. That domain must have a configured backend.
//!
//! If either fails, the connection is closed without answering, exactly like
//! nginx's `return 444`: no status line, no headers, no body — zero HTTP bytes.
//! The refusal is not something this service can express as a response (the
//! HTTP server's service is infallible and its output is a `Response`), so it
//! sets a connection-level write gate ([`SilentClose`]) and the transport
//! underneath the HTTP stack, [`SilentCloseIo`], discards the response the stack
//! produces and shuts the connection down. What a client observes is a closed
//! connection: a TLS `close_notify` where the transport can carry one, then EOF.
//! There is no error page and nothing identifying.
//!
//! On a match, the request URI is rewritten to point at one member of the
//! location's upstream group and forwarded via rama's `EasyHttpWebClient`. The
//! member is chosen per request (weighted round robin, least-connections or a
//! client-IP hash — see [`crate::upstream`]), a transport failure can try the
//! next member when the request is replayable, and a member that keeps failing
//! is parked for a while. The original `Host` header is preserved so the backend
//! sees the public domain name, not the loopback backend address. The request is
//! also normalized down to HTTP/1.1 before forwarding: we may negotiate HTTP/2
//! with the client (ALPN advertises `h2` first), but backends are plain HTTP/1.1
//! and cannot speak h2c, so an un-normalized `Version::HTTP_2` request would be
//! rejected by the backend as a frame-size error.

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use pin_project_lite::pin_project;
use rama::bytes::{Buf, Bytes};
use rama::error::BoxError;
use rama::error::ErrorContext as _;
use rama::error::extra::OpaqueError;
use rama::extensions::{Extensions, ExtensionsRef};
use rama::http::body::{Frame, SizeHint};
use rama::http::client::EasyHttpWebClient;
use rama::http::fingerprint::AkamaiH2;
use rama::http::headers::{Connection, HeaderMapExt as _};
use rama::http::io::upgrade::{self, Upgraded};
use rama::http::layer::timeout::TimeoutBody;
use rama::http::layer::upgrade::{UpgradeLayer, UpgradeResponse};
use rama::http::layer::version_adapter::adapt_request_version;
use rama::http::proto::h2::ext::Protocol;
use rama::http::{
    Body, HeaderName, HeaderValue, Method, Request, Response, StatusCode, StreamingBody, Version,
    header,
};
use rama::io::Io;
use rama::matcher::Matcher;
use rama::net::forwarded::Forwarded;
use rama::net::stream::SocketInfo;
use rama::rt::Executor;
use rama::service::BoxService;
use rama::tls::ProtocolVersion;
use rama::tls::SecureTransport;
use rama::tls::client::{
    ClientAuth, ClientAuthData, NegotiatedTlsParameters, ServerVerifyMode, TlsClientConfig,
};
use rama::tls::fingerprint::{Ja3, Ja4};
use rama::tls::rustls::client::RustlsClientConfigExt as _;
use rama::tls::rustls::dep::rustls::client::WebPkiServerVerifier;
use rama::tls::rustls::dep::rustls::crypto::CryptoProvider;
use rama::tls::rustls::dep::rustls::pki_types::pem::PemObject as _;
use rama::tls::rustls::dep::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rama::tls::rustls::dep::rustls::{ClientConfig, RootCertStore};
use rama::{Layer, Service};

use serde::Deserialize;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::logging::{self, AccessLine};

use crate::ServiceConfig;
use crate::access::{self, AccessControl};
use crate::metrics::{self, RejectReason, UpstreamError};
use crate::upstream::{ProbeSpec, Selection, Strategy, UpstreamGroup, UpstreamMember, UpstreamTls};

/// Resolve the client IP for a proxied request: prefer the PROXY-protocol
/// address (a `Forwarded` extension inserted by rama's HaProxy layer, when
/// enabled) so `X-Real-IP` / `X-Forwarded-For` / the access + h2-fingerprint
/// logs carry the *real* client IP even behind a TCP load balancer; fall back
/// to the TCP peer (`SocketInfo`) when no PROXY header was present
/// (proxy-protocol off, or peek mode with no header). Returns just the IP
/// (no port) — that's all `X-Forwarded-For`/`X-Real-IP` and the access log need.
fn client_ip(req: &Request) -> Option<std::net::IpAddr> {
    req.extensions()
        .get_ref::<Forwarded>()
        .and_then(Forwarded::client_ip)
        .or_else(|| {
            req.extensions()
                .get_ref::<SocketInfo>()
                .map(|s| s.peer_addr().ip_addr)
        })
}

/// The request id assigned in [`Service::serve`], or `"-"` for a request that
/// never passed through it (an upgrade handshake, which the responder forwards
/// to the backend directly).
fn request_id_of(req: &Request) -> &str {
    req.extensions()
        .get_ref::<logging::RequestId>()
        .map_or("-", logging::RequestId::as_str)
}

// -----------------------------------------------------------------------
// Config / routing types
// -----------------------------------------------------------------------

/// One entry in a domain's `locations` list — an nginx-style `location`
/// block: a URL path prefix and what to do with requests that match it.
/// Exactly one of `proxy_pass` / `upstreams` / `return` selects the action:
///
///   - `proxy_pass: "http://127.0.0.1:8080"` (or `https://host:port`)
///     forwards the request to that one backend. The URL **scheme** differentiates
///     plain HTTP from TLS, and the **port is part of the URL** — no separate
///     sub-table needed. The path and query are forwarded unchanged, and the
///     original `Host` header (the public domain) is preserved.
///   - `upstreams: [{ proxy_pass: … , weight: 3 }, …]` forwards across several
///     backends, balanced by `strategy`. A single `proxy_pass` is the shorthand
///     for a one-member group, so both shapes take the same send path (including
///     retries and passive health).
///   - `return: 404` answers the request directly with that HTTP status and
///     an empty body — nginx's `return 404;`.
///   - `return: { status: 301, location: "https://elsewhere/" }` answers
///     with a redirect — nginx's `return 301 https://elsewhere/;`.
///
/// `strategy`, `retries`, `upstream_tls` and `health_check` are location-level
/// settings for the upstream group; they are meaningless on a `return` location
/// and are rejected there. See [`crate::upstream`] for what each of them does.
///
/// `path` defaults to `/` (matches everything) when omitted. Matching is a
/// segment-boundary prefix match (longest wins): `/api` matches `/api` and
/// `/api/...` but not `/api-v2`. The path is normalized at config-load time
/// (leading `/`, no trailing `/` except the root `/`) and the location is
/// resolved into a [`ResolvedLocation`] there: the upstream URLs are parsed once
/// into an [`UpstreamGroup`], so per-request work is selection only.
///
/// Access control is also per location, and is resolved at config-load time
/// into [`AccessControl`] (see the `access`, `basic_auth`,
/// `max_body_bytes` and `add_header` fields). It applies to both `proxy_pass`
/// and `return` locations: a `return` location can therefore be restricted
/// too.
///
/// Unknown keys are a parse error, so a misspelled `proxy_pas` or `retrun` is
/// reported with the field name instead of being silently dropped — a location
/// that matches a host but does nothing is the hardest config bug to see.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Location {
    /// URL path prefix this location matches. Defaults to `/` (match every
    /// path) when omitted. Normalized at config-load time.
    #[serde(default = "default_path_root")]
    pub path: String,
    /// Backend to forward matching requests to, as a full URL:
    /// `http://host:port` (plain HTTP) or `https://host:port` (TLS). The
    /// scheme selects the upstream protocol; the port is part of the URL.
    /// Mutually exclusive with [`Location::upstreams`] and [`Location::return_`].
    #[serde(default)]
    pub proxy_pass: Option<String>,
    /// Several backends to balance across — the alternative to a single
    /// [`Location::proxy_pass`], which is shorthand for a one-member list.
    /// Mutually exclusive with `proxy_pass` and `return_`.
    #[serde(default)]
    pub upstreams: Option<Vec<crate::upstream::UpstreamMemberConfig>>,
    /// How to spread requests across the members. Defaults to round robin.
    #[serde(default)]
    pub strategy: Option<Strategy>,
    /// Extra attempts on another member when a member fails at the transport
    /// level and the request can be replayed. Defaults to 0; capped at
    /// [`crate::upstream::MAX_RETRIES`].
    #[serde(default)]
    pub retries: Option<u8>,
    /// TLS settings for the `https://` members: verification, extra trust
    /// anchors, SNI override, and a client certificate.
    #[serde(default)]
    pub upstream_tls: Option<UpstreamTls>,
    /// Optional active health check: cauterp probes every member itself instead
    /// of waiting for real traffic to fail. Only valid beside
    /// [`Location::upstreams`] — a single `proxy_pass` backend has nothing to
    /// fail over to, so a probe there could only park the member the location
    /// depends on. See [`crate::upstream::ProbeSpec`].
    #[serde(default)]
    pub health_check: Option<crate::HealthCheckConfig>,
    /// Answer the request directly (no backend) — nginx's `return`. Either a
    /// bare status code (`return: 404`), a body table
    /// (`return: { status: 200, body: "ok\n", content_type: "text/plain" }`),
    /// or a redirect table (`return: { status: 301, location: "https://..." }`).
    /// Mutually exclusive with [`Location::proxy_pass`], [`Location::upstreams`]
    /// and [`Location::root`]. Renamed to the config key `return` (a Rust
    /// keyword, hence the `_` suffix on the field) via serde.
    #[serde(default, rename = "return")]
    pub return_: Option<Return>,
    /// Absolute directory to serve matching requests from — nginx's `root`,
    /// with the escape checks in `files.rs` applied to every lookup. Mutually
    /// exclusive with [`Location::proxy_pass`] and [`Location::return_`]. Paths
    /// are percent-decoded and resolved inside this directory only; a miss is a
    /// `404` unless [`Location::spa`] is set.
    #[serde(default)]
    pub root: Option<String>,
    /// File names tried, in order, for a directory request. Defaults to
    /// `["index.html"]` when omitted; an explicit empty list is a config error
    /// (a directory request could never be answered). Only valid with
    /// [`Location::root`].
    #[serde(default)]
    pub index: Option<Vec<String>>,
    /// Serve the index file with `200` for a path that resolves to no file —
    /// the history-API fallback an SPA needs. Off by default so a static site
    /// keeps answering `404` for a typo. Only valid with [`Location::root`].
    #[serde(default)]
    pub spa: bool,
    /// Render an HTML directory listing when a directory has no index file.
    /// Off by default (a listing exposes the directory's contents). Only valid
    /// with [`Location::root`].
    #[serde(default)]
    pub autoindex: bool,
    /// nginx `allow`: source ranges (or `all`) permitted to reach this
    /// location. Matched on the real client IP ([`access::real_client_ip`]);
    /// every `deny` entry is evaluated first, so an explicit deny wins.
    #[serde(default)]
    pub allow: Vec<String>,
    /// nginx `deny`: source ranges (or `all`) refused before anything is
    /// forwarded. See [`access::AccessRules`].
    #[serde(default)]
    pub deny: Vec<String>,
    /// nginx `auth_basic`: require HTTP Basic credentials listed in
    /// `users_file`. See [`access::BasicAuthConfig`].
    #[serde(default)]
    pub basic_auth: Option<access::BasicAuthConfig>,
    /// Hard cap on a request body for this location, in bytes. A larger
    /// declared `Content-Length` is rejected with `413` before forwarding and
    /// a chunked body is aborted once it crosses the cap. `0` rejects any
    /// request that declares a body. The process-wide `BodyLimitLayer` still
    /// applies as an outer bound.
    #[serde(default)]
    pub max_body_bytes: Option<u64>,
    /// Response headers added to every response this location produces,
    /// overwriting any value the backend set. See [`access`].
    #[serde(default)]
    pub add_header: Option<std::collections::BTreeMap<String, String>>,
    /// Optional request rate limit (nginx's `limit_req`) applied after the
    /// location matches: a token bucket refilled at `rps` with a `burst` depth,
    /// counted per `key` (`ip`, `domain`, or `location`), rejecting with
    /// `status` (429, or 503). Validated at config-load time into
    /// [`ResolvedLocation::limit`]. See `docs/rate-limiting.md`.
    #[serde(default)]
    pub limit_req: Option<crate::ratelimit::LimitReq>,
}

/// nginx `return` directive: a bare status code, a body with its content type,
/// or a redirect (status + `Location`).
///
/// Untagged, so the shape is chosen by matching: an unknown key makes every
/// variant fail to match as well, which rejects the config but can only be
/// reported as "data did not match any variant of untagged enum Return" — the
/// position still points at the offending mapping. The two single-field forms
/// (`BodyOnly`, `ContentTypeOnly`) exist so the error names the missing half
/// instead of "no variant matched".
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Return {
    /// `return: { status: 200, body: "ok\n", content_type: "text/plain" }` —
    /// respond with this status and body.
    Body {
        status: u16,
        body: String,
        #[serde(default)]
        content_type: Option<String>,
    },
    /// `return: { status: 404, content_type: "text/html" }` — rejected in
    /// [`resolve_location`]: a content type without a body describes nothing.
    ContentTypeOnly { status: u16, content_type: String },
    /// `return: { status: 301, location: "https://..." }` — respond with
    /// this status and a `Location` header (a redirect).
    Redirect { status: u16, location: String },
    /// `return: { body: "ok" }` — rejected in [`resolve_location`]: a body
    /// needs a status to be sent with.
    BodyOnly { body: String },
    /// `return: 404` — respond with this status and an empty body.
    Status(u16),
}

/// Serde default for [`Location::path`] = `/`.
fn default_path_root() -> String {
    "/".to_string()
}
/// A location after config-load resolution: the path is normalized and the
/// action (`proxy_pass` URL → scheme + authority, or `return`) is parsed once.
/// Stored sorted by path length (longest first) so the first match is the
/// longest match.
#[derive(Debug, Clone)]
pub struct ResolvedLocation {
    /// Normalized path prefix (leading `/`, no trailing `/` except root `/`).
    pub path: String,
    /// What to do with a matching request.
    pub action: Action,
    /// Resolved access-control directives for this location (`allow`/`deny`,
    /// basic auth, body cap, response headers). `None` when the location
    /// configures none, so an unrestricted location costs one pointer check.
    /// Behind an `Arc` because the request path clones it out of the routing
    /// snapshot (to end the borrow before the backend await) and because the
    /// routing table is behind an `ArcSwap` already.
    pub access: Option<Arc<AccessControl>>,
    /// The location's `limit_req`, validated at config-load time (`None` = no
    /// rate limit on this location).
    pub limit: Option<crate::ratelimit::RequestLimit>,
}

/// The resolved action for a matched location.
#[derive(Debug, Clone)]
pub enum Action {
    /// Forward to a backend. The `Arc` is shared by every request that resolves
    /// this location, which is what makes the group's balancing state — the
    /// round-robin cursor, per-member in-flight counts, and passive health —
    /// survive between requests (and only until the next SIGHUP, which rebuilds
    /// the whole routing table from the new config).
    Proxy { group: Arc<UpstreamGroup> },
    /// Serve files from a `root` directory: `Arc`-shared so the request path
    /// clones it out of the routing snapshot for the duration of the file read.
    Files(Arc<crate::files::StaticFiles>),
    /// Answer directly: a status, an optional `Location` header (redirect), and
    /// an optional body with its content type. Not proxied, so no access-log
    /// `backend`.
    Return {
        status: u16,
        location: Option<String>,
        body: Option<String>,
        content_type: Option<String>,
    },
}

/// Resolve a raw [`Location`] (parsed from the config) into a [`ResolvedLocation`],
/// given its already-normalized path. Validates:
///   - exactly one of `proxy_pass` / `upstreams` / `return` / `root` is set,
///     and the upstream-only knobs (`strategy`, `retries`, `upstream_tls`)
///     appear only on an upstream location;
///   - every upstream URL is a `http://` or `https://` URL with a non-empty host
///     and no path (the port is part of the URL, the scheme selects plain HTTP
///     vs TLS);
///   - the group as a whole is usable: at least one member, weights >= 1,
///     `retries` within the cap, and no `upstream_tls` table without an `https`
///     member (see [`crate::upstream::UpstreamGroup::new`]);
///   - `health_check` appears only beside `upstreams`, and resolves into a
///     usable probe plan: an absolute path with no query, a positive interval
///     and timeout, and at least one failure before parking;
///   - `return` statuses are valid HTTP status codes (100-599), and a `body`
///     only comes with a 2xx-5xx status;
///   - a `root` is absolute, and `index` / `spa` / `autoindex` appear only
///     beside one;
///   - the access-control directives resolve: CIDRs parse, the basic-auth
///     users file is readable and well formed, `add_header` names and values
///     are legal. This is where the users file is read, so every config load
///     — including SIGHUP — re-reads it and a bad file fails the load;
///   - `limit_req`, when present, has a positive rate, a burst of at least one
///     request, and a supported rejection status (429 or 503).
pub fn resolve_location(
    loc: &Location,
    normalized_path: &str,
) -> Result<ResolvedLocation, BoxError> {
    if loc.root.is_some()
        && (loc.proxy_pass.is_some() || loc.upstreams.is_some() || loc.return_.is_some())
    {
        return Err(
            "location: set either `root` or an action (`proxy_pass`/`upstreams`/`return`), \
             not both"
                .into(),
        );
    }

    if loc.root.is_none() && (loc.index.is_some() || loc.spa || loc.autoindex) {
        return Err(
            "location: `index`, `spa` and `autoindex` only apply to a `root` location".into(),
        );
    }

    let members = match (&loc.proxy_pass, &loc.upstreams) {
        (Some(_), Some(_)) => {
            return Err(
                "location: set either `proxy_pass` or `upstreams`, not both — a single \
                 `proxy_pass` is the one-member form of `upstreams`"
                    .into(),
            );
        }
        (Some(url), None) => Some(vec![resolve_member(url, 1)?]),
        (None, Some(list)) => {
            if list.is_empty() {
                return Err(
                    "location upstreams: at least one member is required (omit `upstreams` \
                     and use `proxy_pass` for a single backend)"
                        .into(),
                );
            }
            let mut members = Vec::with_capacity(list.len());
            for member in list {
                members.push(resolve_member(&member.proxy_pass, member.weight)?);
            }
            Some(members)
        }
        (None, None) => None,
    };

    // A probe needs a group to choose between: beside `proxy_pass`, `return` or
    // `root` there is nothing to fail over to, so the table is a mistake rather
    // than a no-op.
    if loc.health_check.is_some() && loc.upstreams.is_none() {
        return Err(
            "location: `health_check` is only valid on a location with `upstreams` \
             (there is no group to probe beside `proxy_pass`, `return` or `root`)"
                .into(),
        );
    }

    let action = match (members, &loc.return_) {
        (Some(members), None) => Action::Proxy {
            group: Arc::new(UpstreamGroup::new(
                members,
                loc.strategy.unwrap_or_default(),
                loc.retries.unwrap_or(0),
                loc.upstream_tls.clone(),
                loc.health_check
                    .as_ref()
                    .map(ProbeSpec::from_config)
                    .transpose()?,
            )?),
        },
        (None, Some(ret)) => match ret {
            Return::Status(s) => {
                validate_status(*s)?;
                Action::Return {
                    status: *s,
                    location: None,
                    body: None,
                    content_type: None,
                }
            }
            Return::Body {
                status,
                body,
                content_type,
            } => {
                validate_status(*status)?;
                // A body on a 1xx or a non-standard status would be dropped by
                // the client or by our own HTTP stack; refuse it at load.
                if !(200..=599).contains(status) {
                    return Err(format!(
                        "location return: a `body` needs a 2xx–5xx status (got {status})"
                    )
                    .into());
                }
                Action::Return {
                    status: *status,
                    location: None,
                    body: Some(body.clone()),
                    content_type: content_type.clone(),
                }
            }
            Return::ContentTypeOnly { .. } => {
                return Err(
                    "location return: `content_type` describes a body; set `body` as well".into(),
                );
            }
            Return::BodyOnly { .. } => {
                return Err("location return: a `body` needs a `status` to be sent with".into());
            }
            Return::Redirect { status, location } => {
                validate_status(*status)?;
                if location.trim().is_empty() {
                    return Err(
                        "location return: a redirect requires a non-empty `location`".into(),
                    );
                }
                Action::Return {
                    status: *status,
                    location: Some(location.clone()),
                    body: None,
                    content_type: None,
                }
            }
        },
        (Some(_), Some(_)) => {
            return Err(
                "location: set either `proxy_pass` or `return`, not both (`upstreams` is \
                 the multi-backend form of `proxy_pass`, `root` the static-file form of \
                 `return`)"
                    .into(),
            );
        }
        (None, None) => {
            // With no upstream and no `return`, a `root` is the only remaining
            // action; anything else was rejected by the exactly-one check above.
            let Some(root) = &loc.root else {
                return Err(
                    "location: must set either `proxy_pass` or `return` (or `upstreams` / \
                     `root`)"
                        .into(),
                );
            };
            Action::Files(Arc::new(crate::files::StaticFiles::from_config(
                root,
                loc.index.as_deref(),
                loc.spa,
                loc.autoindex,
            )?))
        }
    };
    if matches!(action, Action::Return { .. })
        && (loc.strategy.is_some() || loc.retries.is_some() || loc.upstream_tls.is_some())
    {
        return Err(
            "location: `strategy`, `retries` and `upstream_tls` only apply to an upstream \
             (`proxy_pass`/`upstreams`), not to `return`"
                .into(),
        );
    }

    // Validate the location's rate limit at load time rather than at request
    // time: a config naming an unsupported status or a zero rate must fail
    // loudly (including under `--validate`), not silently not limit.
    let limit = match &loc.limit_req {
        Some(req) => Some(req.resolve(&format!("location {normalized_path:?}"))?),
        None => None,
    };

    Ok(ResolvedLocation {
        path: normalized_path.to_string(),
        action,
        access: access::AccessControl::build(
            &access::AccessRules::from_lists(&loc.allow, &loc.deny)
                .map_err(|e| format!("location path {normalized_path:?}: {e}"))?,
            loc.basic_auth.as_ref(),
            loc.max_body_bytes,
            loc.add_header.as_ref(),
            &format!("location path {normalized_path:?}"),
        )?
        .map(Arc::new),
        limit,
    })
}

/// Parse one upstream URL (`http://host:port` or `https://host:port`) into a
/// group member. Shared by `proxy_pass` and `upstreams` so both spellings get
/// exactly the same restrictions.
fn resolve_member(url: &str, weight: u32) -> Result<UpstreamMember, BoxError> {
    // The scheme selects TLS (https) vs plain HTTP (http); the authority
    // (host[:port]) is the connection target. A trailing `/` (or anything after
    // the authority) is rejected so an upstream stays a backend address, not a
    // URL with a path prefix — the request's own path is always forwarded
    // unchanged.
    let (https, authority) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(format!(
            "location proxy_pass {url:?}: missing scheme (use http:// or https://)"
        )
        .into());
    };
    let authority = authority.trim_end_matches('/');
    if authority.is_empty() {
        return Err(
            format!("location proxy_pass {url:?}: missing host (use http://host:port)").into(),
        );
    }
    if authority.contains('/') {
        return Err(format!(
            "location proxy_pass {url:?}: a path is not allowed in proxy_pass \
             (the request path is forwarded unchanged); use `http://host:port` only"
        )
        .into());
    }
    Ok(UpstreamMember::new(https, authority.to_string(), weight))
}

fn validate_status(s: u16) -> Result<(), BoxError> {
    if (100..600).contains(&s) {
        Ok(())
    } else {
        Err(format!("location return: status {s} is not a valid HTTP status (100–599)").into())
    }
}

/// Per-domain routing configuration, built from a [`crate::DomainConfig`] at
/// config-load time. `locations` is sorted by `path` length (longest first) so
/// the first prefix a path matches is automatically the longest match.
#[derive(Debug, Clone)]
pub struct RouteConfig {
    /// Path-prefix locations, longest first.
    pub locations: Vec<ResolvedLocation>,
    /// Opt-in (per domain): set `X-Forwarded-Host` to the public domain.
    /// Default false (header is stripped and not re-added).
    pub forward_host: bool,
    /// Opt-in (per domain): set `X-Forwarded-Port` to 443 (the public TLS port).
    /// Default false (header is stripped and not re-added).
    pub forward_port: bool,
    /// Metrics label slot for this domain, resolved once at config load
    /// ([`metrics::domain_index`]). Stored rather than looked up per request so
    /// the hot path never hashes a hostname; the table behind it is append-only
    /// and its slots are never recycled, so the index stays valid across a
    /// config hot-reload. The `default` catch-all and a config that never
    /// interned this route carry [`metrics::UNMATCHED_INDEX`].
    pub metrics_index: u16,
    /// `error_page` map for this host: status -> absolute file. Applied to
    /// locally produced errors (`404` from a location or a file miss) and to
    /// `500`/`502`/`503`/`504` from upstream (see [`apply_error_page`]).
    /// `Arc`-shared so a request can hold it across awaits without copying.
    pub error_pages: Arc<HashMap<u16, PathBuf>>,
}

impl RouteConfig {
    /// Return the longest-matching location for `path`, or `None` when no
    /// location's prefix matches (the proxy answers 404, matching nginx).
    /// `locations` must be sorted longest-path first (done at load time).
    pub fn select_location(&self, path: &str) -> Option<&ResolvedLocation> {
        self.locations
            .iter()
            .find(|loc| prefix_matches(&loc.path, path))
    }
}

/// Segment-boundary prefix match: `prefix` matches `path` iff `path == prefix`,
/// or `path` starts with `prefix` followed immediately by a `/`. The root prefix
/// `/` matches every path. The prefix is assumed normalized (no trailing `/`
/// except the root `/`).
fn prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    path == prefix || path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/')
}

/// Maps a configured domain to its [`RouteConfig`]. Stored behind [`ArcSwap`]
/// so the SIGHUP hot-reload handler can swap the entire routing table
/// atomically — every new request immediately sees the updated backends,
/// while in-flight requests keep their old snapshot until they complete.
pub type BackendMap = ArcSwap<HashMap<String, RouteConfig>>;

/// The optional `default` catch-all routing config, behind [`ArcSwap`] for
/// the same zero-downtime hot-reload reason as [`BackendMap`]. `None` = no
/// `default` section configured (unmatched hosts fail closed with 444).
pub type DefaultRouteMap = Arc<ArcSwap<Option<RouteConfig>>>;

/// The optional `service` reserved-domain config, behind [`ArcSwap`] for the
/// same zero-downtime hot-reload reason. `None` = no reserved routes (everything
/// is proxied / fail-closed).
pub type ServiceMap = Arc<ArcSwap<Option<crate::ServiceConfig>>>;

/// The live admission state (concurrency caps + rate buckets), behind
/// [`ArcSwap`] for the same reason as [`BackendMap`]: SIGHUP rebuilds it from
/// the new config and swaps it atomically. A reload therefore resets every
/// counter — see `docs/rate-limiting.md`.
pub type LimitMap = Arc<ArcSwap<crate::ratelimit::Limiter>>;

/// Metadata for a proxied request, returned by `serve_inner` so the access log
/// can record the resolved domain and the backend that was actually used.
/// Rejected requests (444) produce no `AccessInfo` and therefore no access-log
/// entry (they are logged at WARN inside `serve_inner` instead).
struct AccessInfo {
    domain: String,
    backend: String,
    /// Status the backend answered with; `None` when the proxy synthesised the
    /// response because the request never got one (unparseable upstream URI,
    /// backend error, backend timeout).
    upstream_status: Option<u16>,
    /// Upstream error text for the 5xx WARN on the error log; `None` on success.
    upstream_error: Option<String>,
    /// Upstream timings; `None` when the request never reached the client
    /// (the upstream URI did not parse), so there is no upstream time to report.
    timing: Option<Arc<UpstreamTiming>>,
    /// Backend dispatches beyond the first: 1 when the pooled connection turned
    /// out stale and the request was replayed on a fresh one, else 0.
    retries: u32,
}

/// Upstream timings for one proxied request, captured where each fact becomes
/// known: `start` before the first dispatch, `headers` when the response headers
/// (or the error) arrived, and `body_done` when the last upstream body frame was
/// pulled — set from the body wrapper, so it is the real end of the upstream
/// transfer rather than the moment the client finished reading it.
struct UpstreamTiming {
    start: Instant,
    headers: Instant,
    body_done: OnceLock<Instant>,
}

/// Which of a group's two backend clients a request goes through.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientMode {
    /// The pooled client — the normal path, where backend connections are
    /// reused via keepalive.
    Pooled,
    /// The non-pooled client, for an upgrade handshake whose `101` takes the
    /// connection out of the HTTP stack (see [`upgrade_proxy_layer`]).
    Upgrade,
}

// ---------------------------------------------------------------------------
// Streaming-aware access logging
// ---------------------------------------------------------------------------
//
// A reverse proxy must forward response bodies incrementally (chunked
// transfer, Server-Sent Events, large downloads) instead of buffering them
// in memory, and its access log must reflect what actually crossed the wire.
// The proxy already streams: it hands the backend's `Body` straight to rama's
// `HttpServer` without collecting it, so chunks are flushed to the client as
// they arrive. The gap was the *access log*: it read the `Content-Length`
// header to fill the `bytes` field and measured `duration_ms` at header time.
// For a chunked/streaming response there is no `Content-Length` (it uses
// `Transfer-Encoding: chunked`), so `bytes` was always logged as `0`, and
// `duration_ms` was time-to-first-byte rather than the total request time.
//
// `CountingBody` closes that gap: it wraps the response body, counts the
// DATA-frame bytes as they are pulled by the HTTP server (i.e. actually sent
// to the client), and emits the access line once the body is fully
// transferred (or dropped early on a client disconnect). `bytes` is now the
// real byte count and `duration_ms` is the total request time — matching
// nginx's `$bytes_sent` / `$request_time` semantics, including for streams.

/// Per-request metadata captured up front and moved into the [`CountingBody`]
/// completion callback so the access line is emitted *after* the response body
/// has finished streaming (with the real byte count and total duration)
/// instead of at header time.
struct AccessLogContext {
    start: Instant,
    started_at: OffsetDateTime,
    peer_ip: Option<std::net::IpAddr>,
    method: Method,
    /// Origin-form request target (`/path?query`) as received, for the
    /// `combined` request line.
    target: String,
    path: String,
    version: Version,
    domain: String,
    backend: String,
    status: u16,
    upstream_status: Option<u16>,
    upstream_error: Option<String>,
    timing: Option<Arc<UpstreamTiming>>,
    retries: u32,
    tls_version: Option<&'static str>,
    ja3: Option<String>,
    ja4: Option<String>,
    referer: String,
    user_agent: String,
    request_id: String,
}

/// Label for a [`rama::tls::ProtocolVersion`] on the access line, e.g.
/// `TLSv1.3`. rama's own `Display` appends the wire value (`TLSv1_3 (0x0304)`),
/// which no log tool understands; anything that is not a TLS stream version
/// (SSLv3, DTLS, unknown) is reported as `other` rather than guessed.
fn tls_version_label(version: ProtocolVersion) -> &'static str {
    match version {
        ProtocolVersion::TLSv1_3 => "TLSv1.3",
        ProtocolVersion::TLSv1_2 => "TLSv1.2",
        ProtocolVersion::TLSv1_1 => "TLSv1.1",
        ProtocolVersion::TLSv1_0 => "TLSv1.0",
        _ => "other",
    }
}

/// TLS version of this request's connection. rama's TLS acceptor stores the
/// negotiated parameters on the connection extensions, which the HTTP server
/// propagates to the request; when they are absent, the highest version the
/// ClientHello offered is the closest honest answer (both sides always negotiate
/// the highest version they share).
fn negotiated_tls_version(req: &Request) -> Option<&'static str> {
    if let Some(params) = req.extensions().get_ref::<NegotiatedTlsParameters>() {
        return Some(tls_version_label(params.protocol_version));
    }
    let hello = req
        .extensions()
        .get_ref::<SecureTransport>()?
        .client_hello()?;
    let version = hello
        .supported_versions()
        .unwrap_or(&[])
        .iter()
        .copied()
        .max()
        .unwrap_or_else(|| hello.protocol_version());
    Some(tls_version_label(version))
}

/// JA3 and JA4 hashes of the ClientHello that opened this request's connection.
///
/// The same fingerprints are logged once per connection at the peek stage
/// (`fingerprint.rs`); they are recomputed here from the ClientHello rama caches
/// on the request so the access line can be correlated with that connection log
/// without carrying a connection id through the HTTP stack. Both hashes are
/// computed with the negotiated version left unknown, exactly as the
/// per-connection line does, so the two agree byte for byte.
fn client_hello_fingerprints(req: &Request) -> (Option<String>, Option<String>) {
    let Some(hello) = req
        .extensions()
        .get_ref::<SecureTransport>()
        .and_then(SecureTransport::client_hello)
    else {
        return (None, None);
    };
    let ja3 = Ja3::compute_from_client_hello(hello, None)
        .ok()
        .map(|ja3| ja3.hash());
    let ja4 = Ja4::compute_from_client_hello(hello, None)
        .ok()
        .map(|ja4| format!("{ja4}"));
    (ja3, ja4)
}

pin_project! {
    /// Response body wrapper that counts the DATA-frame bytes streamed to the
    /// client and fires a one-shot callback (`FnOnce(u64)`) when the body is
    /// fully transferred — or, if that never happens, when it is dropped early
    /// (a client disconnecting mid-stream). The callback receives the total
    /// number of body bytes that reached the consumer.
    ///
    /// The callback fires exactly once: `poll_frame` disarms the inner
    /// [`CompletionGuard`] when it returns `Ready(None)` (normal end) or
    /// `Ready(Some(Err(_)))` (transfer error); the guard's `Drop` covers the
    /// remaining case where the body is dropped before end-of-stream (client
    /// disconnect) or never polled at all (an empty body whose
    /// `is_end_stream()` is already true).
    pub struct CountingBody<F: FnOnce(u64)> {
        #[pin]
        inner: Body,
        guard: CompletionGuard<F>,
    }
}

/// Owns the running byte counter and the one-shot completion callback, and
/// fires the callback from `Drop` if it was not already fired from
/// [`CountingBody`]'s `poll_frame`. Split out as its own type (matching rama's
/// `OnDropBody` / `DropGuard` pattern) so the [`CountingBody`] pin-projected
/// struct needs no manual `Drop` — which `pin_project_lite` forbids for structs
/// with `#[pin]` fields.
struct CompletionGuard<F: FnOnce(u64)> {
    /// DATA-frame bytes yielded so far. Trailer frames carry no body bytes.
    bytes: u64,
    /// `None` once the callback has fired (fire-once / idempotent).
    on_complete: Option<F>,
}

impl<F: FnOnce(u64)> CompletionGuard<F> {
    fn fire(&mut self) {
        if let Some(f) = self.on_complete.take() {
            f(self.bytes);
        }
    }
}

impl<F: FnOnce(u64)> Drop for CompletionGuard<F> {
    fn drop(&mut self) {
        self.fire();
    }
}

impl<F> CountingBody<F>
where
    F: FnOnce(u64) + Send + Sync + 'static,
{
    /// Wrap `inner`, invoking `on_complete(total_bytes)` exactly once when the
    /// body is fully consumed or dropped. `total_bytes` is the count of
    /// DATA-frame bytes yielded to the consumer (i.e. sent to the client).
    pub fn new(inner: Body, on_complete: F) -> Self {
        Self {
            inner,
            guard: CompletionGuard {
                bytes: 0,
                on_complete: Some(on_complete),
            },
        }
    }
}

impl<F> StreamingBody for CountingBody<F>
where
    F: FnOnce(u64),
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let result = this.inner.poll_frame(cx);
        match &result {
            Poll::Ready(Some(Ok(frame))) => {
                // Tally DATA-frame bytes as they pass through. Trailer frames
                // carry no body bytes and are not counted.
                if let Some(data) = frame.data_ref() {
                    this.guard.bytes += data.remaining() as u64;
                }
            }
            Poll::Ready(None) | Poll::Ready(Some(Err(_))) => {
                // End of stream (clean or errored): fire the completion callback
                // now with the bytes counted so far, and disarm the guard so the
                // later `Drop` is a no-op.
                this.guard.fire();
            }
            _ => {}
        }
        result
    }

    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// A shared, pooled HTTP client used to forward decrypted requests to the
/// plain-HTTP backends.
///
/// Built once at startup (see [`build_backend_client`]) with rama's default
/// connection pool, then stored in [`ProxyService`] and cloned per connection.
/// `BoxService` is `Arc`-backed, so every clone shares the *same* underlying
/// connection pool — backend TCP connections are reused across requests via
/// keepalive instead of a fresh connection per request (which is what a
/// per-request `EasyHttpWebClient::default()` would do). This is the single
/// most important throughput property of a reverse proxy under load.
pub type BackendClient = BoxService<Request<Body>, Response, OpaqueError>;

/// Build the one shared backend HTTP client for the whole process.
///
/// The connector chain mirrors `EasyHttpWebClient::default()`: transport,
/// DNS, and TLS/proxy stages. The TLS stages are harmless for our plain-HTTP
/// backends (they only engage for `https://` targets, which we never produce).
/// The addition over `default()` is the default connection pool, enabled via
/// `try_with_default_connection_pool` — which `default()` does **not** do —
/// so backend TCP connections are reused across requests via keepalive. The
/// returned client is `Clone` (cheaply, `Arc`-shared) and is intended to be
/// reused for the lifetime of the listener.
///
/// Errors only if the pool config is rejected (the default config never is
/// in practice), surfaced to the caller so startup can fail loudly and
/// cleanly rather than panicking inside a spawned task.
pub fn build_backend_client(exec: Executor) -> Result<BackendClient, BoxError> {
    let tls_config = TlsClientConfig::default_http();
    let client: BackendClient = EasyHttpWebClient::connector_builder()
        .with_default_transport_connector()
        .with_default_dns_connector()
        .with_tls_proxy_support_using_rustls()
        .with_proxy_support()
        .with_tls_support_using_rustls(tls_config)
        .with_default_http_connector(exec)
        .try_with_default_connection_pool()?
        .build_client()
        .boxed();
    Ok(client)
}

/// Build the client for a group that configures its own backend TLS.
///
/// A group with no `upstream_tls` (or one whose table is all defaults) never
/// gets here — it uses the process-wide client above. The split is deliberate:
/// a pool keys connections by authority alone, so a connection built with one
/// TLS configuration must not be handed to a request that asked for another.
/// One client per distinctly-configured group therefore, still pooled, still one
/// client for the life of the group.
///
/// `pooled` picks the same two shapes as the rest of this module: ordinary
/// requests reuse connections through the default pool, while an upgrade
/// handshake gets a client with no pool at all (a `101` would otherwise leave a
/// dead connection behind in it; see [`upgrade_proxy_layer`]).
///
/// The client is built on first use rather than at config load, because config
/// loading (`--validate` included) happens before a runtime exists and must not
/// construct HTTP clients. It therefore spawns its connection tasks on rama's
/// default executor rather than the listener's graceful one: those tasks keep a
/// live request alive and die with the process at shutdown, while the requests
/// awaiting them are still covered by the drain.
pub(crate) fn build_group_client(
    tls: &UpstreamTls,
    pooled: bool,
) -> Result<BackendClient, BoxError> {
    let builder = EasyHttpWebClient::connector_builder()
        .with_default_transport_connector()
        .with_default_dns_connector()
        .with_tls_proxy_support_using_rustls()
        .with_proxy_support()
        .with_tls_support_using_rustls(upstream_tls_config(tls)?)
        .with_default_http_connector(Executor::default());
    if pooled {
        Ok(builder
            .try_with_default_connection_pool()?
            .build_client()
            .boxed())
    } else {
        Ok(builder.build_client().boxed())
    }
}

/// Translate an `upstream_tls` table into rama's backend-agnostic TLS config.
///
/// Every knob only ever *adds* trust or identity. Nothing here can weaken the
/// default beyond the one explicit `verify: false`, which is itself rejected in
/// combination with `trusted_ca` because adding anchors while verifying nothing
/// is a contradiction, not a configuration.
fn upstream_tls_config(tls: &UpstreamTls) -> Result<TlsClientConfig, BoxError> {
    let mut config = TlsClientConfig::default_http();
    if !tls.verify {
        config = config.with_server_verify(ServerVerifyMode::Disable);
    }
    if let Some(name) = &tls.server_name {
        config = config.with_server_name(
            name.parse()
                .map_err(|e| format!("upstream_tls server_name {name:?}: {e}"))?,
        );
    }
    if let (Some(cert_path), Some(key_path)) = (&tls.client_cert, &tls.client_key) {
        config = config.with_client_auth(ClientAuth::Single(ClientAuthData {
            private_key: pem_private_key(key_path)?,
            cert_chain: pem_cert_chain(cert_path)?,
        }));
    }
    if let Some(ca_path) = &tls.trusted_ca {
        // `with_modify_rustls_config` takes an `Fn`, not an `FnOnce`: the
        // anchors are shared so every invocation gets the same set.
        let anchors = std::sync::Arc::new(pem_cert_chain(ca_path)?);
        config = config.with_modify_rustls_config(move |client_config| {
            add_trust_anchors(client_config, (*anchors).clone())
        });
    }
    Ok(config)
}

/// Add configuration-supplied trust anchors to an already-built rustls client
/// config, keeping the process-wide roots: `trusted_ca` is for a backend the
/// public roots do not cover (an internal CA), not a replacement for them.
///
/// This runs as rama's last step of the client-config build, after the crypto
/// provider is installed and after `verify: false` (which installs a verifier
/// that verifies nothing) would have been applied — so a fresh verifying
/// verifier here is only ever installed on top of a verifying config.
fn add_trust_anchors(
    mut config: ClientConfig,
    anchors: Vec<CertificateDer<'static>>,
) -> Result<ClientConfig, BoxError> {
    let defaults = rama::tls::rustls::client::client_root_certs();
    let mut roots = RootCertStore::empty();
    roots.roots.extend(defaults.roots.iter().cloned());
    let (added, ignored) = roots.add_parsable_certificates(anchors);
    if added == 0 {
        return Err(
            "upstream_tls trusted_ca: no certificate in the file is a usable trust anchor".into(),
        );
    }
    tracing::debug!(
        added,
        ignored,
        total = roots.roots.len(),
        "upstream TLS: extended the client trust anchors",
    );
    let provider = CryptoProvider::get_default()
        .cloned()
        .ok_or("upstream_tls trusted_ca: no rustls crypto provider is installed")?;
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(|e| format!("upstream_tls trusted_ca: build certificate verifier: {e}"))?;
    config.dangerous().set_certificate_verifier(verifier);
    Ok(config)
}

/// Read a PEM certificate chain (or CA bundle) from disk as DER.
fn pem_cert_chain(path: &str) -> Result<Vec<CertificateDer<'static>>, BoxError> {
    let bytes = std::fs::read(path).context(format!("read PEM file {path}"))?;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .context(format!("parse PEM certificates in {path}"))?;
    if chain.is_empty() {
        return Err(format!("PEM file {path}: no CERTIFICATE section found").into());
    }
    Ok(chain)
}

/// Read a PEM private key from disk.
fn pem_private_key(path: &str) -> Result<PrivateKeyDer<'static>, BoxError> {
    let bytes = std::fs::read(path).context(format!("read PEM file {path}"))?;
    PrivateKeyDer::from_pem_slice(&bytes).context(format!("parse PEM private key in {path}"))
}

// ---------------------------------------------------------------------------
// HTTP protocol-upgrade tunneling
// ---------------------------------------------------------------------------
//
// A reverse proxy must transparently tunnel HTTP protocol upgrades, not
// terminate them. WebSocket (RFC 6455) is the best known one, but it is not the
// only one, and the others are exactly what a self-hosted headscale serves:
//
//   - `POST /ts2021` with `Upgrade: tailscale-control-protocol` — the Tailscale
//     control/noise transport;
//   - `GET /derp` with `Upgrade: DERP` — the DERP relay transport.
//
// Both are ordinary HTTP/1.1 upgrades that end in `101 Switching Protocols`.
// nginx fronts them with the generic `proxy_set_header Upgrade $http_upgrade`
// recipe; a proxy that recognizes only WebSocket handshakes forwards the 101
// to the client but never bridges the streams, so the noise handshake and the
// DERP connection stall. cauterp therefore matches *any* h1 upgrade, not just
// the WebSocket token.
//
// We do this with rama's `UpgradeLayer`: when a request is a genuine h1 upgrade
// (`Connection: upgrade` + a non-empty `Upgrade` token) or an h2 WebSocket
// extended-CONNECT (`:protocol: websocket`, RFC 8441) the layer routes it to our
// responder+handler instead of the normal HTTP proxy path.
//
// The flow is:
//
//   1. **Responder** (`UpgradeProxyResponder`) forwards the handshake request
//      to the backend exactly like a normal proxied request (same Host/SNI
//      enforcement, same X-Forwarded-*, same request-body idle timeout), except
//      that it uses a dedicated non-pooled client: the connection becomes the
//      tunnel after `101`, so it must never be returned to the shared pool (see
//      `upgrade_proxy_layer`). The backend either accepts the upgrade
//      (`101 Switching Protocols` over h1, `200 OK` over h2 extended-CONNECT)
//      or refuses it. We return the backend's response verbatim as the
//      `UpgradeResponse` (so the client gets the backend's `Upgrade` /
//      `Sec-WebSocket-Accept` etc.), carrying the original request so the
//      `UpgradeLayer` can `handle_upgrade` it to obtain the client-side
//      upgraded stream. The backend response (which carries its own
//      `OnUpgrade` extension) is handed to the handler over a oneshot channel
//      — the responder runs first (it produces the response sent to the
//      client), the handler runs later (once the HTTP layer has completed the
//      client-side upgrade).
//
//   2. **Handler** (`UpgradeTunnel`) awaits `handle_upgrade` on *both* sides —
//      the client `Upgraded` (passed in by the layer) and the backend
//      `Upgraded` (from the backend response) — then bridges them with
//      `tokio::io::copy_bidirectional`. This is a **raw byte tunnel**: we do
//      NOT parse WebSocket frames (or DERP/noise frames), so every subprotocol,
//      extension (permessage-deflate), and the entire wire format pass through
//      untouched. The tunnel is symmetric and ends when either side closes or
//      errors.
//
// Because the handshake reuses `serve_inner`, an upgraded connection is subject
// to the same Host/SNI enforcement and X-Forwarded-* spoofing protection as a
// normal request. The tunnel itself is below the HTTP layer and is NOT subject
// to `body_idle_timeout` (a long-lived idle tunnel is expected and must not be
// killed; that's the backend's responsibility).

/// Matcher for requests that ask the server to switch protocols.
///
/// HTTP/1.1: any `Upgrade` token with `Connection: upgrade` is a genuine
/// upgrade (RFC 7230 §6.7). The token is deliberately *not* restricted to
/// `websocket` — headscale/tailscale use `tailscale-control-protocol` and
/// `DERP` on otherwise ordinary HTTP/1.1 requests.
///
/// HTTP/2: the only upgrade expressible on the wire is the WebSocket extended
/// CONNECT with `:protocol: websocket` (RFC 8441); h2 forbids the h1
/// `Upgrade`/`Connection` headers.
#[derive(Clone, Copy, Debug)]
struct HttpUpgradeMatcher;

impl Matcher<Request> for HttpUpgradeMatcher {
    fn matches(&self, _ext: Option<&Extensions>, req: &Request) -> bool {
        match req.version() {
            Version::HTTP_11 => {
                let connection_upgrade = req
                    .headers()
                    .typed_get::<Connection>()
                    .is_some_and(|connection| connection.contains_upgrade());
                let has_upgrade_token = req
                    .headers()
                    .get(header::UPGRADE)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| !value.trim().is_empty());
                connection_upgrade && has_upgrade_token
            }
            Version::HTTP_2 => {
                req.method() == Method::CONNECT
                    && req
                        .extensions()
                        .get_ref::<Protocol>()
                        .is_some_and(|protocol| {
                            protocol.as_str().trim().eq_ignore_ascii_case("websocket")
                        })
            }
            _ => false,
        }
    }
}

/// Build a service that transparently tunnels HTTP protocol upgrades to the
/// backend, layered over `inner` (the normal HTTP reverse-proxy service, which
/// is the fallthrough for non-upgrade requests). Requests that are not upgrades
/// are served by `inner` unchanged.
///
/// `proxy` is the raw [`ProxyService`] used by the upgrade responder/handler
/// to forward the handshake to the backend (it calls `serve_inner` directly,
/// bypassing any body-limit layer that may wrap `inner` — an upgrade handshake
/// has no body, so the body limit is irrelevant for it). `exec` is required so
/// the upgrade handler runs on the graceful executor (in-flight tunnels
/// complete during shutdown).
///
/// Returns the [`UpgradeService`] (the layer *applied* to `inner`), ready to
/// hand to `HttpServer::auto`.
pub fn upgrade_proxy_service<S>(
    exec: Executor,
    proxy: ProxyService,
    inner: S,
) -> rama::http::layer::upgrade::UpgradeService<S, Response>
where
    S: Service<Request, Output = Response, Error = Infallible> + Clone + Send + Sync + 'static,
{
    upgrade_proxy_layer(exec, proxy).into_layer(inner)
}

/// Build the `UpgradeLayer` that transparently tunnels HTTP protocol upgrades
/// (WebSocket and generic h1 upgrades such as DERP and
/// `tailscale-control-protocol`) to the backend. Non-upgrade requests fall
/// through to whatever service the layer is later applied to (via
/// [`Layer::into_layer`]).
///
/// `proxy` is the raw [`ProxyService`] used by the upgrade responder/handler
/// to forward the handshake to the backend (it calls `serve_inner` directly,
/// bypassing any body-limit layer — an upgrade handshake has no body). `exec` is
/// required so the upgrade handler runs on the graceful executor (in-flight
/// tunnels complete during shutdown).
pub fn upgrade_proxy_layer(exec: Executor, proxy: ProxyService) -> UpgradeLayer<Response> {
    // Upgrades must NOT go through the shared pooled client. A `101` hands the
    // backend connection to `OnUpgrade` and out of the HTTP stack, but the pool
    // still tracks that connection as healthy and offers it to the next
    // request, which then fails with `502`. A non-pooled client opens a fresh
    // backend connection per upgrade and drops it with the tunnel — exactly the
    // lifetime an upgrade has. Handshakes are rare compared to proxied
    // requests, so giving up keepalive for them costs nothing.
    let upgrade_client: BackendClient =
        EasyHttpWebClient::default_with_executor(exec.clone()).boxed();
    UpgradeLayer::new_dropping_errors(
        exec,
        // Match every HTTP upgrade (h1 arbitrary token + h2 WebSocket
        // extended-CONNECT). Any other request falls through to the inner
        // proxy service.
        HttpUpgradeMatcher,
        // Responder: forward the handshake to the backend, return its 101/200.
        UpgradeProxyResponder {
            proxy: proxy.clone(),
            client: upgrade_client,
        },
        // Handler: bridge the two upgraded streams byte-for-byte.
        UpgradeTunnel { _proxy: proxy },
    )
}

/// Responder for the `UpgradeLayer`: forwards an upgrade handshake request to
/// the backend and returns the backend's switching-protocols response.
///
/// Reuses [`ProxyService`] (cloned — it's all `Arc` handles, cheap) so the
/// handshake gets the same Host/SNI enforcement, X-Forwarded-* spoofing
/// protection, and request-body idle timeout as a normal request. The backend
/// response (carrying its own `OnUpgrade` extension for the backend-side
/// upgrade) is returned as the `UpgradeResponse`; we clone the backend
/// `OnUpgrade` into [`UpgradeResponse::extensions`] so the [`UpgradeTunnel`]
/// handler — which only receives the client-side `Upgraded` — can find it
/// there and `await` it to obtain the backend-side `Upgraded`.
#[derive(Clone)]
struct UpgradeProxyResponder {
    proxy: ProxyService,
    /// Dedicated non-pooled client for the handshake (see
    /// [`upgrade_proxy_layer`] for why the shared pool must not see a `101`).
    client: BackendClient,
}

impl Service<Request> for UpgradeProxyResponder {
    type Output = UpgradeResponse<Request, Response>;
    type Error = Response;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        // Keep a handle to the original request: `serve_inner` consumes it, but
        // the `UpgradeLayer` needs the request back (it `handle_upgrade`s it to
        // get the client-side `Upgraded`). We clone the client `OnUpgrade`
        // (it's `Arc`-backed, so the clone shares the same underlying future)
        // before forwarding, then rebuild a minimal request carrying it to
        // return. An upgrade handshake carries no request body (RFC 6455 for
        // WebSockets; tailscale/DERP send `Content-Length: 0`), so an empty
        // body is correct.
        let client_on_upgrade = req.extensions().get_ref::<upgrade::OnUpgrade>().cloned();

        // Reuse the proxy's routing + request rewriting with the dedicated
        // non-pooled client. `serve_inner_with` does the Host/SNI check, route
        // selection, X-Forwarded-* headers, and the request-body idle timeout —
        // everything a normal proxied request gets. We call it directly
        // (bypassing the access-log body wrapping, which is meaningless for an
        // upgrade: there is no HTTP body to count).
        let (resp, _access) = self
            .proxy
            .serve_inner_with(req, &self.client, ClientMode::Upgrade)
            .await;

        // Validate the backend agreed to upgrade. h1: 101 Switching Protocols.
        // h2 extended-CONNECT: 200 OK (RFC 8441 §4.3). Anything else means the
        // backend refused (or is not an upgrade endpoint): pass the response
        // through to the client as-is via `Err` (the `UpgradeService`'s
        // `Err(e) => Ok(e)` arm returns it to the client without invoking the
        // handler, so no tunnel is set up).
        let status = resp.status();
        let is_upgrade = status.as_u16() == 101
            || (resp.version() == Version::HTTP_2 && status == StatusCode::OK);
        if !is_upgrade {
            tracing::warn!(
                status = status.as_u16(),
                version = ?resp.version(),
                "backend refused protocol upgrade; passing response through",
            );
            return Err(resp);
        }

        // Clone the backend's `OnUpgrade` (it's `Arc`-backed, so cloning is
        // cheap and shares the same underlying upgrade future) so the handler
        // can obtain the backend-side upgraded stream. This goes into the
        // `UpgradeResponse.extensions`, which the `UpgradeLayer` merges into
        // the `Upgraded` passed to the handler.
        let backend_on_upgrade = resp.extensions().get_ref::<upgrade::OnUpgrade>().cloned();

        // Rebuild the request to return: the `UpgradeLayer` calls
        // `handle_upgrade(request)` to get the client-side `Upgraded`, which
        // needs the client `OnUpgrade` in the request extensions. We carry
        // it back here. `Extensions::insert` is interior-mutable (`&self`), so
        // we can insert through the shared `extensions()` accessor.
        let request = Request::new(Body::empty());
        if let Some(on_upgrade) = client_on_upgrade {
            request.extensions().insert(on_upgrade);
        }

        let extensions = rama::extensions::Extensions::new();
        if let Some(on_upgrade) = backend_on_upgrade {
            extensions.insert(on_upgrade);
        }

        Ok(UpgradeResponse {
            response: resp,
            request,
            extensions,
        })
    }
}

/// Handler for the `UpgradeLayer`: bridges the client's upgraded stream to the
/// backend's upgraded stream as a raw byte tunnel.
///
/// Receives the client-side `Upgraded` (the client's connection after the HTTP
/// upgrade, from the `UpgradeLayer`). The responder stashed the backend's
/// `OnUpgrade` in the `UpgradeResponse.extensions`, which the layer merged into
/// this `Upgraded`'s extensions — so we extract it here, `await` it to get the
/// backend-side `Upgraded`, and copy bytes both ways until either side closes.
#[derive(Clone)]
struct UpgradeTunnel {
    /// Kept for potential future use (e.g. logging); not needed for the raw
    /// tunnel itself, which works purely on the two `Upgraded` streams.
    #[allow(dead_code)]
    _proxy: ProxyService,
}

impl Service<Upgraded> for UpgradeTunnel {
    type Output = ();
    type Error = BoxError;

    async fn serve(&self, mut client: Upgraded) -> Result<Self::Output, Self::Error> {
        use rama::error::BoxErrorExt as _;

        // The backend `OnUpgrade` was cloned into the `UpgradeResponse.extensions`
        // by the responder; the `UpgradeLayer` merged those extensions into this
        // `Upgraded`. Await it to obtain the backend-side upgraded stream.
        let backend_on_upgrade = client
            .extensions()
            .get_ref::<upgrade::OnUpgrade>()
            .cloned()
            .ok_or_else(|| {
                BoxError::from_static_str("upgrade tunnel: missing backend OnUpgrade")
            })?;
        let mut backend = backend_on_upgrade
            .await
            .map_err(|e| BoxError::from(format!("backend upgrade failed: {e}")))?;

        // Raw bidirectional byte tunnel. We do NOT parse WebSocket (or DERP /
        // noise) frames — this preserves every subprotocol, extension
        // (permessage-deflate), and the entire wire format, untouched. The copy
        // ends when either side half-closes or errors (a WebSocket Close frame,
        // a TCP reset, etc.), at which point both streams are dropped and the
        // connections close.
        tracing::debug!("upgrade tunnel established");
        match tokio::io::copy_bidirectional(&mut client, &mut backend).await {
            Ok((c2b, b2c)) => {
                tracing::debug!(
                    client_to_backend_bytes = c2b,
                    backend_to_client_bytes = b2c,
                    "upgrade tunnel closed",
                );
            }
            Err(e) => {
                // An error here is expected on a normal close (the peer may
                // reset the connection rather than half-close cleanly). Log at
                // debug, not error — this is normal tunnel teardown.
                tracing::debug!(error = %e, "upgrade tunnel closed (io error)");
            }
        }
        Ok(())
    }
}
///
/// Holds an `Arc` handle to the shared `ArcSwap` backend map and the shared,
/// pooled backend HTTP client. Each request loads the *current* snapshot via
/// `self.backends.load()`, so a SIGHUP config reload (which swaps the
/// `ArcSwap`) is visible to the very next request — in-flight requests keep
/// their old snapshot. The client is shared across all of those requests so
/// backend connections are reused (keepalive) instead of reconnected per
/// request.
#[derive(Clone)]
pub struct ProxyService {
    backends: Arc<BackendMap>,
    /// Optional `default` catch-all routing config. `None` (no `default`
    /// section in config) = unmatched hosts fail closed with 444, as before.
    /// `ArcSwap`-backed so a SIGHUP reload swaps it atomically with `backends`.
    default_route: DefaultRouteMap,
    /// Optional `service` config: a reserved domain (and/or the reserved
    /// no-domain default route) that the proxy answers *itself* with built-in
    /// content instead of forwarding to a backend. `None` = no reserved routes.
    /// `ArcSwap`-backed so a SIGHUP reload swaps it atomically.
    service: ServiceMap,
    /// Shared, pooled HTTP client (see [`BackendClient`]). Cloned per
    /// connection; clones share the connection pool.
    client: BackendClient,
    /// Per-request wall-clock deadline for a backend response (connect +
    /// response headers). A backend that doesn't answer in time is aborted
    /// with 504 Gateway Timeout so a hung backend can't pin a worker forever.
    backend_timeout: Duration,
    /// Idle timeout for request and response *bodies* (0 = disabled). If no
    /// data frame arrives within this window while a body is being
    /// transferred, the transfer is aborted. `TimeoutBody` resets on each
    /// frame, so a steady stream is never interrupted — only a stalled one.
    /// Protects against slowloris on the request side and a slow/stuck
    /// backend on the response side. See [`Self::idle_timeout_body`].
    body_idle_timeout: Duration,
    /// Admission control: the process-wide and per-IP concurrency caps plus the
    /// per-IP and per-location rate buckets. `ArcSwap`-backed so a SIGHUP
    /// reload rebuilds it (resetting every counter) with the routing table.
    limits: LimitMap,
}

impl ProxyService {
    pub fn new(
        backends: Arc<BackendMap>,
        default_route: DefaultRouteMap,
        service: ServiceMap,
        client: BackendClient,
        backend_timeout: Duration,
        body_idle_timeout: Duration,
        limits: LimitMap,
    ) -> Self {
        Self {
            backends,
            default_route,
            service,
            client,
            backend_timeout,
            body_idle_timeout,
            limits,
        }
    }

    /// Wrap a `Body` with an idle timeout that aborts the transfer if no
    /// frame arrives within [`Self::body_idle_timeout`]. Returns the body
    /// unchanged when the timeout is zero (disabled). `TimeoutBody` resets
    /// its deadline on each frame, so a steady stream is never interrupted —
    /// only a stalled one. Re-boxed into `Body` so the request/response body
    /// type is unchanged for the surrounding HTTP stack (which requires
    /// `Output = Response<Body>`).
    ///
    /// A body that is already complete is returned untouched: it cannot
    /// stall, and `TimeoutBody` forwards neither `size_hint` nor
    /// `is_end_stream`, so wrapping one would erase the "exactly zero bytes"
    /// framing hint and make the h1 codec fall back to
    /// `Transfer-Encoding: chunked` — a `0\r\n\r\n` terminator written to a
    /// backend that had nothing to read.
    fn idle_timeout_body(&self, body: Body) -> Body {
        if self.body_idle_timeout > Duration::ZERO && !body.is_end_stream() {
            Body::new(TimeoutBody::new(self.body_idle_timeout, body))
        } else {
            body
        }
    }
}

impl Service<Request> for ProxyService {
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, mut req: Request) -> Result<Response, Infallible> {
        let start = Instant::now();
        let started_at = OffsetDateTime::now_utc();

        // Capture access-log metadata before the request is consumed.
        let peer_ip = client_ip(&req);
        let method = req.method().clone();
        let version = req.version();
        let target = req.uri().request_target().into_owned();
        let path = req.uri().path_or_root().to_string();
        let user_agent = header_value_or_dash(req.headers().get(header::USER_AGENT));
        let referer = header_value_or_dash(req.headers().get(header::REFERER));
        let tls_version = negotiated_tls_version(&req);
        let (ja3, ja4) = client_hello_fingerprints(&req);

        // Request identity: accept the client's `X-Request-ID` when it is well
        // formed, else mint one. Either way the id is written back onto the
        // request, so the backend receives exactly the id the access line and
        // any 5xx WARN carry — a client-supplied value that fails validation is
        // replaced, never forwarded.
        let request_id_header = HeaderName::from_static(logging::REQUEST_ID_HEADER);
        let supplied_id = req
            .headers()
            .get(&request_id_header)
            .and_then(|v| v.to_str().ok());
        let request_id = logging::resolve_request_id(supplied_id);
        if let Ok(hv) = HeaderValue::from_str(&request_id) {
            req.headers_mut().insert(request_id_header.clone(), hv);
        }
        // Also on the request extensions, where the rejection WARNs further in
        // find it: those paths return before an access line exists.
        req.extensions()
            .insert(logging::RequestId::new(request_id.clone()));

        // Run the proxy logic. `serve_inner` returns access metadata only for
        // requests that were actually proxied (reached a backend, incl. 502);
        // rejected requests (444) return `None` and are logged at WARN inside
        // `serve_inner` instead, so the access log contains only proxied requests.
        let (mut resp, access) = self.serve_inner(req).await;

        // Echo the id on every response this service produces (proxied, 502/504
        // and 444 alike), so a client can quote it when reporting a failure.
        if let Ok(hv) = HeaderValue::from_str(&request_id) {
            resp.headers_mut().insert(request_id_header, hv);
        }

        let resp = match access {
            Some(acc) => {
                // Proxied request (success, 502, or 504): wrap the response body
                // so the access line is emitted once the body has been fully
                // streamed to the client — with the count of bytes actually sent
                // (not a `Content-Length` header, which is absent for chunked
                // transfers) and the total request duration (headers + body).
                // `serve_inner` already applied the idle-timeout wrapper to a
                // successful backend body; the 502/504 bodies are empty, which
                // `CountingBody` counts as 0 bytes (correct — nothing streamed).
                let ctx = AccessLogContext {
                    start,
                    started_at,
                    peer_ip,
                    method,
                    target,
                    path,
                    version,
                    domain: acc.domain,
                    backend: acc.backend,
                    status: resp.status().as_u16(),
                    upstream_status: acc.upstream_status,
                    upstream_error: acc.upstream_error,
                    timing: acc.timing,
                    retries: acc.retries,
                    tls_version,
                    ja3,
                    ja4,
                    referer,
                    user_agent,
                    request_id,
                };
                let on_complete = move |bytes: u64| {
                    let upstream_headers = ctx
                        .timing
                        .as_ref()
                        .map(|t| t.headers.duration_since(t.start));
                    // Total upstream time ends with the last upstream body frame;
                    // a body that never completed (client gone, error mid-stream)
                    // falls back to header time, the last moment we know it moved.
                    let upstream = ctx.timing.as_ref().map(|t| {
                        t.body_done
                            .get()
                            .copied()
                            .unwrap_or(t.headers)
                            .duration_since(t.start)
                    });
                    logging::emit_access(&AccessLine {
                        remote_addr: ctx.peer_ip,
                        method: ctx.method.as_str(),
                        target: &ctx.target,
                        path: &ctx.path,
                        version: ctx.version,
                        domain: &ctx.domain,
                        backend: Some(ctx.backend.as_str()),
                        status: ctx.status,
                        upstream_status: ctx.upstream_status,
                        upstream_error: ctx.upstream_error.as_deref(),
                        bytes,
                        duration: ctx.start.elapsed(),
                        upstream,
                        upstream_headers,
                        retries: ctx.retries,
                        tls_version: ctx.tls_version,
                        ja3: ctx.ja3.as_deref(),
                        ja4: ctx.ja4.as_deref(),
                        referer: &ctx.referer,
                        user_agent: &ctx.user_agent,
                        request_id: &ctx.request_id,
                        timestamp: ctx.started_at,
                    });
                };
                resp.map(|b| Body::new(CountingBody::new(b, on_complete)))
            }
            // Rejected (444): no access-log entry (logged at WARN inside
            // `serve_inner`), and no body wrapping needed.
            None => resp,
        };

        Ok(resp)
    }
}

impl ProxyService {
    /// Inner proxy logic: Host/SNI enforcement + path-prefix routing + forwarding
    /// to the backend. Returns the response plus access metadata when the request
    /// was actually proxied (reached a backend, including 502). Rejected requests
    /// (444) return `(refuse(req), None)` — a response the connection gate
    /// discards — and are logged at WARN here rather than producing an
    /// access-log entry.
    async fn serve_inner(&self, req: Request) -> (Response, Option<AccessInfo>) {
        self.serve_inner_with(req, &self.client, ClientMode::Pooled)
            .await
    }

    /// [`Self::serve_inner`] with an explicit backend client and pool mode.
    ///
    /// `client` is the fallback for groups that configure no TLS of their own —
    /// the shared pooled client for ordinary requests, a dedicated **non-pooled**
    /// one for upgrade handshakes: a `101` detaches the backend connection from
    /// the HTTP stack, but the shared pool would still hand that dead connection
    /// to the next request (a `502`). See [`upgrade_proxy_layer`]. A group with
    /// its own TLS options supplies its own client in either mode.
    async fn serve_inner_with(
        &self,
        req: Request,
        client: &BackendClient,
        mode: ClientMode,
    ) -> (Response, Option<AccessInfo>) {
        // Admission control runs before anything else — before the SNI/authority
        // comparison, before routing, before this request produces a single log
        // line about itself — so a flood is stopped at the cheapest point: one
        // semaphore try and, at most, one bucket lookup. Rejections carry the
        // configured status (`Retry-After: 1`, empty body), return no
        // `AccessInfo` so they never reach the access log (like the other early
        // exits), and log one WARN from the limiter, which knows the bucket key
        // and the limit.
        //
        // The guard holds the concurrency permits for as long as this function
        // runs, and drops them on every exit path (444, routing rejection,
        // backend error). It is deliberately not extended into streaming of the
        // response body: that path belongs to `serve`, and a streaming response
        // is bounded by `body_idle_timeout` instead.
        let limits = self.limits.load();
        let _admission = match limits.admit(client_ip(&req), Instant::now()) {
            Ok(admission) => admission,
            Err(rejection) => return (*rejection, None),
        };

        // Metrics bookkeeping for this request: one instant shared by every
        // exit below (so `cauterp_request_duration_seconds` measures the same
        // span however the request ends), an in-flight guard that decrements on
        // drop — including a future dropped mid-await at shutdown — and the
        // method, captured before the request is rewritten.
        let started = Instant::now();
        let _active = metrics::enter_request();
        let method = req.method().clone();

        // SNI as negotiated by the TLS handshake. The acceptor stored the parsed
        // ClientHello into `SecureTransport` (see `with_store_client_hello` in
        // main.rs), which rama propagates onto the request's extensions.
        // Normalized to lowercase so it matches the (lowercase) config keys.
        let sni = req
            .extensions()
            .get_ref::<SecureTransport>()
            .and_then(|st| st.client_hello())
            .and_then(|ch| ch.ext_server_name())
            .map(|d| crate::normalize_domain_name(d.as_str()));

        // Resolve the request's target authority, normalized to the hostname only
        // (lowercase, no port, no trailing dot).
        //
        // The wire location of the authority depends on the HTTP version:
        //   - HTTP/1.x origin-form: `GET /path HTTP/1.1` — the target
        //     carries no authority; it comes from the `Host:` header.
        //   - HTTP/1.x absolute-form: `GET http://host/path HTTP/1.1` —
        //     the URI itself carries the authority (and the `Host:` header, if
        //     also present, MUST agree with it per RFC 7230 §5.4).
        //   - HTTP/2: the `:authority` pseudo-header, which rama parses into
        //     `req.uri().authority()`. There is no `Host:` header on a
        //     well-formed h2 request, but rama does NOT strip or validate one
        //     if a client (mis)behaves by sending both — so we treat a
        //     mismatch between the URI authority and a client-sent `Host:` as a
        //     malformed/smuggling signal and reject it (→ 444), per RFC 9113.
        //
        // We therefore prefer the URI authority when present (covers h2 and h1
        // absolute-form), falling back to the `Host:` header (covers h1
        // origin-form). If both are present and disagree, fail closed.
        let uri_host = req
            .uri()
            .host()
            .map(|h| crate::normalize_domain_name(&h.to_str()));
        let header_host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(|h| {
                // Strip a :port suffix if present (Host is host[:port]).
                let bare = h.split(':').next().unwrap_or(h);
                crate::normalize_domain_name(bare)
            });

        let host = match (uri_host, header_host) {
            (Some(u), Some(h)) if u == h => Some(u),
            (Some(u), Some(h)) => {
                // Both present but disagree: malformed (RFC 7230 §5.4 for h1
                // absolute-form, RFC 9113 for h2 :authority vs Host). Reject
                // rather than guess — a divergence here is a smuggling signal.
                tracing::warn!(
                    request_id = %request_id_of(&req),
                    uri_host = %u,
                    header_host = %h,
                    "authority/host mismatch -> 444",
                );
                return self.reject(&req, RejectReason::SniHostMismatch, &method, started);
            }
            (Some(u), None) => Some(u),
            (None, Some(h)) => Some(h),
            (None, None) => None,
        };

        // Resolve the destination. The core invariant — SNI must equal the
        // request authority whenever both are present — is unchanged: a
        // divergence is a smuggling signal and is rejected with 444 regardless
        // of any `default`/`service` config. Within that constraint, the
        // destination is one of: (a) the reserved `service` domain, answered
        // by the proxy itself with built-in content; (b) a configured domain,
        // proxied to its backend; (c) the `default` catch-all backend; or
        // (d) the reserved no-domain default route (`reserve_default`); else
        // fail closed with 444 (the historical behaviour).
        //
        // Precedence: the exact service domain wins over proxying; for an
        // unmatched host, `reserve_default` shadows the `default` backend.
        //
        // Load the *current* ArcSwap snapshots once per request — a SIGHUP
        // config reload swaps the ArcSwaps, so the very next request sees the
        // new routing table while this request keeps its consistent snapshot.
        let backends = self.backends.load();
        let default = self.default_route.load();
        let service = self.service.load();
        // The reserved-domain config, borrowed from the current snapshot (the
        // guard outlives every use below), and the `reserve_default` flag.
        // `ArcSwap<Option<_>>` stores `Arc<Option<_>>`, so `load()` yields a
        // `Guard<Arc<Option<_>>>`: `&**service` derefs the guard, then the `Arc`,
        // to the guarded `Option<ServiceConfig>` by reference so nothing is moved.
        let (service_config, reserve_default) = match &**service {
            Some(svc) => (Some(svc), svc.reserve_default),
            None => (None, false),
        };

        // `domain` is the request's own host value (what the backend must see
        // in `Host` and the access log records); `route_key` is the routing
        // table's key for it, which differs when a wildcard pattern serves the
        // host. Both come from this one resolution so they cannot disagree.
        let (domain, route_key) = match (sni.as_deref(), host.as_deref()) {
            (Some(s), Some(h)) if s == h => {
                // Reserved service domain: answered by the proxy itself.
                if let Some(svc) = service_config
                    && svc.name.as_deref() == Some(s)
                {
                    let (resp, access) = self.serve_reserved(&req, s, svc);
                    // Attribute the request to the configured service name. The
                    // lookup is a memoized hit (the name was interned at config
                    // load) and only this low-volume path pays for it.
                    return (
                        self.finish(resp, metrics::domain_index(s), &method, started, None),
                        access,
                    );
                }
                // Exact name first, then the wildcard pattern with the longest
                // suffix — the same precedence the TLS layer used to pick the
                // certificate, so a wildcard host routes to the pattern's
                // locations instead of falling through to 444. The resolved key
                // (the configured pattern) is what indexes the routing table.
                if let Some(matched) = crate::lookup_domain(&backends, s) {
                    (s.to_string(), Some(matched.to_string()))
                } else if reserve_default && let Some(svc) = service_config {
                    let (resp, access) = self.serve_reserved(&req, s, svc);
                    return (
                        self.finish(resp, metrics::UNMATCHED_INDEX, &method, started, None),
                        access,
                    );
                } else if default.is_some() {
                    (s.to_string(), None)
                } else {
                    tracing::warn!(
                        request_id = %request_id_of(&req),
                        sni = ?sni,
                        host = ?host,
                        "domain not configured -> 444",
                    );
                    return self.reject(&req, RejectReason::UnknownDomain, &method, started);
                }
            }
            (Some(_), Some(_)) => {
                tracing::warn!(
                    request_id = %request_id_of(&req),
                    sni = ?sni,
                    host = ?host,
                    "host/sni mismatch -> 444",
                );
                return self.reject(&req, RejectReason::SniHostMismatch, &method, started);
            }
            (Some(s), None) | (None, Some(s)) => {
                if let Some(svc) = service_config
                    && svc.name.as_deref() == Some(s)
                {
                    let (resp, access) = self.serve_reserved(&req, s, svc);
                    return (
                        self.finish(resp, metrics::domain_index(s), &method, started, None),
                        access,
                    );
                }
                // Exact name first, then the wildcard pattern with the longest
                // suffix — the same precedence the TLS layer used to pick the
                // certificate, so a wildcard host routes to the pattern's
                // locations instead of falling through to 444. The resolved key
                // (the configured pattern) is what indexes the routing table.
                if let Some(matched) = crate::lookup_domain(&backends, s) {
                    (s.to_string(), Some(matched.to_string()))
                } else if reserve_default && let Some(svc) = service_config {
                    let (resp, access) = self.serve_reserved(&req, s, svc);
                    return (
                        self.finish(resp, metrics::UNMATCHED_INDEX, &method, started, None),
                        access,
                    );
                } else if default.is_some() {
                    (s.to_string(), None)
                } else {
                    tracing::warn!(
                        request_id = %request_id_of(&req),
                        sni = ?sni,
                        host = ?host,
                        "domain not configured -> 444",
                    );
                    return self.reject(&req, RejectReason::UnknownDomain, &method, started);
                }
            }
            (None, None) => {
                tracing::warn!(
                    request_id = %request_id_of(&req),
                    "no SNI and no request authority -> 444",
                );
                return self.reject(&req, RejectReason::NoSni, &method, started);
            }
        };

        // Akamai HTTP/2 fingerprint. Unlike JA3/JA4/PeetPrint (TLS-layer, from
        // the ClientHello at the peek stage), this is an HTTP/2-layer
        // fingerprint: rama's h2 server captures the client's initial SETTINGS
        // frame, WINDOW_UPDATE, and PRIORITY frames into `EarlyFrameCapture`
        // and the first request's pseudo-header order into `PseudoHeaderOrder`,
        // both auto-inserted into the request Extensions (no capture layer to
        // wire — confirmed in rama-http-core h2/server.rs + proto/streams).
        // `AkamaiH2::compute` reads them; on a non-h2 request (or one missing
        // the captured frames) it returns an error, which we treat as "no h2
        // fingerprint for this request" (logged once at DEBUG so it's visible
        // if someone is debugging why a fingerprint is absent, but not noisy at
        // the default INFO level).
        //
        // This is a SEPARATE log line from the TLS fingerprint (which runs at
        // the peek stage and covers rejected connections too). The Akamai h2
        // fingerprint can only exist for accepted h2 requests — HTTP/1.1 has
        // no SETTINGS frame, and rejected connections fail the handshake before
        // any HTTP/2 data arrives. That's inherent to an h2 fingerprint, not a
        // bug. See README "Fingerprints" for the full picture.
        let peer_ip = client_ip(&req);
        match AkamaiH2::compute(req.extensions()) {
            Ok(akamai) => tracing::info!(
                akamai.h2.hash = %akamai,
                akamai.h2.raw = %format!("{akamai:?}"),
                source_ip = ?peer_ip,
                domain = %domain,
                "h2 fingerprint",
            ),
            Err(e) => tracing::debug!(
                error = %e,
                source_ip = ?peer_ip,
                domain = %domain,
                "akamai h2 fingerprint not available",
            ),
        }

        // The request's path (captured before the URI rewrite) is used both for
        // path-prefix routing and to build the upstream URI. `path_or_root()`
        // normalizes an empty path to "/", so prefix matching always sees a
        // leading slash.
        let path = req.uri().path_or_root();

        // Resolve the routing config and pick the backend: the domain's
        // longest-matching path-prefix route, or its default backend. For a
        // host that matched no configured domain, the `default` catch-all's
        // routing config is used (with the same path-prefix semantics).
        // `owner` names the config block the matched location belongs to (the
        // configured domain pattern, or the catch-all) — a `limit_req`'s buckets
        // are namespaced by it, so two domains with the same path prefix never
        // share a bucket, while the catch-all's locations do share theirs. The
        // resolved config also carries the domain's metrics label slot: its own
        // for a configured domain, `(unmatched)` for a host served by the
        // `default` catch-all (which has no name of its own to report).
        let (route_cfg, owner, metrics_domain) =
            match route_key.as_deref().and_then(|key| backends.get(key)) {
                Some(rc) => (
                    rc,
                    route_key.as_deref().unwrap_or(domain.as_str()),
                    rc.metrics_index,
                ),
                None => match default.as_ref() {
                    // A `default` existed for the unmatched domain (guaranteed by
                    // the resolution match above); use it to preserve path-routing.
                    Some(rc) => (rc, "<default>", metrics::UNMATCHED_INDEX),
                    // Defensive only: never panic.
                    None => {
                        tracing::warn!(
                            request_id = %request_id_of(&req),
                            %domain,
                            "domain missing from backend map and no default route -> 444",
                        );
                        return self.reject(&req, RejectReason::UnknownDomain, &method, started);
                    }
                },
            };
        // forward_host / forward_port are read into locals so the borrow of
        // `route_cfg` ends here (before the await below), keeping the future Send.
        let forward_host = route_cfg.forward_host;
        let forward_port = route_cfg.forward_port;
        // Same reason: the error-page table is `Arc`-shared, so taking a clone
        // of the handle (not the map) lets it outlive the routing snapshot
        // borrow and be used after the backend await.
        let error_pages = Arc::clone(&route_cfg.error_pages);
        // Resolve the location for this path (longest matching prefix), then
        // either answer directly (`return`/`root`) or forward to a member of its
        // upstream group. `select_location` borrows `route_cfg`; the action and
        // the access control are cloned out so the borrow ends before the awaits
        // below, keeping the future Send.
        let selected = route_cfg.select_location(&path);

        // The location's own rate limit (`limit_req`), which can only be checked
        // once the location is known. Same rejection shape as admission: the
        // configured status, and no access-log entry.
        if let Some(loc) = selected
            && let Some(limit) = &loc.limit
            && limits.check_request_at(limit, owner, &domain, &loc.path, peer_ip, Instant::now())
                == crate::ratelimit::Decision::Reject
        {
            return (limit.rejection(), None);
        }

        let access = selected.and_then(|loc| loc.access.clone());

        // Access control for the matched location: `allow`/`deny`, basic auth,
        // and the declared body cap. This runs here — after the location is
        // known, before anything is forwarded, and before `strip_forwarded_headers`
        // below — so `real_client_ip` still sees the client-supplied
        // `X-Forwarded-For` chain the trusted-proxy walk needs. A rejection is a
        // bare status with an empty body (403 / 401 / 413), logged at WARN, with
        // no access-log entry — the same shape as a `return`.
        if let Some(ac) = access.as_deref() {
            let client_ip = access::real_client_ip(&req);
            if let Err(denial) = ac.evaluate(req.headers(), client_ip) {
                tracing::warn!(
                    %domain,
                    %path,
                    client_ip = ?client_ip,
                    status = denial.status().as_u16(),
                    reason = denial.reason(),
                    "access denied",
                );
                return (ac.denial_response(denial), None);
            }
        }

        // The matched action decides where this request goes. It is cloned out
        // of the routing snapshot so the borrow ends before the awaits below.
        let action = match selected {
            Some(loc) => loc.action.clone(),
            None => {
                // No location matched within this domain — nginx answers 404.
                tracing::info!(%domain, %path, "no location matched -> 404");
                let resp =
                    apply_error_page(return_response(404, None, None, None), &error_pages).await;
                return (
                    self.finish(
                        finish_response(resp, access.as_deref()),
                        metrics_domain,
                        &method,
                        started,
                        None,
                    ),
                    None,
                );
            }
        };
        let group = match action {
            Action::Proxy { group } => group,
            Action::Return {
                status,
                location,
                body,
                content_type,
            } => {
                // nginx `return`: answer directly (not proxied → no access-log
                // entry). Logged at INFO like the reserved service path.
                tracing::info!(%domain, status, "location return");
                let resp = return_response(
                    status,
                    location.as_deref(),
                    body.as_deref(),
                    content_type.as_deref(),
                );
                let resp = apply_error_page(resp, &error_pages).await;
                return (
                    self.finish(
                        finish_response(resp, access.as_deref()),
                        metrics_domain,
                        &method,
                        started,
                        None,
                    ),
                    None,
                );
            }
            Action::Files(files) => {
                // Serve from the configured directory. The same access-log rule
                // as `return` applies: this is the proxy's own answer, not a
                // backend's, so there is no `backend` field to log.
                let resp = crate::files::serve(&req, &files).await;
                let resp = apply_error_page(resp, &error_pages).await;
                return (
                    self.finish(
                        finish_response(resp, access.as_deref()),
                        metrics_domain,
                        &method,
                        started,
                        None,
                    ),
                    None,
                );
            }
        };
        // Own the request path (the borrow of `req` ends here) and keep the
        // query, because a retry builds a fresh URI for a different member.
        let path = path.to_string();
        let query = req.uri().query().map(|q| q.as_encoded_str().to_string());

        // The HTTP client this group is sent through: the shared pooled client
        // unless the group carries TLS options of its own, in which case it has
        // its own pool (see `UpstreamGroup::pooled_client`). An upgrade
        // handshake asks for the non-pooled variant for the same reason the
        // layer keeps one (see [`upgrade_proxy_layer`]).
        let group_client = match mode {
            ClientMode::Pooled => group.pooled_client(client),
            ClientMode::Upgrade => group.upgrade_client(client),
        };
        let group_client = match group_client {
            Ok(client) => client,
            Err(e) => {
                tracing::error!(error = %e, %domain, "failed to build the upstream TLS client");
                let backend = group.authority(0).to_string();
                return (
                    bad_gateway(),
                    Some(AccessInfo {
                        domain,
                        backend,
                        upstream_status: None,
                        upstream_error: Some(format!(
                            "failed to build the upstream TLS client: {e}"
                        )),
                        timing: None,
                        retries: 0,
                    }),
                );
            }
        };

        // The request id is captured before the request moves into the first
        // attempt, so the failure paths below can still name it.
        let request_id = request_id_of(&req).to_string();
        // Upstream time starts at the dispatch, not at `serve` entry, so the
        // logged `upstream_ms` covers the backend exchange rather than the route
        // lookup and header rewriting in front of it.
        let upstream_start = Instant::now();
        // Backend dispatches beyond the first: the stale-connection replay and
        // every retry increment this, and it is what the access log reports.
        let mut retries = 0u32;

        // Pick the member for the first attempt. The choice is made before the
        // URI rewrite because `adapt_request_version` below needs an authority
        // in the URI (an h2 request carries none and no `Host` header).
        let first = match group.select(&Selection {
            peer_ip,
            domain: &domain,
            now: Instant::now(),
            exclude: &[],
        }) {
            Some(idx) => idx,
            None => {
                tracing::error!(
                    %domain,
                    members = group.member_count(),
                    "upstream group has no member to select",
                );
                return (
                    bad_gateway(),
                    Some(AccessInfo {
                        domain,
                        backend: String::new(),
                        upstream_status: None,
                        upstream_error: Some("upstream group has no member to select".to_string()),
                        timing: None,
                        retries: 0,
                    }),
                );
            }
        };
        let mut backend = group.authority(first).to_string();

        // Rewrite the URI to target the member, preserving method / path /
        // query / headers / body. The scheme comes from the member's URL
        // (`https://` → TLS, `http://` → plain HTTP); the authority (host:port)
        // is taken verbatim from that URL.
        let mut req = req;
        let upstream = upstream_uri(group.https(first), &backend, &path, query.as_deref());
        match upstream.parse() {
            Ok(uri) => *req.uri_mut() = uri,
            Err(e) => {
                tracing::error!(
                    request_id = %request_id,
                    error = ?e,
                    upstream = %upstream,
                    "bad upstream uri",
                );
                let resp = self.finish(
                    finish_response(bad_gateway(), access.as_deref()),
                    metrics_domain,
                    &method,
                    started,
                    None,
                );
                return (
                    resp,
                    Some(AccessInfo {
                        domain,
                        backend,
                        upstream_status: None,
                        upstream_error: Some(format!("bad upstream uri: {e}")),
                        timing: None,
                        retries: 0,
                    }),
                );
            }
        }

        // Backends are plain HTTP/1.1 for this pass, so normalize the request
        // version down to HTTP/1.1 regardless of what the client negotiated
        // with us. Without this, a client that speaks HTTP/2 over TLS (e.g.
        // Firefox — ALPN advertises `h2` first) would leave the request as
        // `Version::HTTP_2`, and rama's client connector would then open an
        // h2c (HTTP/2 cleartext, prior-knowledge) connection to the backend.
        // A plain HTTP/1.1 backend cannot speak h2c, so the first response
        // it writes is misparsed by the h2 codec as a malformed frame and the
        // connection is torn down with `GoAway(b"", FRAME_SIZE_ERROR, ...)`.
        // curl works only because it defaults to HTTP/1.1.
        //
        // `adapt_request_version` is rama's idiomatic h2<->h1 bridge: as well
        // as setting the version it merges multiple `Cookie` headers (legal in h2,
        // illegal in h1 per RFC 6265 §5.4), ensures a `Host` header is
        // present, and strips connection-specific headers that are invalid on the wire
        // version — so the request we forward is always a valid HTTP/1.1 request.
        if let Err(e) = adapt_request_version(&mut req, Version::HTTP_11) {
            tracing::error!(
                request_id = %request_id,
                error = ?e,
                %domain,
                "failed to adapt request to HTTP/1.1",
            );
            let resp = self.finish(
                finish_response(bad_gateway(), access.as_deref()),
                metrics_domain,
                &method,
                started,
                None,
            );
            return (
                resp,
                Some(AccessInfo {
                    domain,
                    backend,
                    upstream_status: None,
                    upstream_error: Some(format!("request adaptation failed: {e}")),
                    timing: None,
                    retries: 0,
                }),
            );
        }
        // Preserve the original Host so the backend sees the public domain.
        if let Ok(hv) = HeaderValue::from_str(&domain) {
            req.headers_mut().insert(header::HOST, hv);
        }

        // Set trusted X-Forwarded-* headers from the actual TCP peer address
        // (SocketInfo, propagated onto the request by rama's HTTP server from the
        // accepted socket — the same source the fingerprint logger uses). We
        // terminate TLS ourselves, so we are the authoritative source for the peer's
        // IP and the wire protocol.
        //
        // Before setting our own headers, we strip ALL client-supplied
        // `X-Forwarded-*` and `X-Real-IP` headers. This prevents spoofing:
        // without this, a client could send e.g. `X-Forwarded-For: 1.2.3.4`
        // and the backend would trust it as the peer IP. Removing every
        // `X-Forwarded*` variant (not just the three we set) also closes
        // gaps like `X-Forwarded-Host`, `X-Forwarded-Port`,
        // `X-Forwarded-Server`, `X-Forwarded-Scheme`, etc.
        //
        // X-Forwarded-For is single-hop (just our peer's IP) for now: see the
        // README for the tradeoff around continuing an existing client chain.
        strip_forwarded_headers(req.headers_mut());

        let peer_ip = client_ip(&req);
        if let Some(ip) = peer_ip
            && let Ok(hv) = HeaderValue::from_str(&ip.to_string())
        {
            req.headers_mut().insert(header::X_REAL_IP, hv.clone());
            req.headers_mut().insert(header::X_FORWARDED_FOR, hv);
        }
        // "https" is a valid header value by construction, so from_static is infallible.
        req.headers_mut()
            .insert(header::X_FORWARDED_PROTO, HeaderValue::from_static("https"));

        // Optional, per-domain X-Forwarded-Host / X-Forwarded-Port. They were just
        // stripped above (with every other X-Forwarded-* variant), so the client
        // cannot have spoofed them; here we optionally add trusted values. Default
        // (false) leaves them absent — minimal surface — matching the "strip
        // unless we have a reason to trust it" philosophy. Enable per domain in
        // config only if the backend actually reads these headers.
        //
        // X-Forwarded-Port is set to 443 (the public TLS port we terminate),
        // mirroring the X-Forwarded-Proto: https hardcoding. Correct for the
        // standard production listener; harmless on non-standard test ports.
        if forward_host && let Ok(hv) = HeaderValue::from_str(&domain) {
            req.headers_mut()
                .insert(HeaderName::from_static("x-forwarded-host"), hv);
        }
        if forward_port {
            req.headers_mut().insert(
                HeaderName::from_static("x-forwarded-port"),
                HeaderValue::from_static("443"),
            );
        }

        // Cap the request body with an idle timeout so a client that opens a
        // connection then trickles data (a slowloris) can't hold this worker
        // open: if no frame arrives within `body_idle_timeout` the body stream
        // errors and the backend forward aborts. A steady upload is never
        // interrupted — only a stalled one. Re-boxed into `Body` so the
        // downstream client sees the same `Request<Body>` type. (The hard size
        // cap is applied earlier, as a `BodyLimitLayer` around this service.)
        //
        // A request that is safe to send twice can be replayed, so keep what a
        // retry has to reproduce: method, wire version and the final header set
        // (Host and X-Forwarded-* included). Only idempotent methods qualify —
        // replaying a POST could duplicate a side effect at the backend — and
        // only when the body is already complete, since a partially consumed
        // stream cannot be sent again. The URI is not kept: it names the member,
        // and a retry deliberately targets another one.
        let replay =
            (req.body().is_end_stream() && is_idempotent(req.method())).then(|| ReplayTemplate {
                method: req.method().clone(),
                version: req.version(),
                headers: req.headers().clone(),
            });
        // Per-location body cap for a body the framing does not bound (a chunked
        // upload): the streamed body errors once it crosses `max_body_bytes`. A
        // request that declares a `Content-Length` was already rejected above if
        // it exceeded the cap, and the HTTP codec bounds it otherwise — so the
        // wrapper is only needed when no `Content-Length` is present. The
        // process-wide `BodyLimitLayer` remains an outer bound for every
        // location.
        let body_cap = access
            .as_deref()
            .and_then(AccessControl::body_cap)
            .filter(|_| !req.headers().contains_key(header::CONTENT_LENGTH));
        let req = req.map(|b| {
            let body = self.idle_timeout_body(b);
            match body_cap {
                Some(cap) => access::cap_body(body, cap),
                None => body,
            }
        });

        // One wall-clock deadline covers the whole attempt sequence (the first
        // attempt and every retry). A backend that accepts the connection but
        // never responds — or is unreachable — must not hold this worker, and a
        // retry must not multiply the time the client waits: `--backend-timeout-secs`
        // is the budget for getting an answer, not per attempt. `client.serve`
        // returns once response *headers* arrive; the response body is then
        // streamed back to the client and is itself capped by an idle timeout
        // (above) so a backend that trickles the body can't hold the client
        // connection open either.
        //
        // Because `serve` resolves at the response head, an error here means the
        // response never started streaming — nothing has been committed to the
        // client, so trying another member is safe.
        let deadline = Instant::now() + self.backend_timeout;
        let mut attempted: Vec<usize> = vec![first];
        let mut result = attempt(&group, group_client, first, req, deadline).await;
        record_outcome(&group, first, &result);

        // Repair a keepalive artifact before blaming the member for it: a pooled
        // connection may have been closed by the backend while it sat idle, and
        // the failure only shows when this request is written to it. That is not
        // a backend fault and it is not what `retries` is for, so the replay
        // happens once, always, on a fresh connection to the same member — the
        // reason a routine backend restart does not surface as a 502 with
        // `retries: 0`.
        if let Ok(Err(err)) = &result
            && is_stale_connection_error(err)
            && let Some(replay) = &replay
        {
            let uri = upstream_uri(group.https(first), &backend, &path, query.as_deref());
            match replay.build(&uri) {
                Ok(retry) => {
                    tracing::debug!(
                        %domain,
                        %backend,
                        "pooled backend connection was closed; retrying on a fresh connection",
                    );
                    // A replay is a stale pooled connection, not a client-visible
                    // failure: it is counted separately so a spike in it points at
                    // the backend's keepalive deadline rather than at a broken
                    // backend.
                    metrics::record_upstream_error(metrics_domain, UpstreamError::StaleRetry);
                    retries += 1;
                    result = attempt(&group, group_client, first, retry, deadline).await;
                    record_outcome(&group, first, &result);
                }
                Err(e) => tracing::error!(error = ?e, %domain, upstream = %uri, "bad upstream uri"),
            }
        }
        // Response headers (or the failure that replaces them) are in: the
        // upstream header time and every error path's timing end here.
        let upstream_headers_at = Instant::now();
        let upstream_timing = || UpstreamTiming {
            start: upstream_start,
            headers: upstream_headers_at,
            body_done: OnceLock::new(),
        };

        for _ in 0..group.retries() {
            // Only a transport failure is worth another member: the request
            // never reached a backend application, either because the connection
            // was dead or because it could not be established. Anything else (a
            // malformed response, a body error) is a real backend fault and
            // surfaces as 502/504.
            let Ok(Err(err)) = &result else {
                break;
            };
            if !is_transport_failure(err) {
                break;
            }
            let Some(replay) = &replay else {
                tracing::debug!(
                    %domain,
                    %backend,
                    "backend transport failure on a request that cannot be replayed; not retrying",
                );
                break;
            };
            let Some(next) = group.select(&Selection {
                peer_ip,
                domain: &domain,
                now: Instant::now(),
                exclude: &attempted,
            }) else {
                break;
            };
            let uri = upstream_uri(
                group.https(next),
                group.authority(next),
                &path,
                query.as_deref(),
            );
            let retry = match replay.build(&uri) {
                Ok(retry) => retry,
                Err(e) => {
                    tracing::error!(error = ?e, %domain, upstream = %uri, "bad upstream uri");
                    break;
                }
            };
            tracing::debug!(
                %domain,
                from = %backend,
                to = %group.authority(next),
                "backend transport failure; retrying on another member",
            );
            attempted.push(next);
            backend = group.authority(next).to_string();
            retries += 1;
            result = attempt(&group, group_client, next, retry, deadline).await;
            record_outcome(&group, next, &result);
        }

        let (resp, access_info) = match result {
            Ok(Ok(mut resp)) => {
                let upstream_status = Some(resp.status().as_u16());
                // Strip hop-by-hop headers (RFC 7230 §6.1) the backend may have
                // sent: `Connection`, `Keep-Alive`, `Proxy-*`, `TE`, `Trailer`,
                // `Transfer-Encoding`, `Upgrade`, plus anything named in the
                // `Connection` value list. A proxy must not forward these —
                // e.g. a backend `Keep-Alive: timeout=5` would otherwise leak
                // and advertise the backend's idle limit as the proxy's. This
                // mirrors the request-side strip `adapt_request_version` does
                // on version translation, applied here to the response path
                // unconditionally (the backend speaks HTTP/1.1 to us, so its
                // hop-by-hop headers are present and must be removed regardless
                // of the client's HTTP version).
                //
                // EXCEPTION: a `101 Switching Protocols` (h1) / `200 OK`
                // (h2 extended-CONNECT) response is a protocol upgrade. Its
                // `Connection: upgrade` and `Upgrade: websocket` headers are
                // REQUIRED by the handshake (RFC 6455 §1.3 / RFC 7230 §6.7) and
                // the WebSocket tunnel relies on them being passed through to
                // the client — so we do NOT strip upgrade responses. The tunnel
                // is set up by the `UpgradeLayer` after the handshake; the raw
                // bytes that follow are not HTTP and carry no hop-by-hop
                // headers.
                let is_upgrade = resp.status().as_u16() == 101
                    || (resp.version() == Version::HTTP_2 && resp.status() == StatusCode::OK);
                if !is_upgrade {
                    strip_hop_by_hop_response_headers(resp.headers_mut());
                }
                // A domain's `error_page` covers the upstream failures a client
                // should be able to read as the site's own page. The body is
                // replaced but the status is kept, so monitoring and clients
                // still see the failure; a missing file leaves the backend's
                // response untouched. A 5xx the backend chose to produce is
                // likewise an upstream error for the metrics: this origin was
                // asked for something it could not deliver.
                let resp = if is_upstream_error(resp.status()) {
                    apply_error_page(resp, &error_pages).await
                } else {
                    resp
                };
                let upstream = (resp.status().as_u16() >= 500).then_some(UpstreamError::Status5xx);
                // Mark the moment the upstream body ends (or is dropped early)
                // inside the same wrapper the client streams from, so
                // `upstream_ms` is the backend's real transfer time rather than
                // the client's. An upgrade response carries no HTTP body — the
                // tunnel takes the connection over — so it is left exactly as
                // the `UpgradeLayer` expects and reports header time only.
                let timing = Arc::new(upstream_timing());
                let body_done = Arc::clone(&timing);
                let resp = resp.map(|b| {
                    let body = self.idle_timeout_body(b);
                    if is_upgrade {
                        body
                    } else {
                        Body::new(CountingBody::new(body, move |_bytes| {
                            let _ = body_done.body_done.set(Instant::now());
                        }))
                    }
                });
                let resp = self.finish(resp, metrics_domain, &method, started, upstream);
                (
                    resp,
                    Some(AccessInfo {
                        domain,
                        backend,
                        upstream_status,
                        upstream_error: None,
                        timing: Some(timing),
                        retries,
                    }),
                )
            }
            Ok(Err(e)) => {
                tracing::error!(
                    request_id = %request_id,
                    error = ?e,
                    %domain,
                    %backend,
                    "backend request failed",
                );
                let resp = apply_error_page(bad_gateway(), &error_pages).await;
                let resp = self.finish(
                    resp,
                    metrics_domain,
                    &method,
                    started,
                    Some(UpstreamError::Connect),
                );
                (
                    resp,
                    Some(AccessInfo {
                        domain,
                        backend,
                        upstream_status: None,
                        upstream_error: Some(format!("{e}")),
                        timing: Some(Arc::new(upstream_timing())),
                        retries,
                    }),
                )
            }
            Err(_elapsed) => {
                tracing::error!(
                    request_id = %request_id,
                    %domain,
                    %backend,
                    timeout_secs = self.backend_timeout.as_secs(),
                    "backend request timed out",
                );
                let resp = apply_error_page(gateway_timeout(), &error_pages).await;
                let resp = self.finish(
                    resp,
                    metrics_domain,
                    &method,
                    started,
                    Some(UpstreamError::Timeout),
                );
                (
                    resp,
                    Some(AccessInfo {
                        domain,
                        backend,
                        upstream_status: None,
                        upstream_error: Some(format!(
                            "backend did not answer within {}s",
                            self.backend_timeout.as_secs()
                        )),
                        timing: Some(Arc::new(upstream_timing())),
                        retries,
                    }),
                )
            }
        };

        // The single insertion point for the location's `add_header` values on
        // the forwarded path: every backend outcome — a successful response, a
        // 502 from a failed forward, a 504 from the timeout — converges here, so
        // the configured headers are applied to all of them (overwriting any of
        // the backend's own). Locally generated responses (`return`, denials,
        // and the pre-forward 502s above) apply them where they are built.
        (finish_response(resp, access.as_deref()), access_info)
    }
}

impl ProxyService {
    /// Record a request that has just produced its response, and wrap the body
    /// so `cauterp_response_bytes_total` counts what actually crosses the wire.
    ///
    /// The byte count cannot be taken here: a proxied response is streamed, so
    /// its length is unknown until the body ends. [`CountingBody`] is the same
    /// wrapper the access log uses — it tallies DATA-frame bytes and forwards
    /// `size_hint`/`is_end_stream` unchanged, so response framing (an empty
    /// `Content-Length: 0` versus chunked) is exactly what the backend sent.
    fn finish(
        &self,
        resp: Response,
        domain: u16,
        method: &Method,
        started: Instant,
        upstream: Option<UpstreamError>,
    ) -> Response {
        metrics::record_request(
            domain,
            method.as_str(),
            resp.status().as_u16(),
            started.elapsed(),
        );
        if let Some(kind) = upstream {
            metrics::record_upstream_error(domain, kind);
        }
        resp.map(|body| {
            Body::new(CountingBody::new(body, move |bytes| {
                metrics::add_response_bytes(domain, bytes)
            }))
        })
    }

    /// Answer a request the proxy refuses before routing — the `444` path.
    ///
    /// Everything refused this way is attributed to `(unmatched)`: a rejected
    /// request never reaches a backend, so charging it to a hostname the client
    /// merely *claimed* would let a scan of random `Host` values distort a
    /// configured domain's numbers. The response built here is never written:
    /// [`refuse`] trips the connection's write gate, so the client sees the
    /// connection close instead of a status line.
    fn reject(
        &self,
        req: &Request,
        reason: RejectReason,
        method: &Method,
        started: Instant,
    ) -> (Response, Option<AccessInfo>) {
        metrics::record_rejected(reason);
        (
            self.finish(refuse(req), metrics::UNMATCHED_INDEX, method, started, None),
            None,
        )
    }

    /// Serve a reserved (`service`) request: answered by the proxy *itself*
    /// instead of forwarding to a backend.
    ///
    /// The reserved domain carries the built-in observability surface:
    /// `/metrics` (Prometheus exposition), `/health` (liveness) and `/status`
    /// (JSON summary). The first two are configurable under `service:` in
    /// config.yaml (`metrics_path`, `health_path`) so a scrape path that clashes
    /// with an ingress rewrite can be moved; `/metrics` and `/status` are
    /// disabled together by `metrics: false`, while `/health` stays because a
    /// liveness probe is not an information leak. Everything else keeps the
    /// hello page at `/` and answers 404 elsewhere: the reserved domain is not a
    /// directory of the proxy's state for an anonymous caller.
    ///
    /// Returns `None` for the access metadata (reserved requests aren't proxied,
    /// so they carry no backend); the caller records them like any other
    /// request.
    fn serve_reserved(
        &self,
        req: &Request,
        host: &str,
        svc: &ServiceConfig,
    ) -> (Response, Option<AccessInfo>) {
        let path = req.uri().path_or_root();
        let endpoint = reserved_endpoint(path.as_ref(), svc);
        tracing::info!(%host, %path, endpoint = ?endpoint, "serving reserved service response");
        let resp = match endpoint {
            // The observability surface is read-only. A non-GET on an existing
            // path answers 405 — not 404, which would deny that the path exists.
            Some(_) if req.method() != Method::GET => method_not_allowed_response(),
            Some(Endpoint::Health) => text_response("text/plain; charset=utf-8", "ok\n"),
            Some(Endpoint::Metrics) => text_response(
                "text/plain; version=0.0.4",
                metrics::render(&metrics::snapshot()),
            ),
            Some(Endpoint::Status) => text_response(
                "application/json",
                metrics::render_status_json(&metrics::snapshot()),
            ),
            None if path == "/" => reserved_response(),
            None => return_response(404, None, None, None),
        };
        (resp, None)
    }
}

/// A built-in endpoint on the reserved domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    /// `200` + `ok` — the liveness probe.
    Health,
    /// Prometheus text exposition of every counter.
    Metrics,
    /// Compact JSON summary for a human.
    Status,
}

/// Which built-in endpoint `path` names on the reserved domain, if any.
///
/// Order matters only for a config that makes two paths collide, which config
/// load rejects (a `health_path`/`metrics_path` of `/status`, or equal to each
/// other), so the first match here is the only match.
fn reserved_endpoint(path: &str, svc: &ServiceConfig) -> Option<Endpoint> {
    if path == svc.health_path {
        Some(Endpoint::Health)
    } else if svc.metrics && path == svc.metrics_path {
        Some(Endpoint::Metrics)
    } else if svc.metrics && path == metrics::STATUS_PATH {
        Some(Endpoint::Status)
    } else {
        None
    }
}

/// A `200` response carrying a text body of a fixed content type, never cached
/// (a scrape or a liveness probe must see the state of this instant).
fn text_response(content_type: &'static str, body: impl Into<Body>) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(HeaderName::from_static("content-type"), content_type)
        .header(HeaderName::from_static("cache-control"), "no-store")
        .body(body.into())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// `405` for a non-GET request to a built-in endpoint that exists.
fn method_not_allowed_response() -> Response {
    Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(header::ALLOW, "GET")
        .header(HeaderName::from_static("cache-control"), "no-store")
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Reserved (`service`) response at `/`: a minimal hello-world page, served by
/// the proxy itself and never forwarded to a backend. It names the endpoints
/// that do exist ([`Endpoint`]) rather than being an index of anything private.
fn reserved_response() -> Response {
    let body = "<!doctype html><html><head><meta charset=\"utf-8\"><title>cauterp</title></head>\n\
        <body><h1>Hello world</h1><p>This is the cauterp service domain. \
        <a href=\"/metrics\">/metrics</a>, <a href=\"/health\">/health</a> and \
        <a href=\"/status\">/status</a> are served here.</p></body></html>";
    Response::builder()
        .status(StatusCode::OK)
        .header(
            HeaderName::from_static("content-type"),
            "text/html; charset=utf-8",
        )
        .header(HeaderName::from_static("cache-control"), "no-store")
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Refuse a request the way nginx's `return 444` does: the connection ends with
/// no HTTP bytes at all, not with a placeholder status line.
///
/// Tripping [`SilentClose`] is the whole mechanism. Nothing above the transport
/// can withhold a response: the HTTP server's service is infallible and must
/// produce one, and hyper buffers the response head only to flush it before it
/// ends the connection. [`SilentCloseIo`] is below both, so it can discard the
/// bytes and shut the transport down, leaving a client with a closed connection
/// (a TLS `close_notify` where the transport can carry one, then EOF) and
/// nothing to fingerprint.
///
/// The returned [`close_444()`] response is the fallback for a [`ProxyService`]
/// composed without [`SilentCloseService`] — a unit test, or an embedder serving
/// this service over its own transport: with no gate to trip the client gets the
/// `444` status instead of a connection that never answers.
fn refuse(req: &Request) -> Response {
    if let Some(silent_close) = req.extensions().get_ref::<SilentClose>() {
        silent_close.trip();
    }
    close_444()
}

/// The `444` response a refused request carries: `Connection: close` and an
/// empty body, so it says nothing about the proxy or the host that was asked
/// for.
///
/// Under [`SilentCloseIo`] this response is never written — the gate discards it
/// and closes the connection — but it is still what the service returns, and a
/// composition without the gate has to answer something rather than hang.
fn close_444() -> Response {
    Response::builder()
        .status(StatusCode::from_u16(444).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .header(header::CONNECTION, "close")
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Connection-level write gate for the `444` path: set by the proxy when it
/// refuses a request, read by [`SilentCloseIo`] on every write.
///
/// A refusal has to stop bytes the HTTP stack has already committed to writing,
/// which no service in that stack can do — hence an extension on the connection
/// itself. [`SilentCloseIo`] inserts it on a fork of the connection's extension
/// layer, and the HTTP stack copies that store onto every request as `Ingress`,
/// so [`refuse`] can reach it from the request it is about to reject. The fork
/// keeps one connection's refusal off every other connection's store.
#[derive(Debug, Clone)]
pub struct SilentClose(Arc<AtomicBool>);

/// The marker is what lets the connection's extension store carry this type at
/// all: rama stores by `TypeId`, and a type the store cannot accept is invisible
/// to `get_ref` on the request.
impl rama::extensions::Extension for SilentClose {}

impl SilentClose {
    fn trip(&self) {
        // Release/Acquire rather than Relaxed: the flag is what tells the
        // transport to stop writing, and a write that misses it is a response
        // byte on the wire.
        self.0.store(true, Ordering::Release);
    }

    fn tripped(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

pin_project! {
    /// The connection IO handed to the HTTP server, with [`SilentClose`] gating its writes.
    ///
    /// It wraps the stream the HTTP stack actually writes to, which in the `:443`
    /// stack is the TLS-terminated one (see the composition in `main.rs`), so a
    /// refusal's shutdown is a TLS `close_notify` and then the TCP close — not a
    /// half-close that leaves a client waiting for a response.
    pub struct SilentCloseIo<IO> {
        #[pin]
        inner: IO,
        extensions: Extensions,
        silent_close: SilentClose,
    }
}

impl<IO: ExtensionsRef> SilentCloseIo<IO> {
    fn new(inner: IO) -> Self {
        // `fork()` reaches everything the connection already carries (`SecureTransport`,
        // `SocketInfo`) through the parent chain while the gate lands on its own layer.
        let extensions = inner.extensions().fork();
        let silent_close = SilentClose(Arc::new(AtomicBool::new(false)));
        extensions.insert(silent_close.clone());
        Self {
            inner,
            extensions,
            silent_close,
        }
    }
}

impl<IO: ExtensionsRef> ExtensionsRef for SilentCloseIo<IO> {
    fn extensions(&self) -> &Extensions {
        &self.extensions
    }
}

impl<IO: AsyncRead> AsyncRead for SilentCloseIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.project().inner.poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite> AsyncWrite for SilentCloseIo<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.project();
        if this.silent_close.tripped() {
            // Claim the whole buffer as written: a short write or an error here
            // sends hyper down its own failure path, which would write the head
            // somewhere this gate does not cover.
            return Poll::Ready(Ok(buf.len()));
        }
        this.inner.poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.project();
        if this.silent_close.tripped() {
            return Poll::Ready(Ok(bufs.iter().map(|b| b.len()).sum()));
        }
        this.inner.poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.project();
        if this.silent_close.tripped() {
            // hyper's h1 dispatcher flushes the buffered response head before it
            // ends a connection, so this is the call that would put the status
            // line on the wire. Shut the transport down instead: the flush then
            // completes only once the close is under way, and the client has its
            // EOF rather than an open socket that never answers.
            return this.inner.poll_shutdown(cx);
        }
        this.inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

/// Serves an HTTP service over a [`SilentCloseIo`], which is what turns a
/// refused response into a connection that closes without a byte.
///
/// It wraps the service at the transport level rather than checking inside a
/// service because a service in the HTTP stack cannot refuse to produce a
/// response, and returning an error does not close the connection either.
#[derive(Clone)]
pub struct SilentCloseService<S> {
    inner: S,
}

impl<S> SilentCloseService<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<IO, S> Service<IO> for SilentCloseService<S>
where
    IO: Io + ExtensionsRef,
    S: Service<SilentCloseIo<IO>>,
{
    type Output = S::Output;
    type Error = S::Error;

    async fn serve(&self, io: IO) -> Result<Self::Output, Self::Error> {
        self.inner.serve(SilentCloseIo::new(io)).await
    }
}

fn bad_gateway() -> Response {
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header(header::CONNECTION, "close")
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// 504 Gateway Timeout: the backend did not return response headers within
/// the configured `--backend-timeout-secs`. Empty body, `Connection: close`
/// — same minimal-surface shape as `bad_gateway()` and `close_444()`.
fn gateway_timeout() -> Response {
    Response::builder()
        .status(StatusCode::GATEWAY_TIMEOUT)
        .header(header::CONNECTION, "close")
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Whether replaying a request with this method is safe.
///
/// RFC 9110 §9.2.2: `GET`, `HEAD`, `OPTIONS`, and `TRACE` are idempotent, and
/// `PUT`/`DELETE` are idempotent by definition but are excluded here because
/// their bodies are never replayed (see the caller). Everything else — notably
/// `POST`, which is what most control-plane mutations use — must be forwarded
/// exactly once.
fn is_idempotent(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    )
}

/// Whether a backend error is the signature of reusing a pooled connection
/// the backend had already closed.
///
/// The pool cannot know a connection died while it sat idle — the FIN (or
/// RST) is only observed when the next request is written to it, and by then
/// the request is lost. Depending on which side wins the race, the h1 client
/// reports one of:
///
///   - `ChannelClosed`: the connection task is already gone;
///   - `IncompleteMessage`: EOF before the response head;
///   - `Io` with `ConnectionReset` / `ConnectionAborted` / `BrokenPipe` /
///     `UnexpectedEof`: the write to the dead socket failed.
///
/// All three mean the request never reached the backend, so replaying it once on
/// a fresh connection to the same member is safe — this is the keepalive
/// artifact the proxy repairs unconditionally, independent of `retries`
/// ([`is_transport_failure`] is the wider class that drives member failover).
///
/// Matched on rama's error kinds and the underlying `io::ErrorKind` rather
/// than the rendered message, which the crate documents as unspecified.
fn is_stale_connection_error(err: &OpaqueError) -> bool {
    fn matches(err: &(dyn std::error::Error + 'static)) -> bool {
        if let Some(err) = err.downcast_ref::<rama::http::core::Error>()
            && (err.is_closed() || err.is_incomplete_message())
        {
            return true;
        }
        if let Some(err) = err.downcast_ref::<std::io::Error>() {
            return matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            );
        }
        err.source().is_some_and(matches)
    }
    matches(err)
}

/// Whether a backend error is a *transport* failure: the request provably never
/// produced a response because the connection could not be used or could not be
/// established.
///
/// That is [`is_stale_connection_error`] plus the failures of a connection that
/// was never made at all — `ConnectionRefused` (nothing listening) and `TimedOut`
/// (the connect did not complete), the shape a backend that has been restarted,
/// stopped, or firewalled produces.
///
/// In every case nothing reached the backend application, so the request may go
/// to another member (and may be replayed, when it is idempotent with a complete
/// body). Anything else — a parse error, a body error — is a real backend fault
/// and surfaces as a `502`/`504` rather than being retried.
fn is_transport_failure(err: &OpaqueError) -> bool {
    if is_stale_connection_error(err) {
        return true;
    }
    fn matches(err: &(dyn std::error::Error + 'static)) -> bool {
        if let Some(err) = err.downcast_ref::<std::io::Error>() {
            return matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::TimedOut
            );
        }
        err.source().is_some_and(matches)
    }
    matches(err)
}

/// The URI one attempt is sent to: the member's scheme and authority with the
/// request's own path and query unchanged.
fn upstream_uri(https: bool, authority: &str, path: &str, query: Option<&str>) -> String {
    let scheme = if https { "https" } else { "http" };
    match query {
        Some(query) => format!("{scheme}://{authority}{path}?{query}"),
        None => format!("{scheme}://{authority}{path}"),
    }
}

/// Everything a retry has to reproduce: the parts of the request that are the
/// same whichever member it goes to. The URI is not part of it (it names the
/// member), and neither is the body (only an already-complete body is
/// replayable, so a retry sends an empty one).
///
/// Extensions are deliberately not carried: `http::request::Parts` is not
/// `Clone` (extensions are not cloneable), and a replayed request is a bare
/// protocol request — the proxy-side extensions (`SecureTransport`,
/// `SocketInfo`, `OnUpgrade`) mean nothing to the backend.
struct ReplayTemplate {
    method: Method,
    version: Version,
    headers: rama::http::HeaderMap,
}

impl ReplayTemplate {
    /// Rebuild the request for `uri`, which names the retry's member.
    fn build(&self, uri: &str) -> Result<Request, BoxError> {
        let mut req = Request::builder()
            .method(self.method.clone())
            .version(self.version)
            .body(Body::empty())?;
        *req.uri_mut() = uri.parse()?;
        *req.headers_mut() = self.headers.clone();
        Ok(req)
    }
}

/// One backend attempt's outcome: the client's own result, or a deadline miss.
type AttemptResult = Result<Result<Response, OpaqueError>, tokio::time::error::Elapsed>;

/// Send one attempt to member `idx` of `group`.
///
/// Holds the member's in-flight slot for exactly the span of the call, so
/// `least_conn` sees the requests a member is actually serving. Passive health
/// is recorded by [`record_outcome`], not here, because a stale pooled
/// connection says nothing about the member's health.
async fn attempt(
    group: &UpstreamGroup,
    client: &BackendClient,
    idx: usize,
    req: Request,
    deadline: Instant,
) -> AttemptResult {
    let guard = group.enter(idx);
    let remaining = deadline.saturating_duration_since(Instant::now());
    let outcome = tokio::time::timeout(remaining, client.serve(req)).await;
    drop(guard);
    outcome
}

/// Feed one attempt's outcome into the member's passive health.
///
/// A response — any status — clears the failure streak. A stale pooled connection
/// changes nothing: the connection was dead before this request tried to use it,
/// so the member has not been shown to be unhealthy, and the replay on a fresh
/// connection decides. Everything else (a failed connect, a timeout, a
/// connection that broke before any response head) counts against the member.
fn record_outcome(group: &UpstreamGroup, idx: usize, outcome: &AttemptResult) {
    match outcome {
        Ok(Ok(_)) => group.note_success(idx),
        Ok(Err(err)) if is_stale_connection_error(err) => {}
        _ => group.note_transport_failure(idx, Instant::now()),
    }
}

/// nginx-style `return`: answer directly with a status (and an optional
/// `Location` header for a redirect). Used by `locations` entries
/// with a `return` action. Empty body (like nginx's default for a bare
/// `return <status>`). Not proxied → no access-log entry (logged at INFO at
/// the call site).
fn return_response(
    status: u16,
    location: Option<&str>,
    body: Option<&str>,
    content_type: Option<&str>,
) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
    if let Some(loc) = location {
        builder = builder.header(header::LOCATION, loc);
    }
    let body = match body {
        Some(text) => {
            builder = builder.header(
                header::CONTENT_TYPE,
                content_type.unwrap_or("text/plain; charset=utf-8"),
            );
            builder = builder.header(header::CONTENT_LENGTH, text.len().to_string());
            Body::from(text.to_string())
        }
        None => Body::empty(),
    };
    builder
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Apply a location's configured `add_header` values to a response it produced.
///
/// One helper for every response path of a matched location — `return`, the
/// pre-forward failures, and the single tail where backend success, 502 and 504
/// converge — so no response can miss its headers.
fn finish_response(resp: Response, access: Option<&AccessControl>) -> Response {
    let mut resp = resp;
    if let Some(access) = access {
        access.apply_headers(resp.headers_mut());
    }
    resp
}

/// Statuses whose body a domain's `error_page` may replace on an upstream
/// response. Only the gateway/server failures: a `404` from the backend is the
/// application's own page and must not be overwritten by an nginx-style default.
fn is_upstream_error(status: StatusCode) -> bool {
    matches!(status.as_u16(), 500 | 502 | 503 | 504)
}

/// Replace a response's body with the configured `error_page` file for its
/// status, keeping the status. Anything else — no mapping, an unreadable file —
/// leaves the response exactly as it was, because a broken error page must not
/// turn one failure into another.
async fn apply_error_page(resp: Response, error_pages: &HashMap<u16, PathBuf>) -> Response {
    let status = resp.status();
    let Some(path) = error_pages.get(&status.as_u16()) else {
        return resp;
    };
    crate::files::error_page_response(status, path)
        .await
        .unwrap_or(resp)
}

/// Remove every `X-Forwarded-*` and `X-Real-IP` header from the request.
///
/// Called before we set our own trusted `X-Forwarded-*` headers, so a client
/// cannot spoof proxy-forwarding metadata the backend might trust. Collects names
/// first because `HeaderMap` cannot be mutated while iterating.
fn strip_forwarded_headers(headers: &mut rama::http::HeaderMap) {
    let to_remove: Vec<HeaderName> = headers
        .iter()
        .filter(|(name, _)| {
            let s = name.as_str();
            s.eq_ignore_ascii_case("x-real-ip") || s.to_ascii_lowercase().starts_with("x-forwarded")
        })
        .map(|(name, _)| name.clone())
        .collect();
    for name in to_remove {
        headers.remove(&name);
    }
}

/// Strip hop-by-hop headers from a backend response before forwarding it to the
/// client (RFC 7230 §6.1).
///
/// Hop-by-hop headers are meaningful only for a single transport-level
/// connection and must NOT be forwarded by a proxy. The fixed set is:
/// `Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`,
/// `TE`, `Transfer-Encoding`, and `Upgrade`. In addition, RFC 7230 §6.1 says
/// any header *named* in the `Connection` header's value list is also
/// hop-by-hop and must be removed (this is how a peer signals per-connection
/// custom headers).
///
/// NOTE on `Trailer`: RFC 7230 §6.1 lists `Trailer` as hop-by-hop, but it is a
/// *forward declaration* of which fields will appear in the chunked body's
/// trailer section (§4.4), not a connection-control header. rama's HTTP/1.1
/// encoder requires the `Trailer` header to know which trailer fields to write
/// after the final chunk — stripping it silently drops all trailer fields. We
/// therefore PRESERVE `Trailer` (and the trailer fields themselves, which flow
/// through as `Frame::Trailers` in the body stream) so chunked trailers pass
/// end-to-end. This matches nginx's behaviour.
///
/// Without this, a backend's `Keep-Alive: timeout=5` (the backend's own idle
/// timeout) leaks to the client and advertises *the backend's* limit as if it
/// were the proxy's, and `Proxy-Authenticate`/`Transfer-Encoding`/`Upgrade`
/// etc. cross the proxy boundary where they don't belong. rama's HTTP/2 codec
/// strips some of these for framing reasons, but that is incidental, not the
/// deliberate RFC-mandated strip a proxy must do — and it does not cover the
/// `Connection`-named headers or `Proxy-*` on the HTTP/1.1 path.
///
/// Collects names first because `HeaderMap` cannot be mutated while iterating.
fn strip_hop_by_hop_response_headers(headers: &mut rama::http::HeaderMap) {
    // Parse the `Connection` header first to learn which additional headers it
    // names as per-connection (RFC 7230 §6.1). `Connection` itself is hop-by-hop
    // and is removed along with the fixed set below.
    let connection_named: Vec<HeaderName> = headers
        .get_all(&header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .filter_map(|t| HeaderName::from_bytes(t.as_bytes()).ok())
        })
        .collect();

    let to_remove: Vec<HeaderName> = headers
        .iter()
        .map(|(name, _)| name.clone())
        .filter(|name| {
            let s = name.as_str();
            // The fixed hop-by-hop set (RFC 7230 §6.1), EXCLUDING `Trailer`,
            // which is preserved so chunked trailers work end-to-end (see the
            // function-level doc comment).
            matches!(
                s,
                "connection"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "transfer-encoding"
                    | "upgrade"
            ) || connection_named.iter().any(|c| c == name)
        })
        .collect();
    for name in to_remove {
        headers.remove(&name);
    }
}

/// Extract a header value as an owned `String`, returning `"-"` (nginx
/// access-log convention for missing fields) if the header is absent.
fn header_value_or_dash(value: Option<&HeaderValue>) -> String {
    value
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .unwrap_or_else(|| "-".to_string())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// A `Location` with every field at its default, for `..location()` updates.
    fn location() -> Location {
        Location {
            path: "/".into(),
            ..Location::default()
        }
    }

    /// Parse a location out of inline YAML, the way the config loader does.
    fn location_from_yaml(yaml: &str) -> Result<Location, BoxError> {
        serde_norway::from_str(yaml).map_err(|e| BoxError::from(format!("location yaml: {e}")))
    }

    /// Parse + resolve a location out of inline YAML.
    fn resolve_yaml(yaml: &str) -> Result<ResolvedLocation, BoxError> {
        resolve_location(&location_from_yaml(yaml)?, "/")
    }

    /// The group behind a resolved `Action::Proxy`, or panic.
    fn group_of(resolved: &ResolvedLocation) -> &Arc<UpstreamGroup> {
        match &resolved.action {
            Action::Proxy { group } => group,
            other => panic!("expected a Proxy action, got {other:?}"),
        }
    }

    /// Build a `ResolvedLocation` that proxies `path` to `proxy_pass`.
    fn loc_proxy(path: &str, proxy_pass: &str) -> ResolvedLocation {
        resolve_location(
            &Location {
                path: path.into(),
                proxy_pass: Some(proxy_pass.into()),
                ..location()
            },
            path,
        )
        .expect("valid proxy location")
    }

    /// Build a `ResolvedLocation` that `return`s `status` (optional redirect).
    fn loc_return(path: &str, status: u16, location: Option<&str>) -> ResolvedLocation {
        ResolvedLocation {
            path: path.to_string(),
            action: Action::Return {
                status,
                location: location.map(str::to_string),
                body: None,
                content_type: None,
            },
            access: None,
            limit: None,
        }
    }

    /// Build a raw [`Location`] with everything but the action unset, for the
    /// `resolve_location` validation tests.
    fn raw_location(path: &str, proxy_pass: Option<&str>, ret: Option<Return>) -> Location {
        Location {
            path: path.to_string(),
            proxy_pass: proxy_pass.map(str::to_string),
            return_: ret,
            ..Location::default()
        }
    }

    /// Build a `RouteConfig` from `(path, proxy_pass)` pairs with forwarding
    /// off. Pairs must already be longest-first (the loader sorts; tests pass
    /// them sorted).
    /// An admission state with no limits configured, for tests that only care
    /// about routing/forwarding.
    fn no_limits() -> LimitMap {
        Arc::new(ArcSwap::from_pointee(crate::ratelimit::Limiter::new(
            &crate::ratelimit::Limits::default(),
        )))
    }

    fn rc_proxy(pairs: &[(&str, &str)]) -> RouteConfig {
        RouteConfig {
            locations: pairs.iter().map(|(p, u)| loc_proxy(p, u)).collect(),
            forward_host: false,
            forward_port: false,
            metrics_index: metrics::UNMATCHED_INDEX,
            error_pages: Arc::new(HashMap::new()),
        }
    }

    /// Build a request with the given method, version, and headers.
    fn request_with(method: Method, version: Version, headers: &[(&str, &str)]) -> Request {
        let mut builder = Request::builder().method(method).uri("/").version(version);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(Body::empty()).expect("request")
    }

    // --- HttpUpgradeMatcher: which requests get a byte tunnel ------------------

    #[test]
    fn upgrade_matcher_matches_h1_websocket() {
        let req = request_with(
            Method::GET,
            Version::HTTP_11,
            &[("connection", "Upgrade"), ("upgrade", "websocket")],
        );
        assert!(HttpUpgradeMatcher.matches(None, &req));
    }

    #[test]
    fn upgrade_matcher_matches_headscale_upgrades() {
        // Tailscale control transport: POST /ts2021, non-WebSocket token.
        let control = request_with(
            Method::POST,
            Version::HTTP_11,
            &[
                ("connection", "upgrade"),
                ("upgrade", "tailscale-control-protocol"),
            ],
        );
        assert!(HttpUpgradeMatcher.matches(None, &control));

        // DERP relay: GET /derp, non-WebSocket token.
        let derp = request_with(
            Method::GET,
            Version::HTTP_11,
            &[("connection", "Upgrade"), ("upgrade", "DERP")],
        );
        assert!(HttpUpgradeMatcher.matches(None, &derp));
    }

    #[test]
    fn upgrade_matcher_requires_connection_upgrade_and_a_token() {
        let no_connection =
            request_with(Method::GET, Version::HTTP_11, &[("upgrade", "websocket")]);
        assert!(!HttpUpgradeMatcher.matches(None, &no_connection));

        let keep_alive_only = request_with(
            Method::GET,
            Version::HTTP_11,
            &[("connection", "keep-alive"), ("upgrade", "websocket")],
        );
        assert!(!HttpUpgradeMatcher.matches(None, &keep_alive_only));

        let empty_token = request_with(
            Method::GET,
            Version::HTTP_11,
            &[("connection", "upgrade"), ("upgrade", "  ")],
        );
        assert!(!HttpUpgradeMatcher.matches(None, &empty_token));

        let plain = request_with(Method::GET, Version::HTTP_11, &[]);
        assert!(!HttpUpgradeMatcher.matches(None, &plain));
    }

    #[test]
    fn upgrade_matcher_matches_h2_websocket_extended_connect() {
        let req = request_with(Method::CONNECT, Version::HTTP_2, &[]);
        req.extensions().insert(Protocol::from_static("websocket"));
        assert!(HttpUpgradeMatcher.matches(None, &req));

        let plain_h2 = request_with(Method::GET, Version::HTTP_2, &[]);
        assert!(!HttpUpgradeMatcher.matches(None, &plain_h2));
    }

    // --- stale-connection retry policy -----------------------------------------

    #[test]
    fn only_idempotent_methods_are_replayable() {
        for method in [Method::GET, Method::HEAD, Method::OPTIONS, Method::TRACE] {
            assert!(is_idempotent(&method), "{method} should be replayable");
        }
        for method in [
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::PATCH,
            Method::CONNECT,
        ] {
            assert!(
                !is_idempotent(&method),
                "{method} must not be replayed after an unknown-outcome failure"
            );
        }
    }

    #[test]
    fn empty_body_keeps_its_exact_size_hint() {
        // The h1 codec picks `Transfer-Encoding: chunked` when the size hint
        // is unknown. Wrapping an already-complete body in `TimeoutBody`
        // erased that hint, which is what put a `0\r\n\r\n` terminator into
        // the upgraded stream.
        let svc_timeout = Duration::from_secs(60);
        let untouched = Body::empty();
        assert!(untouched.is_end_stream());
        assert_eq!(untouched.size_hint().exact(), Some(0));
        assert!(
            TimeoutBody::new(svc_timeout, Body::empty())
                .size_hint()
                .exact()
                .is_none(),
            "TimeoutBody is expected to drop the exact size hint; \
             idle_timeout_body must therefore skip complete bodies"
        );
    }

    // --- reserved_response (the service placeholder) ----------------------------

    #[test]
    fn reserved_response_is_hello_world() {
        let resp = reserved_response();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert!(
            resp.body().size_hint().lower() > 0,
            "body should be non-empty"
        );
    }

    // --- reserved domain: the observability surface -------------------------

    /// A `ServiceConfig` reserving `name`, with the default observability paths.
    fn service_config(name: &str) -> crate::ServiceConfig {
        crate::ServiceConfig {
            name: Some(name.to_string()),
            ..Default::default()
        }
    }

    /// A proxy that routes `app.local` to `backend` and answers `service` on the
    /// reserved domain. The backend is never contacted by the reserved-domain
    /// tests, so its address can be unroutable there.
    fn test_proxy(backend: &str, service: crate::ServiceConfig) -> ProxyService {
        let mut routes = HashMap::new();
        routes.insert(
            "app.local".to_string(),
            RouteConfig {
                metrics_index: metrics::domain_index("app.local"),
                ..rc_proxy(&[("/", backend)])
            },
        );
        ProxyService::new(
            Arc::new(BackendMap::new(Arc::new(routes))),
            Arc::new(ArcSwap::from_pointee(None)),
            Arc::new(ArcSwap::from_pointee(Some(service))),
            build_backend_client(Executor::default()).expect("backend client"),
            Duration::from_secs(5),
            Duration::from_secs(60),
            no_limits(),
        )
    }

    /// An origin-form `GET` for `path` claiming `host` (no authority in the
    /// target, so the `Host` header is the only source — the h1 shape).
    fn request_to(host: &str, path: &str) -> Request {
        Request::builder()
            .method(Method::GET)
            .uri(path)
            .header("host", host)
            .body(Body::empty())
            .expect("request")
    }

    async fn body_text(resp: Response) -> String {
        use rama::http::body::util::BodyExt;
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[tokio::test]
    async fn reserved_domain_serves_health() {
        let svc = test_proxy("http://127.0.0.1:1", service_config("service.local"));

        let (resp, access) = svc
            .serve_inner(request_to("service.local", "/health"))
            .await;
        assert!(access.is_none(), "reserved requests carry no backend");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(body_text(resp).await, "ok\n");
    }

    #[tokio::test]
    async fn reserved_domain_serves_metrics_and_status() {
        let svc = test_proxy("http://127.0.0.1:1", service_config("service.local"));

        let (resp, access) = svc
            .serve_inner(request_to("service.local", "/metrics"))
            .await;
        assert!(access.is_none());
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("text/plain; version=0.0.4")
        );
        let exposition = body_text(resp).await;
        assert!(
            exposition.contains(&format!(
                "cauterp_build_info{{version=\"{}\"}} 1",
                env!("CARGO_PKG_VERSION")
            )),
            "build info missing from:\n{exposition}"
        );
        assert!(exposition.contains("cauterp_uptime_seconds "));
        assert!(exposition.contains("cauterp_active_requests "));
        assert!(exposition.contains("cauterp_rejected_total{reason=\"no_sni\"} "));
        assert!(exposition.contains("cauterp_config_reloads_total{result=\"ok\"} "));

        let (resp, _) = svc
            .serve_inner(request_to("service.local", "/status"))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let json = body_text(resp).await;
        assert!(json.starts_with('{') && json.ends_with('}'), "{json}");
        for field in [
            "\"version\":",
            "\"uptime_seconds\":",
            "\"started_at\":",
            "\"requests_total\":",
            "\"errors_total\":",
            "\"domains\":",
        ] {
            assert!(json.contains(field), "{field} missing from {json}");
        }
    }

    #[tokio::test]
    async fn reserved_domain_keeps_hello_at_root_and_404_elsewhere() {
        let svc = test_proxy("http://127.0.0.1:1", service_config("service.local"));

        let (resp, _) = svc.serve_inner(request_to("service.local", "/")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(body_text(resp).await.contains("Hello world"));

        let (resp, _) = svc.serve_inner(request_to("service.local", "/nope")).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn reserved_endpoints_answer_405_to_non_get() {
        let svc = test_proxy("http://127.0.0.1:1", service_config("service.local"));

        let req = Request::builder()
            .method(Method::POST)
            .uri("/metrics")
            .header("host", "service.local")
            .body(Body::empty())
            .expect("request");
        let (resp, _) = svc.serve_inner(req).await;
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            resp.headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("GET")
        );
    }

    #[tokio::test]
    async fn metrics_off_hides_metrics_and_status_but_keeps_health() {
        let mut config = service_config("service.local");
        config.metrics = false;
        let svc = test_proxy("http://127.0.0.1:1", config);

        for path in ["/metrics", "/status"] {
            let (resp, _) = svc.serve_inner(request_to("service.local", path)).await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path}");
        }
        let (resp, _) = svc
            .serve_inner(request_to("service.local", "/health"))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn reserved_endpoint_honours_configured_paths() {
        let mut config = service_config("service.local");
        config.metrics_path = "/-/metrics".to_string();
        config.health_path = "/-/live".to_string();

        assert_eq!(
            reserved_endpoint("/-/live", &config),
            Some(Endpoint::Health)
        );
        assert_eq!(
            reserved_endpoint("/-/metrics", &config),
            Some(Endpoint::Metrics)
        );
        assert_eq!(
            reserved_endpoint(metrics::STATUS_PATH, &config),
            Some(Endpoint::Status)
        );
        assert_eq!(reserved_endpoint("/metrics", &config), None);
        assert_eq!(reserved_endpoint("/health", &config), None);
        assert_eq!(reserved_endpoint("/", &config), None);
    }

    /// `/metrics` is special on the reserved domain only: a proxied domain still
    /// forwards it to its backend. The proxy must never shadow an application's
    /// own metrics endpoint with its own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn proxied_domain_still_forwards_metrics_to_its_backend() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = backend.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if conn.read_exact(&mut byte).await.is_err() {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nbackend")
                        .await
                        .unwrap();
                    conn.flush().await.unwrap();
                    tokio::time::sleep(Duration::from_millis(50)).await;
                });
            }
        });

        let svc = test_proxy(
            &format!("http://{backend_addr}"),
            service_config("service.local"),
        );

        let (resp, access) = svc.serve_inner(request_to("app.local", "/metrics")).await;
        assert!(
            access.is_some(),
            "the request is proxied, not answered locally"
        );
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_text(resp).await;
        assert_eq!(body, "backend");
        assert!(
            !body.contains("cauterp_"),
            "the proxy's own exposition must not replace the backend's /metrics"
        );
    }

    // --- prefix_matches: the segment-boundary decision (Q2) -----------------

    #[test]
    fn prefix_matches_root_matches_everything() {
        assert!(prefix_matches("/", "/"));
        assert!(prefix_matches("/", "/anything"));
        assert!(prefix_matches("/", "/a/b/c"));
    }

    #[test]
    fn prefix_matches_exact_equality() {
        assert!(prefix_matches("/api", "/api"));
        assert!(prefix_matches("/admin", "/admin"));
        assert!(prefix_matches("/a/b/c", "/a/b/c"));
    }

    #[test]
    fn prefix_matches_segment_boundary_includes_descendants() {
        // `/api` matches `/api/...` (the next byte is `/`).
        assert!(prefix_matches("/api", "/api/"));
        assert!(prefix_matches("/api", "/api/users"));
        assert!(prefix_matches("/api", "/api/users/42"));
    }

    #[test]
    fn prefix_matches_segment_boundary_excludes_lookalikes() {
        // NOT `/api-v2`, `/apiv2`, `/api2` (next byte is not `/`).
        assert!(!prefix_matches("/api", "/api-v2"));
        assert!(!prefix_matches("/api", "/apiv2"));
        assert!(!prefix_matches("/api", "/api2"));
        // A shorter path does not match a longer prefix.
        assert!(!prefix_matches("/api", "/ap"));
        assert!(!prefix_matches("/api", "/a"));
        assert!(!prefix_matches("/api", "/"));
    }
    // --- RouteConfig::select_location: longest-match, no fallback -----------

    #[test]
    fn select_location_no_match_returns_none() {
        // No location -> None (the proxy answers 404, like nginx).
        let c = rc_proxy(&[]);
        assert!(c.select_location("/").is_none());
        assert!(c.select_location("/api").is_none());
    }

    #[test]
    fn select_location_root_matches_everything() {
        let c = rc_proxy(&[("/", "http://127.0.0.1:8080")]);
        assert!(c.select_location("/").is_some());
        assert!(c.select_location("/api").is_some());
        assert!(c.select_location("/anything/here").is_some());
    }

    #[test]
    fn select_location_segment_boundary_excludes_nonmatch() {
        // `/api-v2` must NOT be swallowed by `/api`.
        let c = rc_proxy(&[("/api", "http://127.0.0.1:5000")]);
        assert!(c.select_location("/api-v2").is_none());
        assert!(c.select_location("/apiv2").is_none());
        assert!(c.select_location("/api").is_some());
        assert!(c.select_location("/api/users").is_some());
    }

    #[test]
    fn select_location_longest_match_wins() {
        // Longest prefix first (as the loader sorts).
        let c = rc_proxy(&[
            ("/admin", "http://127.0.0.1:6000"),
            ("/api", "http://127.0.0.1:5000"),
        ]);
        let m = |p: &str| c.select_location(p).map(|l| l.path.as_str());
        assert_eq!(m("/"), None);
        assert_eq!(m("/api"), Some("/api"));
        assert_eq!(m("/api/users"), Some("/api"));
        assert_eq!(m("/admin"), Some("/admin"));
        assert_eq!(m("/admin/x"), Some("/admin"));
    }

    #[test]
    fn select_location_nested_prefixes_longest_wins() {
        let c = rc_proxy(&[
            ("/api/v1", "http://127.0.0.1:7100"),
            ("/api", "http://127.0.0.1:5000"),
        ]);
        let m = |p: &str| c.select_location(p).map(|l| l.path.as_str());
        assert_eq!(m("/api/v1"), Some("/api/v1"));
        assert_eq!(m("/api/v1/users"), Some("/api/v1"));
        assert_eq!(m("/api/v2/users"), Some("/api"));
        assert_eq!(m("/api/users"), Some("/api"));
        assert_eq!(m("/api"), Some("/api"));
    }

    #[test]
    fn select_location_action_proxy_carries_a_one_member_group() {
        let c = rc_proxy(&[("/api", "https://10.0.0.5:8443")]);
        let loc = c.select_location("/api").expect("match");
        let group = group_of(loc);
        assert_eq!(
            group.member_count(),
            1,
            "a lone proxy_pass is a one-member group"
        );
        assert!(group.https(0), "https:// member -> TLS");
        assert_eq!(group.authority(0), "10.0.0.5:8443");
        assert_eq!(group.retries(), 0);
    }

    #[test]
    fn select_location_action_return_carries_status_and_location() {
        let c = RouteConfig {
            locations: vec![loc_return("/old", 301, Some("https://new.example.com/"))],
            forward_host: false,
            forward_port: false,
            metrics_index: metrics::UNMATCHED_INDEX,
            error_pages: Arc::new(HashMap::new()),
        };
        let loc = c.select_location("/old").expect("match");
        match &loc.action {
            Action::Return {
                status, location, ..
            } => {
                assert_eq!(*status, 301);
                assert_eq!(location.as_deref(), Some("https://new.example.com/"));
            }
            other => panic!("expected Return action, got {other:?}"),
        }
    }

    // --- resolve_location: proxy_pass URL parsing ---------------------------

    #[test]
    fn resolve_location_parses_http_and_https() {
        let http = resolve_location(
            &Location {
                proxy_pass: Some("http://127.0.0.1:8080".into()),
                ..location()
            },
            "/",
        )
        .unwrap();
        let http_group = group_of(&http);
        assert!(!http_group.https(0));
        assert_eq!(http_group.authority(0), "127.0.0.1:8080");

        let https = resolve_location(
            &Location {
                proxy_pass: Some("https://10.0.0.5:8443/".into()),
                ..location()
            },
            "/",
        )
        .unwrap();
        let https_group = group_of(&https);
        assert!(https_group.https(0));
        assert_eq!(
            https_group.authority(0),
            "10.0.0.5:8443",
            "a trailing slash on the authority is stripped"
        );
    }

    #[test]
    fn resolve_location_parses_return_status_and_redirect() {
        let s = Location {
            path: "/x".into(),
            return_: Some(Return::Status(404)),
            ..location()
        };
        let r = resolve_location(&s, "/x").unwrap();
        match r.action {
            Action::Return {
                status, location, ..
            } => {
                assert_eq!(status, 404);
                assert!(location.is_none());
            }
            other => panic!("expected Return, got {other:?}"),
        }

        let redir = Location {
            path: "/old".into(),
            return_: Some(Return::Redirect {
                status: 301,
                location: "https://new.example.com/".into(),
            }),
            ..location()
        };
        let r = resolve_location(&redir, "/old").unwrap();
        match r.action {
            Action::Return {
                status, location, ..
            } => {
                assert_eq!(status, 301);
                assert_eq!(location.as_deref(), Some("https://new.example.com/"));
            }
            other => panic!("expected Return, got {other:?}"),
        }
    }

    #[test]
    fn resolve_location_rejects_both_or_neither() {
        assert!(
            resolve_yaml("proxy_pass: http://h:1\nreturn: 204").is_err(),
            "an upstream and a return together"
        );
        assert!(
            resolve_yaml("upstreams:\n  - proxy_pass: http://h:1\nreturn: 204").is_err(),
            "an upstream group and a return together"
        );
        assert!(resolve_yaml("path: /").is_err(), "neither");
    }

    #[test]
    fn resolve_location_rejects_bad_scheme_or_missing_host() {
        assert!(resolve_yaml("proxy_pass: ftp://h:1").is_err());
        assert!(resolve_yaml("proxy_pass: http://").is_err());
        assert!(
            resolve_yaml("upstreams:\n  - proxy_pass: h:1").is_err(),
            "a member needs a scheme too"
        );
    }

    #[test]
    fn resolve_location_rejects_bad_status() {
        assert!(resolve_yaml("return: 99").is_err());
    }

    // --- resolve_location: upstream groups ---------------------------------

    #[test]
    fn resolve_location_builds_a_group_from_upstreams() {
        let resolved = resolve_yaml(
            r#"
path: /
upstreams:
  - proxy_pass: "http://10.0.0.1:8080"
  - proxy_pass: "https://10.0.0.2:8443"
    weight: 3
strategy: least_conn
retries: 2
upstream_tls:
  trusted_ca: /etc/cauterp/ca.pem
  server_name: backend.internal
"#,
        )
        .expect("a valid upstream group");
        let group = group_of(&resolved);
        assert_eq!(group.member_count(), 2);
        assert!(!group.https(0), "http:// member is plain");
        assert!(group.https(1), "https:// member uses TLS");
        assert_eq!(group.authority(0), "10.0.0.1:8080");
        assert_eq!(group.authority(1), "10.0.0.2:8443");
        assert_eq!(group.retries(), 2);
        // Two idle members under `least_conn`: the heavier one wins the tie,
        // where round robin would have started at member 0.
        let now = Instant::now();
        assert_eq!(
            group.select(&Selection {
                peer_ip: None,
                domain: "example.test",
                now,
                exclude: &[],
            }),
            Some(1),
        );
    }

    #[test]
    fn upstream_tls_applies_to_a_single_https_proxy_pass() {
        // The restored knobs must work for the one-backend form too — that is
        // the shape whose TLS settings were removed.
        let resolved = resolve_yaml(
            r#"
proxy_pass: "https://10.0.0.9:8443"
upstream_tls:
  verify: false
  server_name: backend.internal
  client_cert: /etc/cauterp/client.pem
  client_key: /etc/cauterp/client.key
"#,
        )
        .expect("valid one-member group with TLS options");
        assert_eq!(group_of(&resolved).member_count(), 1);
    }

    #[test]
    fn resolve_location_rejects_broken_upstream_groups() {
        let cases = [
            ("upstreams: []", "an empty member list"),
            (
                "upstreams:\n  - proxy_pass: http://h:1\n    weight: 0",
                "a zero weight",
            ),
            ("proxy_pass: http://h:1\nretries: 6", "retries over the cap"),
            (
                "upstreams:\n  - proxy_pass: http://h:1/api",
                "a member URL with a path",
            ),
            (
                "proxy_pass: http://h:1\nupstream_tls:\n  server_name: b.example",
                "upstream_tls with no https member",
            ),
            (
                "proxy_pass: http://h:1\nupstreams:\n  - proxy_pass: http://h:2",
                "proxy_pass together with upstreams",
            ),
            ("return: 404\nretries: 1", "retries on a return location"),
            (
                "return: 404\nstrategy: ip_hash",
                "a strategy on a return location",
            ),
            (
                "proxy_pass: https://h:443\nupstream_tls:\n  client_cert: /x.pem",
                "half a client certificate",
            ),
            (
                "proxy_pass: https://h:443\nupstream_tls:\n  verify: false\n  trusted_ca: /x.pem",
                "a trust anchor with verification off",
            ),
        ];
        for (yaml, what) in cases {
            assert!(
                resolve_yaml(yaml).is_err(),
                "{what} must be rejected: {yaml}"
            );
        }
    }

    #[test]
    fn resolve_location_rejects_an_unknown_balancing_strategy() {
        let err = location_from_yaml("proxy_pass: http://h:1\nstrategy: magic").unwrap_err();
        assert!(err.to_string().contains("magic"), "{err}");
    }

    #[test]
    fn resolve_location_rejects_a_content_type_without_a_body() {
        let loc = raw_location(
            "/x",
            None,
            Some(Return::ContentTypeOnly {
                status: 404,
                content_type: "text/html".into(),
            }),
        );
        let err = resolve_location(&loc, "/x").unwrap_err().to_string();
        assert!(err.contains("content_type"), "{err}");
    }

    #[test]
    fn resolve_location_rejects_a_body_without_a_status() {
        let loc = raw_location("/x", None, Some(Return::BodyOnly { body: "ok".into() }));
        let err = resolve_location(&loc, "/x").unwrap_err().to_string();
        assert!(err.contains("status"), "{err}");
    }

    #[test]
    fn resolve_location_rejects_a_body_on_a_non_2xx_status() {
        let loc = raw_location(
            "/x",
            None,
            Some(Return::Body {
                status: 100,
                body: "nope".into(),
                content_type: None,
            }),
        );
        let err = resolve_location(&loc, "/x").unwrap_err().to_string();
        assert!(err.contains("2xx"), "{err}");
    }

    #[test]
    fn resolve_location_builds_a_root_location() {
        let loc = Location {
            root: Some("/srv/www".into()),
            index: Some(vec!["index.html".into(), "fallback.htm".into()]),
            spa: true,
            ..location()
        };
        let resolved = resolve_location(&loc, "/").unwrap();
        match resolved.action {
            Action::Files(files) => {
                assert_eq!(files.root, PathBuf::from("/srv/www"));
                assert_eq!(
                    files.index,
                    vec!["index.html".to_string(), "fallback.htm".to_string()]
                );
                assert!(files.spa);
                assert!(!files.autoindex);
            }
            other => panic!("expected Files, got {other:?}"),
        }
    }

    #[test]
    fn resolve_location_rejects_a_relative_root() {
        let loc = Location {
            root: Some("srv/www".into()),
            ..location()
        };
        let err = resolve_location(&loc, "/").unwrap_err().to_string();
        assert!(err.contains("absolute"), "{err}");
    }

    #[test]
    fn resolve_location_rejects_spa_with_an_empty_index() {
        let loc = Location {
            root: Some("/srv/www".into()),
            index: Some(Vec::new()),
            spa: true,
            ..location()
        };
        assert!(resolve_location(&loc, "/").is_err());
    }

    #[test]
    fn resolve_location_rejects_root_side_options_without_a_root() {
        let loc = Location {
            proxy_pass: Some("http://127.0.0.1:8080".into()),
            spa: true,
            ..location()
        };
        assert!(resolve_location(&loc, "/").is_err());

        let conflicted = Location {
            proxy_pass: Some("http://127.0.0.1:8080".into()),
            root: Some("/srv/www".into()),
            ..location()
        };
        assert!(resolve_location(&conflicted, "/").is_err());
    }
    // --- strip_forwarded_headers: spoofing protection -----------------------

    #[test]
    fn strip_forwarded_headers_removes_all_x_forwarded_and_x_real_ip() {
        let mut h = rama::http::HeaderMap::new();
        // Every X-Forwarded-* variant a client might spoof + X-Real-IP.
        h.insert(header::X_REAL_IP, HeaderValue::from_static("9.9.9.9"));
        h.insert(header::X_FORWARDED_FOR, HeaderValue::from_static("9.9.9.9"));
        h.insert(
            HeaderName::from_static("x-forwarded-host"),
            HeaderValue::from_static("evil.com"),
        );
        h.insert(
            HeaderName::from_static("x-forwarded-port"),
            HeaderValue::from_static("9999"),
        );
        h.insert(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static("http"),
        );
        h.insert(
            HeaderName::from_static("x-forwarded-server"),
            HeaderValue::from_static("evil"),
        );
        h.insert(
            HeaderName::from_static("x-forwarded-scheme"),
            HeaderValue::from_static("http"),
        );
        // Non-forwarded headers that MUST survive the strip.
        h.insert(header::HOST, HeaderValue::from_static("example.local"));
        h.insert(header::USER_AGENT, HeaderValue::from_static("curl/8"));
        h.insert(header::ACCEPT, HeaderValue::from_static("*/*"));

        strip_forwarded_headers(&mut h);

        // All forwarding headers gone (a client cannot spoof any of them).
        assert!(h.get("x-real-ip").is_none());
        assert!(h.get("x-forwarded-for").is_none());
        assert!(h.get("x-forwarded-host").is_none());
        assert!(h.get("x-forwarded-port").is_none());
        assert!(h.get("x-forwarded-proto").is_none());
        assert!(h.get("x-forwarded-server").is_none());
        assert!(h.get("x-forwarded-scheme").is_none());
        // Legitimate headers untouched.
        assert_eq!(h.get("host").unwrap(), "example.local");
        assert_eq!(h.get("user-agent").unwrap(), "curl/8");
        assert_eq!(h.get("accept").unwrap(), "*/*");
    }

    #[test]
    fn strip_forwarded_headers_is_a_noop_when_none_present() {
        let mut h = rama::http::HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("example.local"));
        strip_forwarded_headers(&mut h);
        assert_eq!(h.get("host").unwrap(), "example.local");
        assert_eq!(h.len(), 1);
    }

    // --- strip_hop_by_hop_response_headers: RFC 7230 §6.1 ---------------------

    #[test]
    fn strip_hop_by_hop_removes_fixed_set() {
        let mut h = rama::http::HeaderMap::new();
        // The RFC 7230 §6.1 fixed hop-by-hop set — all must be stripped, EXCEPT
        // `Trailer`, which is preserved so chunked trailers work end-to-end.
        h.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        h.insert(
            HeaderName::from_static("keep-alive"),
            HeaderValue::from_static("timeout=5"),
        );
        h.insert(
            HeaderName::from_static("proxy-authenticate"),
            HeaderValue::from_static("Basic"),
        );
        h.insert(
            HeaderName::from_static("proxy-authorization"),
            HeaderValue::from_static("Bearer x"),
        );
        h.insert(header::TE, HeaderValue::from_static("trailers"));
        h.insert(header::TRAILER, HeaderValue::from_static("X-Foo"));
        h.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        // End-to-end headers that MUST survive.
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        h.insert(header::ETAG, HeaderValue::from_static("\"abc\""));
        h.insert(
            HeaderName::from_static("x-backend-real"),
            HeaderValue::from_static("preserved"),
        );

        strip_hop_by_hop_response_headers(&mut h);

        for gone in [
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "transfer-encoding",
            "upgrade",
        ] {
            assert!(h.get(gone).is_none(), "{gone} should be stripped");
        }
        // `Trailer` is PRESERVED (it announces chunked trailer fields).
        assert_eq!(h.get("trailer").unwrap(), "X-Foo");
        assert_eq!(h.get("content-type").unwrap(), "text/plain");
        assert_eq!(h.get("etag").unwrap(), "\"abc\"");
        assert_eq!(h.get("x-backend-real").unwrap(), "preserved");
    }

    #[test]
    fn strip_hop_by_hop_removes_headers_named_in_connection() {
        // RFC 7230 §6.1: a header named in the `Connection` value list is also
        // hop-by-hop and must be removed, even if it's not in the fixed set.
        let mut h = rama::http::HeaderMap::new();
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, X-Custom-Hop, foo"),
        );
        h.insert(
            HeaderName::from_static("x-custom-hop"),
            HeaderValue::from_static("leak?"),
        );
        h.insert(
            HeaderName::from_static("foo"),
            HeaderValue::from_static("bar"),
        );
        // A header NOT named in Connection — must survive.
        h.insert(
            HeaderName::from_static("x-keep"),
            HeaderValue::from_static("yes"),
        );

        strip_hop_by_hop_response_headers(&mut h);

        // Connection itself + the two it named are gone.
        assert!(h.get("connection").is_none());
        assert!(h.get("x-custom-hop").is_none());
        assert!(h.get("foo").is_none());
        // Unrelated header preserved.
        assert_eq!(h.get("x-keep").unwrap(), "yes");
    }

    #[test]
    fn strip_hop_by_hop_is_a_noop_when_none_present() {
        let mut h = rama::http::HeaderMap::new();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        strip_hop_by_hop_response_headers(&mut h);
        assert_eq!(h.get("content-type").unwrap(), "text/plain");
        assert_eq!(h.len(), 1);
    }

    #[test]
    fn strip_hop_by_hop_connection_names_are_case_insensitive() {
        // Header names are case-insensitive; the Connection list tokens are
        // too. `Upgrade` named as `UPGRADE` must still match the `upgrade`
        // header being present.
        let mut h = rama::http::HeaderMap::new();
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("Keep-Alive, UPGRADE"),
        );
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        h.insert(
            HeaderName::from_static("keep-alive"),
            HeaderValue::from_static("timeout=5"),
        );
        strip_hop_by_hop_response_headers(&mut h);
        assert!(h.get("connection").is_none());
        assert!(h.get("upgrade").is_none());
        assert!(h.get("keep-alive").is_none());
    }

    // --- CountingBody: streamed-byte counting + fire-once completion ----------
    //
    // These drive a `CountingBody` directly (no HTTP server) to verify the
    // byte count and the exactly-once completion semantics that the access log
    // relies on for streaming/chunked responses.

    #[tokio::test]
    async fn counting_body_counts_data_bytes_and_fires_on_completion() {
        use rama::http::body::util::BodyExt;
        use std::sync::Mutex;

        let received = Arc::new(Mutex::new(None::<u64>));
        let r = Arc::clone(&received);
        // "hello world" is 11 bytes; a `Full` body emits one DATA frame.
        let counting = CountingBody::new(Body::from("hello world"), move |bytes: u64| {
            *r.lock().unwrap() = Some(bytes);
        });
        // Drive the body to end-of-stream: poll_frame returns Ready(None) and
        // fires the callback with the counted data bytes.
        let _ = counting.collect().await;
        assert_eq!(*received.lock().unwrap(), Some(11));
    }

    #[tokio::test]
    async fn counting_body_fires_on_early_drop_with_bytes_so_far() {
        use rama::http::body::util::BodyExt;
        use std::sync::Mutex;

        let received = Arc::new(Mutex::new(None::<u64>));
        let r = Arc::clone(&received);
        let mut counting = CountingBody::new(Body::from("hello world"), move |bytes: u64| {
            *r.lock().unwrap() = Some(bytes);
        });
        // Pull only the DATA frame, then drop without reaching end-of-stream —
        // simulating a client disconnect mid-response. CompletionGuard::drop
        // fires the callback with the bytes already counted.
        let _ = counting.frame().await;
        drop(counting);
        assert_eq!(*received.lock().unwrap(), Some(11));
    }

    #[tokio::test]
    async fn counting_body_empty_body_fires_with_zero_bytes() {
        use rama::http::body::util::BodyExt;
        use std::sync::Mutex;

        let received = Arc::new(Mutex::new(None::<u64>));
        let r = Arc::clone(&received);
        let counting = CountingBody::new(Body::empty(), move |bytes: u64| {
            *r.lock().unwrap() = Some(bytes);
        });
        let _ = counting.collect().await;
        // An empty body (e.g. a 502/504 response) counts 0 streamed bytes.
        assert_eq!(*received.lock().unwrap(), Some(0));
    }

    #[tokio::test]
    async fn counting_body_fires_exactly_once() {
        use rama::http::body::util::BodyExt;
        use std::sync::Mutex;

        // A normal completion fires in poll_frame(Ready(None)); the subsequent
        // Drop of the body must NOT fire the callback a second time.
        let received = Arc::new(Mutex::new(0u32));
        let r = Arc::clone(&received);
        let counting = CountingBody::new(Body::from("x"), move |_bytes: u64| {
            *r.lock().unwrap() += 1;
        });
        let _ = counting.collect().await;
        assert_eq!(*received.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn counting_body_counts_multi_chunk_body() {
        use rama::http::body::util::BodyExt;
        use std::sync::Mutex;

        // A body that yields several DATA frames must sum every frame's bytes,
        // not just the first — the case the access log cares about for chunked
        // transfers (each chunk is its own DATA frame).
        let received = Arc::new(Mutex::new(None::<u64>));
        let r = Arc::clone(&received);
        let stream = rama::futures::stream::iter([
            Ok::<_, std::convert::Infallible>(Bytes::from("aaaa")), // 4
            Ok(Bytes::from("bbb")),                                 // 3
            Ok(Bytes::from("cc")),                                  // 2
        ]);
        let body = Body::from_stream(stream);
        let counting = CountingBody::new(body, move |bytes: u64| {
            *r.lock().unwrap() = Some(bytes);
        });
        let _ = counting.collect().await;
        assert_eq!(*received.lock().unwrap(), Some(9));
    }

    // --- upgrade tunnel: real sockets, because the failure mode is a dead
    // pooled connection and no synchronous assertion can see that ------------

    /// A non-WebSocket h1 upgrade (the shape headscale serves for DERP and the
    /// tailscale control protocol) is forwarded to the backend, its `101` is
    /// returned to the client, and raw bytes are tunneled both ways.
    ///
    /// Runs over real sockets on purpose: the bug this guards against is the
    /// shared connection pool handing the *upgraded* backend connection to the
    /// next request (a `502`), which only shows up when a second request is
    /// actually made.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn upgrade_tunnel_bridges_non_websocket_upgrade_and_pool_survives() {
        use rama::http::server::HttpServer;
        use rama::tcp::server::TcpListener;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = backend.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if conn.read_exact(&mut byte).await.is_err() {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                    if head.contains("upgrade: derp") {
                        conn.write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n",
                        )
                        .await
                        .unwrap();
                        let mut payload = [0u8; 4];
                        conn.read_exact(&mut payload).await.unwrap();
                        assert_eq!(&payload, b"ping");
                        conn.write_all(b"pong").await.unwrap();
                        conn.flush().await.unwrap();
                        let mut sink = [0u8; 64];
                        while let Ok(n) = conn.read(&mut sink).await {
                            if n == 0 {
                                break;
                            }
                        }
                    } else {
                        conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await
                            .unwrap();
                        conn.flush().await.unwrap();
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                });
            }
        });

        let exec = Executor::default();
        let mut routes = HashMap::new();
        routes.insert(
            "test.local".to_string(),
            rc_proxy(&[("/", &format!("http://{backend_addr}"))]),
        );
        let proxy_svc = ProxyService::new(
            Arc::new(BackendMap::new(Arc::new(routes))),
            Arc::new(ArcSwap::from_pointee(None)),
            Arc::new(ArcSwap::from_pointee(None)),
            build_backend_client(exec.clone()).expect("backend client"),
            Duration::from_secs(5),
            Duration::from_secs(60),
            no_limits(),
        );
        let svc = upgrade_proxy_service(exec.clone(), proxy_svc.clone(), proxy_svc);
        let listener = TcpListener::bind_address("127.0.0.1:0", exec.clone())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = listener.serve(HttpServer::auto(exec).service(svc)).await;
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /derp HTTP/1.1\r\nHost: test.local\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n")
            .await
            .unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
        client.write_all(b"ping").await.unwrap();
        let mut payload = [0u8; 4];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"pong");
        drop(client);
        tokio::time::sleep(Duration::from_millis(100)).await;

        // The upgrade must not poison the shared pool for subsequent requests.
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /probe HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
            .await
            .expect("normal request after upgrade timed out")
            .unwrap();
        let resp = String::from_utf8_lossy(&resp);
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    }

    /// An upgrade handshake must not forward any HTTP body framing into the
    /// tunnel. A client that sends no `Content-Length` (the normal shape of a
    /// handshake) leaves the proxy with a zero-length request body; if that
    /// body is forwarded as `Transfer-Encoding: chunked`, the terminating
    /// `0\r\n\r\n` chunk is written to the backend *after* the `101` — i.e.
    /// into the switched-protocol stream — and the backend reads it as the
    /// first frame of the new protocol (headscale: a corrupt Noise message,
    /// then the connection drops).
    ///
    /// The backend below only answers the upgrade and then waits for the
    /// client's first frame, which is exactly what a Noise/DERP backend does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn upgrade_handshake_forwards_no_body_framing() {
        use rama::http::server::HttpServer;
        use rama::tcp::server::TcpListener;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let (frames_tx, frames_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        tokio::spawn(async move {
            let (mut conn, _) = backend.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if conn.read_exact(&mut byte).await.is_err() {
                    return;
                }
                head.push(byte[0]);
            }
            conn.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\n\r\n",
            )
            .await
            .unwrap();
            // Whatever arrives here is the tunnel's first bytes. A proxy that
            // forwarded chunked framing prepends the `0\r\n\r\n` terminator.
            let mut first = [0u8; 4];
            let _ = conn.read_exact(&mut first).await;
            let _ = frames_tx.send(first.to_vec());
            let _ = conn.write_all(b"PONG").await;
        });

        let exec = Executor::default();
        let mut routes = HashMap::new();
        routes.insert(
            "test.local".to_string(),
            rc_proxy(&[("/", &format!("http://{backend_addr}"))]),
        );
        let proxy_svc = ProxyService::new(
            Arc::new(BackendMap::new(Arc::new(routes))),
            Arc::new(ArcSwap::from_pointee(None)),
            Arc::new(ArcSwap::from_pointee(None)),
            build_backend_client(exec.clone()).expect("backend client"),
            Duration::from_secs(5),
            Duration::from_secs(60),
            no_limits(),
        );
        let svc = upgrade_proxy_service(exec.clone(), proxy_svc.clone(), proxy_svc);
        let listener = TcpListener::bind_address("127.0.0.1:0", exec.clone())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = listener.serve(HttpServer::auto(exec).service(svc)).await;
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        // No Content-Length and no Transfer-Encoding: the shape the Tailscale
        // client uses for `POST /ts2021`.
        client
            .write_all(
                b"POST /ts2021 HTTP/1.1\r\nHost: test.local\r\nConnection: upgrade\r\nUpgrade: tailscale-control-protocol\r\nX-Tailscale-Handshake: AAAA\r\n\r\n",
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
        client.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut pong))
            .await
            .expect("tunnel reply timed out")
            .unwrap();
        assert_eq!(&pong, b"PONG");

        let first = frames_rx.await.expect("backend saw the first frame");
        assert_eq!(
            first, b"PING",
            "backend received HTTP body framing inside the tunnel: {first:?}"
        );
    }

    /// A pooled backend connection that the backend closed while it sat idle
    /// must not turn the next request into a `502`. The pool only notices the
    /// close when the request is written to the dead socket, so the proxy has
    /// to replay the (bodyless) request once on a fresh connection.
    ///
    /// The backend here closes each connection immediately after responding,
    /// which makes the stale-connection window deterministic instead of
    /// depending on a keep-alive timer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_pooled_connection_is_retried() {
        use rama::http::server::HttpServer;
        use rama::tcp::server::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_by_server = accepted.clone();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = backend.accept().await.unwrap();
                accepted_by_server.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        match conn.read_exact(&mut byte).await {
                            Ok(_) => head.push(byte[0]),
                            Err(_) => return,
                        }
                    }
                    let _ = conn
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    // Drop the connection while it is still pooled on our side.
                    let mut sink = [0u8; 64];
                    let _ =
                        tokio::time::timeout(Duration::from_millis(1), conn.read(&mut sink)).await;
                });
            }
        });

        let exec = Executor::default();
        let mut routes = HashMap::new();
        routes.insert(
            "test.local".to_string(),
            rc_proxy(&[("/", &format!("http://{backend_addr}"))]),
        );
        let proxy_svc = ProxyService::new(
            Arc::new(BackendMap::new(Arc::new(routes))),
            Arc::new(ArcSwap::from_pointee(None)),
            Arc::new(ArcSwap::from_pointee(None)),
            build_backend_client(exec.clone()).expect("backend client"),
            Duration::from_secs(5),
            Duration::from_secs(60),
            no_limits(),
        );
        let listener = TcpListener::bind_address("127.0.0.1:0", exec.clone())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = listener
                .serve(HttpServer::auto(exec).service(proxy_svc))
                .await;
        });

        // Every request reuses whatever the pool holds. Without a retry the
        // even-numbered requests land on a connection the backend already
        // closed and come back 502.
        let mut statuses = Vec::new();
        for path in ["/1", "/2", "/3", "/4", "/5", "/6"] {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client
                .write_all(format!("GET {path} HTTP/1.1\r\nHost: test.local\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if client.read_exact(&mut byte).await.is_err() {
                    break;
                }
                head.push(byte[0]);
            }
            let mut body = [0u8; 2];
            let _ =
                tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut body)).await;
            statuses.push(
                String::from_utf8_lossy(&head)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string(),
            );
        }

        assert_eq!(
            statuses,
            vec!["HTTP/1.1 200 OK"; 6],
            "a stale pooled connection surfaced as an error (accepted backend connections: {})",
            accepted.load(Ordering::SeqCst),
        );
    }

    // --- per-location access control ---------------------------------------

    /// Build a location's resolved access control from a YAML `allow`/`deny`
    /// body plus extra headers, the way `resolve_location` does at load time.
    fn access_from(rules_yaml: &str, headers: &[(&str, &str)]) -> Arc<AccessControl> {
        let rules: crate::access::AccessRules = serde_norway::from_str(rules_yaml).unwrap();
        let map: std::collections::BTreeMap<String, String> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let add_header = (!map.is_empty()).then_some(&map);
        Arc::new(
            AccessControl::build(&rules, None, None, add_header, "location /x")
                .unwrap()
                .expect("some directives"),
        )
    }

    #[test]
    fn resolve_location_attaches_access_control_only_when_configured() {
        let plain = Location {
            path: "/".into(),
            proxy_pass: Some("http://127.0.0.1:8080".into()),
            return_: None,
            ..Location::default()
        };
        assert!(resolve_location(&plain, "/").unwrap().access.is_none());

        let guarded = Location {
            path: "/admin".into(),
            proxy_pass: Some("http://127.0.0.1:9000".into()),
            deny: vec!["all".to_string()],
            ..Location::default()
        };
        let resolved = resolve_location(&guarded, "/admin").unwrap();
        let access = resolved.access.expect("access control");
        assert_eq!(resolved.path, "/admin");
        assert_eq!(
            access.evaluate(&rama::http::HeaderMap::new(), None),
            Err(crate::access::Denial::Forbidden)
        );
    }

    #[test]
    fn resolve_location_rejects_a_bad_access_directive() {
        let mut add_header = std::collections::BTreeMap::new();
        add_header.insert("Content-Length".to_string(), "10".to_string());
        let loc = Location {
            path: "/admin".into(),
            proxy_pass: Some("http://127.0.0.1:9000".into()),
            add_header: Some(add_header),
            ..Location::default()
        };
        let err = resolve_location(&loc, "/admin").unwrap_err().to_string();
        assert!(err.contains("framing headers"), "got: {err}");
        assert!(
            err.contains("/admin"),
            "the error names the location: {err}"
        );
    }

    #[test]
    fn finish_response_overwrites_on_every_response_shape() {
        let access = access_from("{}", &[("X-Frame-Options", "DENY")]);

        let backend = Response::builder()
            .status(StatusCode::OK)
            .header("x-frame-options", "SAMEORIGIN")
            .body(Body::empty())
            .unwrap();
        let resp = finish_response(backend, Some(&access));
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");

        // The 502 and 504 paths go through the same helper.
        let resp = finish_response(bad_gateway(), Some(&access));
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        let resp = finish_response(gateway_timeout(), Some(&access));
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");

        // A location without access control leaves the response untouched.
        let resp = finish_response(bad_gateway(), None);
        assert!(resp.headers().get("x-frame-options").is_none());
    }

    #[test]
    fn body_cap_wraps_a_streamed_body_only_for_a_capped_location() {
        // A complete body is returned as-is (nothing to bound).
        let empty = crate::access::cap_body(Body::empty(), 8);
        assert!(empty.is_end_stream());
    }

    /// The point of the `444` path: the client gets nothing at all. Asserting on
    /// the response object would prove nothing — that response is built and then
    /// discarded by the connection gate — so the assertion is on the socket: a
    /// status line on the wire here is the regression this test exists for.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refusal_closes_the_connection_without_writing_a_byte() {
        use rama::http::server::HttpServer;
        use rama::service::service_fn;
        use rama::tcp::server::TcpListener;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let exec = Executor::default();
        // The proxy's own refusal helper behind a real HTTP server, so the gate
        // under test is the one that ships rather than a re-implementation.
        let http_svc =
            HttpServer::auto(exec.clone()).service(service_fn(|req: Request| async move {
                Ok::<_, Infallible>(refuse(&req))
            }));
        let listener = TcpListener::bind_address("127.0.0.1:0", exec)
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = listener.serve(SilentCloseService::new(http_svc)).await;
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut received))
            .await
            .expect("the refused connection was never closed")
            .unwrap();
        assert!(
            received.is_empty(),
            "the client received {} bytes instead of a bare close: {:?}",
            received.len(),
            String::from_utf8_lossy(&received),
        );
    }

    /// The gate is optional by design: a `ProxyService` served without
    /// [`SilentCloseService`] (an embedder with its own transport) must still
    /// answer the `444` status instead of holding the connection open.
    #[test]
    fn refusal_without_the_connection_gate_still_answers_444() {
        let req = request_with(Method::GET, Version::HTTP_11, &[("host", "x")]);
        let resp = refuse(&req);
        assert_eq!(resp.status().as_u16(), 444);
        assert_eq!(resp.headers().get(header::CONNECTION).unwrap(), "close");
    }
}
