//! Per-location access control: source `allow`/`deny` rules, HTTP basic auth, a
//! per-location request-body cap, and response headers — plus the client-IP
//! resolution all of them match on.
//!
//! Everything here is resolved **once at config load** (so a bad CIDR, an
//! unreadable users file, or an invalid header is a startup/`--validate`
//! failure rather than a runtime surprise) and stored on the matched
//! [`crate::proxy::ResolvedLocation`]. The request path therefore does no
//! parsing and no filesystem I/O: it evaluates a prepared rule list, compares
//! prepared digests, and inserts prepared headers.
//!
//! # Design notes
//!
//! * **`allow`/`deny` are nginx's `access` module.** Both lists of one
//!   location block are flattened into a single ordered rule list in *document
//!   order* (`allow`/`deny` entries interleaved exactly as written), the first
//!   matching rule wins, and a source that matches nothing is allowed. `all`
//!   matches every source. The order matters: `deny: [all]` followed by
//!   `allow: ["10.0.0.0/8"]` is a deny-everything-except-the-LAN policy, while
//!   the reverse order never denies anything.
//! * **Rules match the real client, not the TCP peer** — see
//!   [`real_client_ip`], which walks `X-Forwarded-For` from the right only when
//!   the peer itself is a configured [`TrustedProxies`] hop. Without
//!   `trusted_proxies` the answer is exactly the peer address, so the spoofing
//!   surface of the previous behaviour is unchanged.
//! * **Basic auth compares fixed-width digests in constant time.** Both the
//!   username and the secret are SHA-256'd and compared with
//!   [`subtle::ConstantTimeEq`], every user is visited, and the results are
//!   combined with bitwise ops — so neither the outcome nor which username
//!   exists is observable from timing. A `{plain}` secret is stored as its
//!   digest at load for the same reason.
//! * **A denial is a bare status.** `403`, `401` (plus the `WWW-Authenticate`
//!   challenge), or `413`, an empty body, and a WARN log line at the call site
//!   — the same minimal surface as `return`, and likewise no access-log entry.
//! * **`add_header` overwrites.** Configured headers are inserted (not
//!   appended) onto every response the location produces, so a backend cannot
//!   weaken a policy header such as `X-Frame-Options`. Framing headers are
//!   rejected at load, since overwriting `Content-Length` would desynchronise
//!   a streamed body.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use arc_swap::ArcSwap;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use pin_project_lite::pin_project;
use rama::bytes::{Buf, Bytes};
use rama::error::BoxError;
use rama::extensions::ExtensionsRef;
use rama::http::body::{Frame, SizeHint};
use rama::http::{
    Body, HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, StreamingBody, header,
};
use rama::net::forwarded::Forwarded;
use rama::net::stream::SocketInfo;
use rama::service::Service;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

// ---------------------------------------------------------------------------
// CIDR ranges
// ---------------------------------------------------------------------------

/// One `addr/prefix` network, parsed and validated at config load.
///
/// Host bits past the prefix are ignored (`10.0.0.1/8` is the `10.0.0.0/8`
/// network, like nginx), `/0` matches every address of its family, and a
/// prefix longer than the address width is rejected. IPv4 and IPv6 rules are
/// separate: a v6 rule never matches a v4 address or the reverse. A
/// v4-mapped-v6 *peer* (`::ffff:10.0.0.1`, what a dual-stack listener reports
/// for a v4 client) is matched as the v4 address it is; a v4-mapped v6 *rule*
/// is rejected rather than silently never matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrRange {
    base: IpAddr,
    prefix: u8,
}

impl std::fmt::Display for CidrRange {
    /// The canonical `addr/prefix` form: what [`CidrRange::parse`] accepts, so
    /// `--dump-config` writes a range the loader reads back.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

impl CidrRange {
    /// Parse `addr/prefix`. Every malformed input (missing `/`, bad address,
    /// non-numeric or out-of-range prefix, v4-mapped v6 base) is an error.
    pub fn parse(text: &str) -> Result<Self, BoxError> {
        let malformed =
            || format!("{text:?} is not a CIDR range (expected `addr/prefix`, e.g. `10.0.0.0/8`)");
        let (addr, prefix) = text.split_once('/').ok_or_else(malformed)?;
        let base: IpAddr = addr.trim().parse().map_err(|_| malformed())?;
        let prefix: u8 = prefix.trim().parse().map_err(|_| malformed())?;
        let width = match base {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > width {
            return Err(
                format!("{text:?}: prefix /{prefix} is longer than a {width}-bit address").into(),
            );
        }
        if let IpAddr::V6(v6) = base
            && let Some(v4) = v6.to_ipv4_mapped()
        {
            return Err(format!(
                "{text:?}: a v4-mapped address is matched as IPv4 — write `{v4}/{prefix}` instead"
            )
            .into());
        }
        let base = match base {
            IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) & v4_mask(prefix)).into()),
            IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & v6_mask(prefix)).into()),
        };
        Ok(Self { base, prefix })
    }

    /// Mask the base to the prefix, so `10.1.2.3/8` and `10.0.0.0/8` are one
    /// range rather than two spellings that compare unequal.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.base, canonical_ip(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = v4_mask(self.prefix);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = v6_mask(self.prefix);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// A v4-mapped v6 address (`::ffff:a.b.c.d`) is the v4 address it wraps: a
/// dual-stack listener reports v4 clients that way, and a rule written for the
/// v4 network must still match them.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    }
}

/// `/0` would otherwise shift a mask by the full width, which panics.
fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

impl<'de> Deserialize<'de> for CidrRange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// allow / deny
// ---------------------------------------------------------------------------

/// What a single `allow`/`deny` entry matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// The literal `all`: every source address.
    Any,
    Cidr(CidrRange),
}

/// One normalised `allow`/`deny` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rule {
    allow: bool,
    source: Source,
}

/// A location's `allow`/`deny` lists, resolved into one ordered rule list at
/// load time.
///
/// The `Location` fields are two separate lists, so document order between
/// them is not recoverable; [`AccessRules::from_lists`] therefore consults
/// every `allow` entry before any `deny` entry. That makes the canonical
/// `allow: [lan]` + `deny: ["all"]` shape behave as nginx users expect (the
/// list is consulted, then everything else is refused) and keeps the result
/// independent of how a YAML writer happened to order two mapping keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessRules {
    rules: Vec<Rule>,
}

impl AccessRules {
    /// Whether `ip` passes the rule list: the first matching rule decides,
    /// and no match allows (nginx's default). A request whose client address
    /// is unknown cannot match a CIDR rule, but `all` still matches it.
    pub fn permits(&self, ip: Option<IpAddr>) -> bool {
        for rule in &self.rules {
            let matches = match (rule.source, ip) {
                (Source::Any, _) => true,
                (Source::Cidr(cidr), Some(ip)) => cidr.contains(ip),
                (Source::Cidr(_), None) => false,
            };
            if matches {
                return rule.allow;
            }
        }
        true
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Build the rule list from a location's two config lists. `allow` first,
    /// so `allow: [lan]` + `deny: ["all"]` reads as "the LAN, nothing else";
    /// see the type docs for why the interleaved order is not preserved.
    pub fn from_lists(allow: &[String], deny: &[String]) -> Result<Self, String> {
        let parse = |entry: &str| {
            if entry.eq_ignore_ascii_case("all") {
                Ok(Source::Any)
            } else {
                CidrRange::parse(entry)
                    .map(Source::Cidr)
                    .map_err(|e| e.to_string())
            }
        };
        let mut rules = Vec::with_capacity(allow.len() + deny.len());
        for entry in allow {
            rules.push(Rule {
                allow: true,
                source: parse(entry)?,
            });
        }
        for entry in deny {
            rules.push(Rule {
                allow: false,
                source: parse(entry)?,
            });
        }
        Ok(Self { rules })
    }
}

impl<'de> Deserialize<'de> for AccessRules {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RulesVisitor;

        impl<'de> Visitor<'de> for RulesVisitor {
            type Value = AccessRules;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("`allow` and `deny` lists of CIDR ranges or `all`")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut rules = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    let allow = match key.as_str() {
                        "allow" => true,
                        "deny" => false,
                        // Another directive of the location block.
                        _ => {
                            map.next_value::<de::IgnoredAny>()?;
                            continue;
                        }
                    };
                    for entry in map.next_value::<Vec<String>>()? {
                        let source = if entry.eq_ignore_ascii_case("all") {
                            Source::Any
                        } else {
                            Source::Cidr(CidrRange::parse(&entry).map_err(de::Error::custom)?)
                        };
                        rules.push(Rule { allow, source });
                    }
                }
                Ok(AccessRules { rules })
            }
        }

        deserializer.deserialize_map(RulesVisitor)
    }
}

// ---------------------------------------------------------------------------
// Real client IP (X-Forwarded-For behind trusted proxies)
// ---------------------------------------------------------------------------

/// The TCP peers allowed to supply a client chain via `X-Forwarded-For`
/// (nginx's `set_real_ip_from`). Empty by default: no header is trusted and
/// every request is matched on its peer address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    ranges: Vec<CidrRange>,
}

impl TrustedProxies {
    pub fn new(ranges: Vec<CidrRange>) -> Self {
        Self { ranges }
    }

    /// Whether `ip` is one of the configured proxy hops.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        self.ranges.iter().any(|range| range.contains(ip))
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
}

/// The trusted-proxy list shared by the listener (which inserts a snapshot
/// into every request) and the SIGHUP handler (which swaps it wholesale, like
/// the routing and certificate maps — never in part).
pub type TrustedProxyMap = Arc<ArcSwap<TrustedProxies>>;

/// The trusted-proxy table as a request extension.
///
/// rama's [`Extension`](rama::extensions::Extension) is a marker trait with
/// explicit impls, so a bare `Arc<TrustedProxies>` cannot be stored; the
/// newtype keeps the per-request cost a refcount bump.
#[derive(Debug, Clone)]
pub struct TrustedProxiesExtension(pub Arc<TrustedProxies>);

impl rama::extensions::Extension for TrustedProxiesExtension {}

/// Resolve the **real** client IP of a request.
///
/// The base is the peer address: the PROXY-protocol address when rama's HaProxy
/// layer parsed a header, else the TCP peer — the same source the fingerprint
/// and access logs use. When (and only when) that peer is inside the configured
/// [`TrustedProxies`], the client's `X-Forwarded-For` chain is walked from the
/// right and the first hop that is not itself a trusted proxy is the client
/// (nginx `real_ip_recursive`). Without trusted proxies — or from a peer
/// outside them, where the header is client-controlled and therefore untrusted
/// — the answer is the peer address.
///
/// The chain is only as trustworthy as its sender, so the walk fails closed: a
/// hop that does not parse as an IP address ends it and the peer address is
/// used, and a chain in which every hop is trusted also falls back to the peer
/// (an entirely trusted chain names nobody we could not already see).
///
/// This is the single entry point for "who is this client": the `allow`/`deny`
/// rules here and the rate limiter both call it, so both always agree on the
/// address they are policing.
pub fn real_client_ip(req: &Request) -> Option<IpAddr> {
    let peer = req
        .extensions()
        .get_ref::<Forwarded>()
        .and_then(Forwarded::client_ip)
        .or_else(|| {
            req.extensions()
                .get_ref::<SocketInfo>()
                .map(|s| s.peer_addr().ip_addr)
        })?;
    let trusted = req
        .extensions()
        .get_ref::<TrustedProxiesExtension>()
        .map(|proxies| &*proxies.0);
    let hops: Vec<&str> = req
        .headers()
        .get_all(header::X_FORWARDED_FOR)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .collect();
    Some(resolve_client_ip(peer, trusted, &hops))
}

/// The pure decision behind [`real_client_ip`]: `hops` is the `X-Forwarded-For`
/// chain in wire order (client-most first), already split on `,`.
fn resolve_client_ip(peer: IpAddr, trusted: Option<&TrustedProxies>, hops: &[&str]) -> IpAddr {
    let Some(trusted) = trusted.filter(|t| !t.is_empty()) else {
        return peer;
    };
    if !trusted.contains(peer) {
        return peer;
    }
    for hop in hops.iter().rev() {
        let Ok(ip) = hop.trim().parse::<IpAddr>() else {
            // Unparseable hop: nothing to the left of it can be attributed
            // either, so stop and fall back to the peer we do know.
            return peer;
        };
        if trusted.contains(ip) {
            continue;
        }
        return ip;
    }
    peer
}

/// Inserts the current [`TrustedProxies`] snapshot into every request's
/// extensions, so [`real_client_ip`] (and every other consumer) can read it
/// without knowing how it was configured.
///
/// The snapshot is loaded once per request from the `ArcSwap`, so a SIGHUP
/// reload is visible to the very next request while in-flight requests keep
/// the list they started with. The wrapper sits outermost on the TLS listener,
/// outside the upgrade layer, so upgrade-handshake requests — which the tunnel
/// re-enters the proxy with — carry the extension too.
#[derive(Clone)]
pub struct TrustedProxiesService<S> {
    inner: S,
    proxies: TrustedProxyMap,
}

impl<S> TrustedProxiesService<S> {
    pub fn new(inner: S, proxies: TrustedProxyMap) -> Self {
        Self { inner, proxies }
    }
}

impl<S> Service<Request> for TrustedProxiesService<S>
where
    S: Service<Request>,
{
    type Output = S::Output;
    type Error = S::Error;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        req.extensions()
            .insert(TrustedProxiesExtension(self.proxies.load_full()));
        self.inner.serve(req).await
    }
}

// ---------------------------------------------------------------------------
// HTTP basic auth
// ---------------------------------------------------------------------------

/// A location's `basic_auth` block, as written in the config.
#[derive(Debug, Clone, Deserialize)]
pub struct BasicAuthConfig {
    /// Realm named in the `WWW-Authenticate` challenge. Must be usable inside
    /// a quoted HTTP header value (no `"`, no `\`, no control characters).
    pub realm: String,
    /// `user:secret` lines, re-read on every config load (so SIGHUP re-reads
    /// it). A missing or unreadable file fails the load.
    pub users_file: PathBuf,
}

/// A resolved users file. Both halves of a credential are compared as SHA-256
/// digests, so every comparison is a fixed 32-byte constant-time compare and
/// no stored plaintext (or secret length) is kept in memory.
#[derive(Debug, Clone)]
struct BasicAuth {
    /// Pre-built `WWW-Authenticate` value: `Basic realm="<realm>"`.
    challenge: HeaderValue,
    users: Vec<User>,
}

#[derive(Debug, Clone)]
struct User {
    /// Kept only to name the user in a duplicate-line error.
    name: String,
    name_hash: [u8; 32],
    /// SHA-256 of the password for a hex secret; SHA-256 of the plaintext for
    /// a `{plain}` secret.
    secret_hash: [u8; 32],
}

impl BasicAuth {
    fn load(path: &Path, realm: &str) -> Result<Self, BoxError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("basic_auth users_file {}: {e}", path.display()))?;
        let users = parse_users(&text, path)?;
        if users.is_empty() {
            return Err(format!(
                "basic_auth users_file {}: no users (every request to this location would be \
                 rejected)",
                path.display()
            )
            .into());
        }
        Self::from_users(users, realm)
    }

    fn from_users(users: Vec<User>, realm: &str) -> Result<Self, BoxError> {
        if realm.is_empty()
            || realm.contains('"')
            || realm.contains('\\')
            || realm.chars().any(char::is_control)
        {
            return Err(format!(
                "basic_auth realm {realm:?}: must be non-empty and free of `\"`, `\\` and \
                 control characters (it is quoted into the WWW-Authenticate header)"
            )
            .into());
        }
        let challenge = HeaderValue::from_str(&format!("Basic realm=\"{realm}\""))
            .map_err(|e| format!("basic_auth realm {realm:?}: {e}"))?;
        Ok(Self { challenge, users })
    }

    /// Check an `Authorization` header against every user. The comparison
    /// visits all users and combines the results with bitwise ops, so its
    /// timing does not reveal which username exists.
    fn verify(&self, authorization: Option<&HeaderValue>) -> bool {
        let Some(decoded) = authorization.and_then(basic_credentials) else {
            return false;
        };
        let mut parts = decoded.splitn(2, |byte| *byte == b':');
        let (Some(user), Some(secret)) = (parts.next(), parts.next()) else {
            return false;
        };
        let name_hash = sha256(user);
        let secret_hash = sha256(secret);
        let mut matched = Choice::from(0u8);
        for stored in &self.users {
            matched |= stored.name_hash.ct_eq(&name_hash) & stored.secret_hash.ct_eq(&secret_hash);
        }
        bool::from(matched)
    }
}

/// Decode a `Basic <base64>` credential header into its raw `user:secret`
/// bytes. Anything else (another scheme, invalid base64) is `None`.
fn basic_credentials(value: &HeaderValue) -> Option<Vec<u8>> {
    let raw = value.to_str().ok()?;
    let (scheme, encoded) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    BASE64.decode(encoded.trim()).ok()
}

/// Parse `user:secret` lines. Blank lines and `#` comments are skipped; the
/// secret is either `{plain}<password>` (test-only, documented) or a 64-digit
/// hex SHA-256 of the password. Anything else is a load error, as is a
/// duplicate user or an empty name/secret.
fn parse_users(text: &str, path: &Path) -> Result<Vec<User>, BoxError> {
    let mut users: Vec<User> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = || {
            format!(
                "basic_auth users_file {}: line {}",
                path.display(),
                index + 1
            )
        };
        let (name, secret) = line
            .split_once(':')
            .ok_or_else(|| format!("{}: expected `user:secret`", at()))?;
        if name.is_empty() {
            return Err(format!("{}: empty username", at()).into());
        }
        if users.iter().any(|u| u.name == name) {
            return Err(format!("{}: duplicate user {name:?}", at()).into());
        }
        let secret_hash = if let Some(plain) = secret.strip_prefix("{plain}") {
            if plain.is_empty() {
                return Err(format!("{}: empty `{{plain}}` secret for {name:?}", at()).into());
            }
            sha256(plain.as_bytes())
        } else {
            parse_hex32(secret).ok_or_else(|| {
                format!(
                    "{}: secret for {name:?} is neither `{{plain}}<password>` nor a 64-digit hex \
                     SHA-256",
                    at()
                )
            })?
        };
        let name_hash = sha256(name.as_bytes());
        users.push(User {
            name: name.to_string(),
            name_hash,
            secret_hash,
        });
    }
    Ok(users)
}

/// A 64-character hex string as 32 bytes. Mixed case is accepted; anything
/// else (wrong length, non-hex digit) is `None`.
fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *slot = hex_digit(pair[0])? << 4 | hex_digit(pair[1])?;
    }
    Some(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

// ---------------------------------------------------------------------------
// Resolved access control for one location
// ---------------------------------------------------------------------------

/// Why a request was rejected. The status is what the client sees; the reason
/// is what the WARN line says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    Unauthorized,
    PayloadTooLarge,
}

impl Denial {
    pub fn status(self) -> StatusCode {
        match self {
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }

    pub fn reason(self) -> &'static str {
        match self {
            Self::Forbidden => "source address not allowed",
            Self::Unauthorized => "missing or invalid credentials",
            Self::PayloadTooLarge => "request body larger than max_body_bytes",
        }
    }
}

/// A location's resolved access-control directives.
///
/// Built once per location at config load; a location with no directives gets
/// `None` instead, so the request path pays nothing for features it does not
/// use.
#[derive(Debug, Clone)]
pub struct AccessControl {
    rules: AccessRules,
    basic_auth: Option<BasicAuth>,
    /// `Some(0)` rejects any request that declares a body.
    max_body_bytes: Option<u64>,
    /// Applied with `insert`, so a configured header always overwrites the
    /// backend's value of the same name.
    add_headers: Vec<(HeaderName, HeaderValue)>,
}

impl AccessControl {
    /// Resolve a location's access directives. `label` names the location in
    /// error messages (e.g. `location path "/admin"`). Returns `Ok(None)` when
    /// the location configures nothing.
    pub fn build(
        rules: &AccessRules,
        basic_auth: Option<&BasicAuthConfig>,
        max_body_bytes: Option<u64>,
        add_header: Option<&BTreeMap<String, String>>,
        label: &str,
    ) -> Result<Option<Self>, BoxError> {
        let basic_auth = basic_auth
            .map(|cfg| {
                BasicAuth::load(&cfg.users_file, &cfg.realm).map_err(|e| format!("{label}: {e}"))
            })
            .transpose()?;
        let mut add_headers = Vec::new();
        for (name, value) in add_header.into_iter().flatten() {
            let header_name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| format!("{label}: add_header {name:?}: invalid header name: {e}"))?;
            if matches!(
                header_name.as_str(),
                "connection" | "content-length" | "transfer-encoding"
            ) {
                return Err(format!(
                    "{label}: add_header {name:?}: framing headers cannot be set from config \
                     (they would desynchronise the message body)"
                )
                .into());
            }
            let header_value = HeaderValue::from_str(value)
                .map_err(|e| format!("{label}: add_header {name:?}: invalid header value: {e}"))?;
            add_headers.push((header_name, header_value));
        }
        if rules.is_empty()
            && basic_auth.is_none()
            && max_body_bytes.is_none()
            && add_headers.is_empty()
        {
            return Ok(None);
        }
        Ok(Some(Self {
            rules: rules.clone(),
            basic_auth,
            max_body_bytes,
            add_headers,
        }))
    }

    /// Decide whether to serve the request. Ordered like nginx's phases:
    /// `allow`/`deny` first (so a denied source learns nothing about the
    /// credentials), then authentication, then the body cap.
    pub fn evaluate(&self, headers: &HeaderMap, client_ip: Option<IpAddr>) -> Result<(), Denial> {
        if !self.rules.permits(client_ip) {
            return Err(Denial::Forbidden);
        }
        if let Some(auth) = &self.basic_auth
            && !auth.verify(headers.get(header::AUTHORIZATION))
        {
            return Err(Denial::Unauthorized);
        }
        if let Some(cap) = self.max_body_bytes
            && declared_body_exceeds(headers, cap)
        {
            return Err(Denial::PayloadTooLarge);
        }
        Ok(())
    }

    /// The bare denial response, with the location's `add_header` values
    /// already applied.
    pub fn denial_response(&self, denial: Denial) -> Response {
        let mut builder = Response::builder().status(denial.status());
        if denial == Denial::Unauthorized
            && let Some(auth) = &self.basic_auth
        {
            builder = builder.header(header::WWW_AUTHENTICATE, auth.challenge.clone());
        }
        let mut resp = builder
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
        self.apply_headers(resp.headers_mut());
        resp
    }

    /// Insert the configured headers, overwriting any value already present.
    pub fn apply_headers(&self, headers: &mut HeaderMap) {
        for (name, value) in &self.add_headers {
            headers.insert(name.clone(), value.clone());
        }
    }

    /// The location's body cap, if any. The caller enforces it on a streamed
    /// body (a declared `Content-Length` is rejected up front by
    /// [`Self::evaluate`]); the process-wide `BodyLimitLayer` still applies as
    /// an outer bound.
    pub fn body_cap(&self) -> Option<u64> {
        self.max_body_bytes
    }
}

/// Whether the request declares a `Content-Length` above `cap`. A body with no
/// (or an unparseable) `Content-Length` — a chunked upload — is not rejected
/// here; it is bounded by [`cap_body`] as it streams.
fn declared_body_exceeds(headers: &HeaderMap, cap: u64) -> bool {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .is_some_and(|len| len > cap)
}

// ---------------------------------------------------------------------------
// Streamed body cap
// ---------------------------------------------------------------------------

/// Wrap a request body so it errors once more than `cap` bytes have been read.
///
/// A declared `Content-Length` is rejected before the body is touched; this is
/// the other half, for chunked transfers (and any body whose length the framing
/// does not bound): the backend sees the upload abort mid-stream instead of
/// receiving an unbounded body. A body that is already complete is returned
/// unchanged — it cannot grow, and wrapping it would erase the "exactly zero
/// bytes" framing hint.
pub fn cap_body(body: Body, cap: u64) -> Body {
    if body.is_end_stream() {
        return body;
    }
    Body::new(BodyCap {
        inner: body,
        remaining: cap,
    })
}

pin_project! {
    /// Counts DATA-frame bytes and turns the frame that crosses the cap into
    /// an error. Trailer frames carry no body bytes and pass through.
    struct BodyCap {
        #[pin]
        inner: Body,
        remaining: u64,
    }
}

/// The error a [`BodyCap`] yields when the cap is crossed. Deliberately carries
/// no client data.
#[derive(Debug, Clone, Copy)]
struct BodyTooLarge;

impl fmt::Display for BodyTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("request body exceeded max_body_bytes")
    }
}

impl std::error::Error for BodyTooLarge {}

impl StreamingBody for BodyCap {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        match this.inner.poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let len = data.remaining() as u64;
                    if len > *this.remaining {
                        return Poll::Ready(Some(Err(Box::new(BodyTooLarge))));
                    }
                    *this.remaining -= len;
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::task::Waker;

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse::<Ipv4Addr>().unwrap())
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
    }

    fn rules(yaml: &str) -> AccessRules {
        serde_norway::from_str(yaml).expect("access rules")
    }

    fn trusted(ranges: &[&str]) -> TrustedProxies {
        TrustedProxies::new(
            ranges
                .iter()
                .map(|r| CidrRange::parse(r).unwrap())
                .collect(),
        )
    }

    // --- CidrRange: parsing and matching ------------------------------------

    #[test]
    fn cidr_matches_ipv4_prefix() {
        let lan = CidrRange::parse("10.0.0.0/8").unwrap();
        assert!(lan.contains(v4("10.1.2.3")));
        assert!(!lan.contains(v4("11.0.0.1")));
        let host = CidrRange::parse("192.168.1.5/32").unwrap();
        assert!(host.contains(v4("192.168.1.5")));
        assert!(!host.contains(v4("192.168.1.6")));
    }

    #[test]
    fn cidr_slash_zero_matches_whole_family() {
        let any4 = CidrRange::parse("0.0.0.0/0").unwrap();
        assert!(any4.contains(v4("8.8.8.8")));
        assert!(any4.contains(v4("0.0.0.0")));
        assert!(!any4.contains(v6("::1")), "families do not cross-match");
        let any6 = CidrRange::parse("::/0").unwrap();
        assert!(any6.contains(v6("2001:db8::1")));
        assert!(!any6.contains(v4("8.8.8.8")));
    }

    #[test]
    fn cidr_odd_prefixes_are_masked() {
        let odd = CidrRange::parse("192.168.0.0/17").unwrap();
        assert!(odd.contains(v4("192.168.127.255")));
        assert!(!odd.contains(v4("192.168.128.0")));
        // Host bits past the prefix are ignored, like nginx.
        let sloppy = CidrRange::parse("10.1.2.3/8").unwrap();
        assert_eq!(sloppy, CidrRange::parse("10.0.0.0/8").unwrap());
        assert!(sloppy.contains(v4("10.9.9.9")));
    }

    #[test]
    fn cidr_matches_ipv6_prefix() {
        let doc = CidrRange::parse("2001:db8::/32").unwrap();
        assert!(doc.contains(v6("2001:db8:1234::1")));
        assert!(!doc.contains(v6("2001:db9::1")));
        let loopback = CidrRange::parse("::1/128").unwrap();
        assert!(loopback.contains(v6("::1")));
        assert!(!loopback.contains(v6("::2")));
    }

    #[test]
    fn cidr_treats_v4_mapped_peer_as_v4() {
        let lan = CidrRange::parse("10.0.0.0/8").unwrap();
        assert!(lan.contains(v6("::ffff:10.1.2.3")));
        let proxies = trusted(&["10.0.0.0/8"]);
        assert!(proxies.contains(v6("::ffff:10.1.2.3")));
    }

    #[test]
    fn cidr_rejects_malformed_input() {
        for bad in [
            "",
            "10.0.0.0",
            "10.0.0.0/",
            "/8",
            "not-an-ip/8",
            "10.0.0.0/eight",
            "10.0.0.0/33",
            "::1/129",
            "10.0.0.0/-1",
            "::ffff:10.0.0.0/104",
            "10.0.0.0/8/8",
        ] {
            assert!(CidrRange::parse(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    // --- allow / deny ordering ---------------------------------------------

    #[test]
    fn rules_parse_in_document_order_across_both_lists() {
        let parsed = rules(
            r#"
deny: ["10.0.0.0/8"]
allow: ["all"]
"#,
        );
        assert!(!parsed.permits(Some(v4("10.1.1.1"))));
        assert!(parsed.permits(Some(v4("11.1.1.1"))));
    }

    #[test]
    fn rules_allow_then_deny_all_is_a_lan_allowlist() {
        let parsed = rules(
            r#"
allow: ["10.0.0.0/8", "192.168.1.0/24"]
deny: ["all"]
"#,
        );
        assert!(parsed.permits(Some(v4("10.1.1.1"))));
        assert!(parsed.permits(Some(v4("192.168.1.9"))));
        assert!(!parsed.permits(Some(v4("8.8.8.8"))));
        assert!(!parsed.permits(None), "`all` matches an unknown client too");
    }

    #[test]
    fn rules_first_match_wins() {
        let parsed = rules(
            r#"
allow: ["10.0.0.0/8"]
deny: ["10.1.0.0/16"]
"#,
        );
        assert!(
            parsed.permits(Some(v4("10.1.2.3"))),
            "the allow rule matches first"
        );
        let narrowed = rules(
            r#"
deny: ["10.1.0.0/16"]
allow: ["10.0.0.0/8"]
"#,
        );
        assert!(
            !narrowed.permits(Some(v4("10.1.2.3"))),
            "the deny rule matches first"
        );
        assert!(narrowed.permits(Some(v4("10.2.2.3"))));
    }

    #[test]
    fn rules_without_a_match_allow() {
        let parsed = rules(r#"deny: ["10.0.0.0/8"]"#);
        assert!(parsed.permits(Some(v4("8.8.8.8"))));
        assert!(parsed.permits(None));
        assert!(AccessRules::default().permits(Some(v4("8.8.8.8"))));
    }

    #[test]
    fn rules_reject_a_bad_cidr() {
        let err = serde_norway::from_str::<AccessRules>(r#"allow: ["10.0.0.0/64"]"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("longer than a 32-bit address"), "got: {err}");
    }

    #[test]
    fn rules_ignore_unrelated_keys() {
        let parsed = rules(
            r#"
path: /admin
proxy_pass: "http://127.0.0.1:9000"
deny: ["all"]
"#,
        );
        assert!(!parsed.permits(Some(v4("8.8.8.8"))));
    }

    // --- X-Forwarded-For resolution ----------------------------------------

    #[test]
    fn client_ip_is_the_peer_without_trusted_proxies() {
        let peer = v4("203.0.113.9");
        assert_eq!(resolve_client_ip(peer, None, &["1.2.3.4"]), peer);
        let empty = TrustedProxies::default();
        assert_eq!(resolve_client_ip(peer, Some(&empty), &["1.2.3.4"]), peer);
    }

    #[test]
    fn client_ip_ignores_forwarded_for_from_an_untrusted_peer() {
        let peer = v4("203.0.113.9");
        let proxies = trusted(&["10.0.0.0/8"]);
        assert_eq!(
            resolve_client_ip(peer, Some(&proxies), &["1.2.3.4, 10.0.0.1"]),
            peer,
            "a client that is not a trusted proxy cannot name itself"
        );
    }

    #[test]
    fn client_ip_walks_forwarded_for_from_the_right() {
        let proxies = trusted(&["10.0.0.0/8", "::1/128"]);
        let peer = v4("10.0.0.1");
        assert_eq!(
            resolve_client_ip(peer, Some(&proxies), &["198.51.100.7"]),
            v4("198.51.100.7")
        );
        // Two proxies: the rightmost untrusted hop is the real client.
        assert_eq!(
            resolve_client_ip(
                peer,
                Some(&proxies),
                &["198.51.100.7", "10.0.0.2", "10.0.0.3"]
            ),
            v4("198.51.100.7")
        );
        // A spoofed prefix appended by the client is ignored: the walk stops at
        // the first hop a trusted proxy actually added.
        assert_eq!(
            resolve_client_ip(
                peer,
                Some(&proxies),
                &["9.9.9.9", "198.51.100.7", "10.0.0.2"]
            ),
            v4("198.51.100.7")
        );
    }

    #[test]
    fn client_ip_falls_back_to_the_peer_for_a_fully_trusted_or_unparseable_chain() {
        let proxies = trusted(&["10.0.0.0/8"]);
        let peer = v4("10.0.0.1");
        assert_eq!(
            resolve_client_ip(peer, Some(&proxies), &["10.0.0.2, 10.0.0.3"]),
            peer
        );
        assert_eq!(resolve_client_ip(peer, Some(&proxies), &["garbage"]), peer);
        assert_eq!(resolve_client_ip(peer, Some(&proxies), &[]), peer);
    }

    #[test]
    fn client_ip_walks_ipv6_chains() {
        let proxies = trusted(&["::1/128"]);
        assert_eq!(
            resolve_client_ip(v6("::1"), Some(&proxies), &["2001:db8::5"]),
            v6("2001:db8::5")
        );
    }

    // --- basic auth ---------------------------------------------------------

    fn auth(users: &str, realm: &str) -> BasicAuth {
        let users = parse_users(users, Path::new("/nonexistent/users")).expect("users file");
        BasicAuth::from_users(users, realm).expect("basic auth")
    }

    fn authorization(user: &str, secret: &str) -> HeaderValue {
        let encoded = BASE64.encode(format!("{user}:{secret}"));
        HeaderValue::from_str(&format!("Basic {encoded}")).unwrap()
    }

    #[test]
    fn basic_auth_parses_plain_and_hex_secrets() {
        const HEX: &str = "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b";
        let users = parse_users(
            &format!(
                "# comment line\n\
                 \n\
                 alice:{{plain}}s3cret\n\
                 bob:{HEX}\n"
            ),
            Path::new("/x/users"),
        )
        .expect("users");
        assert_eq!(users.len(), 2);
        assert_eq!(users[0].secret_hash, sha256(b"s3cret"));
        assert_eq!(users[1].secret_hash, parse_hex32(HEX).unwrap());
    }

    #[test]
    fn basic_auth_accepts_uppercase_hex() {
        let upper = "2BB80D537B1DA3E38BD30361AA855686BDE0EACD7162FEF6A25FE97BF527A25B";
        let users = parse_users(&format!("bob:{upper}\n"), Path::new("/x")).unwrap();
        assert_eq!(
            users[0].secret_hash,
            parse_hex32(&upper.to_lowercase()).unwrap()
        );
    }

    #[test]
    fn basic_auth_rejects_malformed_users_files() {
        for (text, needle) in [
            ("alice\n", "expected `user:secret`"),
            ("alice:{plain}\n", "empty `{plain}` secret"),
            (":{plain}x\n", "empty username"),
            ("alice:deadbeef\n", "neither `{plain}<password>`"),
            (
                "alice:nothexnothexnothexnothexnothexnothexnothexnothexnothexnothexnothex\n",
                "neither `{plain}<password>`",
            ),
            ("alice:{plain}a\nalice:{plain}b\n", "duplicate user"),
        ] {
            let err = parse_users(text, Path::new("/x/users"))
                .unwrap_err()
                .to_string();
            assert!(err.contains(needle), "{text:?}: got {err}");
        }
    }

    #[test]
    fn basic_auth_verifies_both_secret_forms() {
        // sha256("hunter2"):
        let hunter2 = "f52fbd32b2b3b86ff88ef6c490628285f482af15ddcb29541f94bcf526a3f6c7";
        assert_eq!(parse_hex32(hunter2).unwrap(), sha256(b"hunter2"));
        let access = auth(&format!("alice:{{plain}}hunter2\nbob:{hunter2}\n"), "admin");
        assert!(access.verify(Some(&authorization("alice", "hunter2"))));
        assert!(access.verify(Some(&authorization("bob", "hunter2"))));
        assert!(!access.verify(Some(&authorization("alice", "wrong"))));
        assert!(!access.verify(Some(&authorization("nobody", "hunter2"))));
        assert!(!access.verify(None));
    }

    #[test]
    fn basic_auth_rejects_non_basic_or_garbage_headers() {
        let access = auth("alice:{plain}hunter2\n", "admin");
        for raw in [
            "Bearer abcdef",
            "Basic",
            "Basic !!!!",
            "Basic ",
            "Basic YWxpY2U=", // "alice" with no colon
        ] {
            let value = HeaderValue::from_str(raw).unwrap();
            assert!(
                !access.verify(Some(&value)),
                "{raw:?} must not authenticate"
            );
        }
    }

    #[test]
    fn basic_auth_rejects_a_broken_realm() {
        for realm in ["", "a\"b", "a\\b", "a\nb"] {
            let err = BasicAuth::from_users(Vec::new(), realm)
                .unwrap_err()
                .to_string();
            assert!(err.contains("realm"), "{realm:?}: got {err}");
        }
    }

    // --- AccessControl: evaluation and responses ---------------------------

    fn control(
        rules_yaml: &str,
        basic_auth: Option<&BasicAuthConfig>,
        cap: Option<u64>,
        add_header: Option<&BTreeMap<String, String>>,
    ) -> AccessControl {
        AccessControl::build(
            &rules(rules_yaml),
            basic_auth,
            cap,
            add_header,
            "location /x",
        )
        .expect("access control")
        .expect("some directives")
    }

    /// A `basic_auth` config backed by a freshly written users file.
    fn users_file(tag: &str, text: &str) -> BasicAuthConfig {
        let path =
            std::env::temp_dir().join(format!("cauterp-access-test-{}-{tag}", std::process::id()));
        std::fs::write(&path, text).expect("write users file");
        BasicAuthConfig {
            realm: "admin".to_string(),
            users_file: path,
        }
    }

    #[test]
    fn access_control_is_none_without_directives() {
        let built = AccessControl::build(&AccessRules::default(), None, None, None, "location /x")
            .expect("build");
        assert!(built.is_none());
    }

    #[test]
    fn evaluate_denies_by_source_then_credentials() {
        let denied = control(r#"deny: ["all"]"#, None, None, None);
        assert_eq!(
            denied.evaluate(&HeaderMap::new(), Some(v4("8.8.8.8"))),
            Err(Denial::Forbidden)
        );
        assert_eq!(Denial::Forbidden.status(), StatusCode::FORBIDDEN);
        assert_eq!(Denial::Forbidden.reason(), "source address not allowed");

        let allowed = control(r#"allow: ["10.0.0.0/8"]"#, None, None, None);
        assert_eq!(
            allowed.evaluate(&HeaderMap::new(), Some(v4("10.0.0.1"))),
            Ok(())
        );
    }

    #[test]
    fn unauthorized_response_carries_the_challenge() {
        let cfg = users_file("challenge", "alice:{plain}hunter2\n");
        let access = control("{}", Some(&cfg), None, None);
        let _ = std::fs::remove_file(&cfg.users_file);

        let mut headers = HeaderMap::new();
        assert_eq!(
            access.evaluate(&headers, Some(v4("10.0.0.1"))),
            Err(Denial::Unauthorized)
        );

        let resp = access.denial_response(Denial::Unauthorized);
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get(header::WWW_AUTHENTICATE).unwrap(),
            "Basic realm=\"admin\""
        );
        assert!(resp.body().is_end_stream(), "the denial body is empty");

        headers.insert(header::AUTHORIZATION, authorization("alice", "hunter2"));
        assert_eq!(access.evaluate(&headers, Some(v4("10.0.0.1"))), Ok(()));

        let forbidden = access.denial_response(Denial::Forbidden);
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert!(forbidden.headers().get(header::WWW_AUTHENTICATE).is_none());
    }

    #[test]
    fn declared_content_length_over_the_cap_is_rejected() {
        let with_length = |n: u64| {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_LENGTH,
                HeaderValue::from_str(&n.to_string()).unwrap(),
            );
            headers
        };
        assert!(!declared_body_exceeds(&with_length(1024), 1024));
        assert!(declared_body_exceeds(&with_length(1025), 1024));
        assert!(
            !declared_body_exceeds(&HeaderMap::new(), 1024),
            "no declared length is bounded while streaming, not here"
        );
        let mut junk = HeaderMap::new();
        junk.insert(header::CONTENT_LENGTH, HeaderValue::from_static("abc"));
        assert!(!declared_body_exceeds(&junk, 1024));

        // A zero cap rejects any declared body.
        let access = control("{}", None, Some(0), None);
        assert_eq!(
            access.evaluate(&with_length(1), None),
            Err(Denial::PayloadTooLarge)
        );
        assert_eq!(
            access.evaluate(&HeaderMap::new(), None),
            Ok(()),
            "a bodyless request still passes"
        );
    }

    #[test]
    fn body_cap_errors_once_the_cap_is_crossed() {
        /// A body that yields the given chunks, unbounded in size hints.
        struct Chunks(std::vec::IntoIter<Frame<Bytes>>);

        impl StreamingBody for Chunks {
            type Data = Bytes;
            type Error = BoxError;

            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
                Poll::Ready(self.get_mut().0.next().map(Ok))
            }
        }

        fn chunks(sizes: &[usize]) -> Body {
            Body::new(Chunks(
                sizes
                    .iter()
                    .map(|n| Frame::data(Bytes::from(vec![b'x'; *n])))
                    .collect::<Vec<_>>()
                    .into_iter(),
            ))
        }

        let cx = &mut Context::from_waker(Waker::noop());
        let mut under = Box::pin(cap_body(chunks(&[1, 1, 1]), 3));
        for _ in 0..3 {
            assert!(
                matches!(under.as_mut().poll_frame(cx), Poll::Ready(Some(Ok(_)))),
                "a body at the cap streams through"
            );
        }
        assert!(matches!(under.as_mut().poll_frame(cx), Poll::Ready(None)));

        let mut over = Box::pin(cap_body(chunks(&[1, 1, 1, 1]), 3));
        for _ in 0..3 {
            assert!(matches!(
                over.as_mut().poll_frame(cx),
                Poll::Ready(Some(Ok(_)))
            ));
        }
        match over.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Err(err))) => assert!(err.to_string().contains("max_body_bytes")),
            _ => panic!("the frame crossing the cap must error"),
        }

        let mut single = Box::pin(cap_body(chunks(&[4]), 3));
        assert!(matches!(
            single.as_mut().poll_frame(cx),
            Poll::Ready(Some(Err(_)))
        ));
    }

    #[test]
    fn add_header_overwrites_a_backend_value() {
        let mut map = BTreeMap::new();
        map.insert("X-Frame-Options".to_string(), "DENY".to_string());
        map.insert("x-content-type-options".to_string(), "nosniff".to_string());
        let access = control("{}", None, None, Some(&map));

        let mut resp = Response::builder()
            .header("x-frame-options", "SAMEORIGIN")
            .body(Body::empty())
            .unwrap();
        access.apply_headers(resp.headers_mut());
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );

        // Denials carry the same headers.
        let denied = access.denial_response(Denial::Forbidden);
        assert_eq!(denied.headers().get("x-frame-options").unwrap(), "DENY");
    }

    #[test]
    fn add_header_rejects_invalid_or_framing_names() {
        let mut map = BTreeMap::new();
        map.insert("bad header".to_string(), "x".to_string());
        let err = AccessControl::build(
            &AccessRules::default(),
            None,
            None,
            Some(&map),
            "location /x",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("invalid header name"), "got: {err}");

        for name in ["Content-Length", "Transfer-Encoding", "Connection"] {
            let mut map = BTreeMap::new();
            map.insert(name.to_string(), "1".to_string());
            let err = AccessControl::build(
                &AccessRules::default(),
                None,
                None,
                Some(&map),
                "location /x",
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("framing headers"), "{name}: got {err}");
        }
    }
}
