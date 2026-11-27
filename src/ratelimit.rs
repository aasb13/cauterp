//! Admission control: process-wide and per-client concurrency caps plus
//! token-bucket request rate limits.
//!
//! A reverse proxy with no admission control is trivially saturated: one client
//! that opens enough connections (or sends requests fast enough) takes every
//! worker, and the proxy stops serving everyone else. This module supplies the
//! three limits nginx spreads across `limit_conn` and `limit_req`:
//!
//!   - `limits.max_connections` — concurrent in-flight requests, process-wide;
//!   - `limits.connections_per_ip` — concurrent in-flight requests, per client IP;
//!   - `limits.rate` — a per-client-IP token bucket over request starts;
//!   - a location's `limit_req` — a token bucket scoped to that location, with
//!     the client IP, the domain or the location itself as the bucket key.
//!
//! Design notes, in the order they matter:
//!
//! **Bounded memory by construction.** Every bucket lives in a sharded map
//! ([`SHARDS`] `std::sync::Mutex` shards, each holding at most `cap / SHARDS`
//! entries) with a hard entry cap ([`MAX_BUCKETS`]). When a shard is full, a new
//! key evicts that shard's least recently used bucket, so a flood of distinct
//! source IPs cannot grow the map without bound — it only thrashes it, which is
//! exactly what a rate limiter should do under a flood. Cardinality is also
//! bounded by *keying*: a bucket key is a client IP, a configured domain, or a
//! location's configured path prefix — never the raw request path, which an
//! attacker controls and which would make the map infinite in a different way
//! (`GET /a`, `GET /b`, … each a fresh bucket).
//!
//! **Lazy refill, no timer.** A bucket stores its token count and the `Instant`
//! it was last touched; tokens are refilled from the elapsed time when the next
//! request arrives (`tokens = min(burst, tokens + elapsed * rps)`). A bucket for
//! a client that went away costs nothing until it is looked up again — and
//! looking it up again is exactly what evicts it when the map is full.
//!
//! **Injectible time.** [`Buckets::check_at`] takes the `now: Instant` it should
//! reason about, and [`Limiter::admit`] takes one too, so the refill arithmetic
//! and the burst behaviour are testable without a single `sleep`.
//!
//! **Counters are rebuilt on reload.** [`Limiter`] is built from the parsed
//! config and swapped wholesale on SIGHUP (like the routing table), so a reload
//! resets every bucket and every per-IP connection slot. That is a deliberate
//! consequence of "the config file is the source of truth" — it also means a
//! reload cannot be used as a way to *raise* a spent budget, only to reset it.
//!
//! **Rejections are cheap and quiet.** A rejection answers the configured status
//! (429, or 503), `Retry-After: 1`, an empty body, and `Connection: close` for
//! 503; it logs one WARN line carrying the bucket key and the limit, and it
//! produces no access-log entry (the caller returns no [`crate::proxy`] access
//! metadata for it, matching the other early exits).
//!
//! **Concurrency caps are non-blocking.** Admission uses
//! `Semaphore::try_acquire_owned` rather than waiting for a permit: a request
//! that cannot be admitted is rejected immediately instead of queuing inside the
//! proxy, which would convert a connection flood into unbounded memory held by
//! waiting futures. The permit is held for the request (see [`Admission`]) and
//! released by `Drop` on every exit path, including 444 and backend errors.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Instant;

use rama::error::BoxError;
use rama::http::{Body, HeaderName, Response, StatusCode};
use serde::Deserialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Number of shards every bounded map in this module is split into. Fixed so the
/// memory footprint is predictable: 16 mutexes, each covering `cap / 16` keys.
const SHARDS: usize = 16;

/// Hard cap on token buckets, process-wide (all limits together). At ~48 bytes
/// per entry this is a few megabytes — enough that a real client population
/// never thrashes it, small enough that a spoofed-source flood cannot exhaust
/// memory.
const MAX_BUCKETS: usize = 100_000;

/// Hard cap on per-IP connection semaphores. Each live semaphore corresponds to
/// an IP with an in-flight request, so this is bounded in practice by
/// `limits.max_connections`; the cap only matters against a spray of source IPs
/// that each hold one request.
const MAX_CONN_SLOT_KEYS: usize = 8_192;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// A token bucket's shape: sustained `rps` tokens per second refilled, up to
/// `burst` tokens banked. Both are `f64` so fractional rates (`rps: 0.5`, once
/// every two seconds) are expressible; a request costs the single token that
/// [`Buckets::check_at`] takes.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct RateSpec {
    /// Sustained refill rate, tokens per second.
    pub rps: f64,
    /// Bucket depth: the largest burst of requests admitted back-to-back after
    /// the bucket has been idle.
    pub burst: f64,
}

impl RateSpec {
    /// Reject a bucket that can never admit a request (`rps: 0`) or whose burst
    /// is smaller than one request. Both would be a silently dead limit, which
    /// reads in a config as "protected" while protecting nothing.
    fn validate(&self, owner: &str) -> Result<(), BoxError> {
        if !self.rps.is_finite() || self.rps <= 0.0 {
            return Err(format!(
                "{owner}: `rps` must be a positive number (got {}); a zero rate \
                 would reject every request",
                self.rps
            )
            .into());
        }
        if !self.burst.is_finite() || self.burst < 1.0 {
            return Err(format!("{owner}: `burst` must be at least 1 (got {})", self.burst).into());
        }
        Ok(())
    }
}

/// The optional top-level `limits` section of `config.yaml`.
///
/// Absent (the default) keeps the historical behaviour: no caps, no rate limit.
/// Each field is independent — a deployment can cap connections without a rate
/// limit, or rate-limit without a connection cap.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Limits {
    /// Concurrent in-flight requests allowed process-wide.
    #[serde(default)]
    pub max_connections: Option<usize>,
    /// Concurrent in-flight requests allowed per client IP. Bounds a single
    /// client even when the process-wide cap is generous.
    #[serde(default)]
    pub connections_per_ip: Option<usize>,
    /// Request-rate bucket per client IP (optional).
    #[serde(default)]
    pub rate: Option<RateSpec>,
}

impl Limits {
    /// Validate the section at config-load time so a bad limit fails loudly
    /// (including under `--validate`) instead of silently not limiting.
    pub fn validate(&self) -> Result<(), BoxError> {
        for (name, value) in [
            ("max_connections", self.max_connections),
            ("connections_per_ip", self.connections_per_ip),
        ] {
            if value == Some(0) {
                return Err(format!(
                    "limits: `{name}` must be at least 1 (0 would reject every request)"
                )
                .into());
            }
        }
        if let Some(rate) = &self.rate {
            rate.validate("limits.rate")?;
        }
        Ok(())
    }
}

/// What a location's `limit_req` counts its bucket per.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyKind {
    /// One bucket per (location, client IP) — the default: each client gets the
    /// full budget, and clients cannot spend each other's.
    #[default]
    Ip,
    /// One bucket per (location, requested domain): all clients of a domain
    /// share it. Matters for the `default` catch-all, where one location serves
    /// many hostnames.
    Domain,
    /// One bucket per location: every matched request shares it, regardless of
    /// client or domain — a bulkhead in front of one expensive location.
    Location,
}

/// The status a rejected request is answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectStatus {
    /// 429 Too Many Requests — the default, and the accurate answer for a rate
    /// limit (`Retry-After: 1` says exactly what to do about it).
    TooManyRequests,
    /// 503 Service Unavailable — for a limit that models an overloaded backend
    /// rather than a misbehaving client.
    ServiceUnavailable,
}

impl RejectStatus {
    fn code(self) -> StatusCode {
        match self {
            Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Self::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// A location's `limit_req`, as written in the config. Resolved into a
/// [`RequestLimit`] at config-load time by [`LimitReq::resolve`].
#[derive(Debug, Clone, Deserialize)]
pub struct LimitReq {
    /// Sustained rate, requests per second.
    pub rps: f64,
    /// Burst depth, in requests.
    pub burst: f64,
    /// What the bucket is counted per (default `ip`).
    #[serde(default)]
    pub key: KeyKind,
    /// Status for a rejected request: 429 (default) or 503.
    #[serde(default = "default_limit_status")]
    pub status: u16,
}

/// Serde default for [`LimitReq::status`] = `429`.
fn default_limit_status() -> u16 {
    429
}

impl LimitReq {
    /// Validate and resolve a location's `limit_req`. `owner` names the
    /// location in any error message (config errors must say which block is
    /// wrong, not just that something is).
    pub fn resolve(&self, owner: &str) -> Result<RequestLimit, BoxError> {
        let rate = RateSpec {
            rps: self.rps,
            burst: self.burst,
        };
        rate.validate(owner)?;
        let status = match self.status {
            429 => RejectStatus::TooManyRequests,
            503 => RejectStatus::ServiceUnavailable,
            other => {
                return Err(format!(
                    "{owner}: `status` {other} is not supported by limit_req (use 429 or 503)"
                )
                .into());
            }
        };
        Ok(RequestLimit {
            rate,
            key: self.key,
            status,
        })
    }
}

/// A location's `limit_req` after validation: the same numbers, with the key
/// and status as enums so neither can be re-interpreted at request time.
#[derive(Debug, Clone)]
pub struct RequestLimit {
    /// Bucket shape.
    pub rate: RateSpec,
    /// What the bucket is counted per.
    pub key: KeyKind,
    /// Status a rejected request gets.
    pub status: RejectStatus,
}

impl RequestLimit {
    /// The response for a request this limit rejected: the configured status,
    /// `Retry-After: 1`, an empty body, and `Connection: close` for 503.
    pub fn rejection(&self) -> Response {
        rejection_response(self.status.code())
    }
}

// ---------------------------------------------------------------------------
// Decisions
// ---------------------------------------------------------------------------

/// The outcome of one admission or rate check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Reject,
}

/// Build a rejection response: the status, `Retry-After: 1` (a rate limit is a
/// one-second-scale backpressure signal, not a "come back tomorrow"), an empty
/// body so nothing identifying is written back, and `Connection: close` for 503
/// — a client told the service is unavailable has no reason to keep a
/// connection open through it.
fn rejection_response(status: StatusCode) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header(HeaderName::from_static("retry-after"), "1");
    if status == StatusCode::SERVICE_UNAVAILABLE {
        builder = builder.header(HeaderName::from_static("connection"), "close");
    }
    builder
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

// ---------------------------------------------------------------------------
// Token buckets
// ---------------------------------------------------------------------------

/// One bucket: its remaining tokens and when they were last refilled.
#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// The sharded, hard-capped bucket store shared by every rate limit.
///
/// Keys are fully qualified by their caller (`"global|ip:1.2.3.4"`,
/// `"api.example.com/api|ip:…"`), so two limits never share a bucket. Each
/// shard is capped at `cap / SHARDS` entries; a new key in a full shard evicts
/// that shard's oldest bucket (see [`Buckets::evict_oldest`]).
struct Buckets {
    shards: Vec<Mutex<HashMap<String, Bucket>>>,
    /// Entries allowed per shard (`cap / SHARDS`, at least one).
    per_shard_cap: usize,
}

/// Shard index for `key`: FNV-1a over the bytes, so a key's shard is stable
/// across runs (this is a load-balancing choice, not a security boundary, but a
/// stable shard makes a misbehaving key reproducible in a test).
fn shard_index(key: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in key.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (hash % SHARDS as u64) as usize
}

impl Buckets {
    fn new(cap: usize) -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
            per_shard_cap: cap.div_ceil(SHARDS).max(1),
        }
    }

    fn shard(&self, key: &str) -> &Mutex<HashMap<String, Bucket>> {
        &self.shards[shard_index(key)]
    }

    /// Decide whether `key` may spend one token at `now`, refilling the bucket
    /// from the elapsed time first.
    ///
    /// Refill is lazy — `tokens = min(burst, tokens + elapsed * rps)` — so an
    /// idle client's bucket needs no timer or sweeper to become full again; the
    /// arithmetic reads the same whether the bucket was last touched a
    /// millisecond or a day ago. A new bucket starts full, so a client's first
    /// `burst` requests are always admitted.
    fn check_at(&self, key: &str, spec: &RateSpec, now: Instant) -> Decision {
        // A poisoned lock must not take the daemon down (`panic = "unwind"` is
        // deliberate): the bucket map is plain data and stays usable.
        let mut shard = self
            .shard(key)
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if !shard.contains_key(key) {
            if shard.len() >= self.per_shard_cap {
                Self::evict_oldest(&mut shard);
            }
            shard.insert(
                key.to_string(),
                Bucket {
                    tokens: spec.burst,
                    last: now,
                },
            );
        }

        let Some(bucket) = shard.get_mut(key) else {
            // Unreachable: the entry was just inserted above. Fail closed —
            // admitting here would silently disable the limit.
            return Decision::Reject;
        };
        if now > bucket.last {
            let elapsed = now.duration_since(bucket.last).as_secs_f64();
            bucket.tokens = (bucket.tokens + elapsed * spec.rps).min(spec.burst);
            bucket.last = now;
        }
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Decision::Allow
        } else {
            Decision::Reject
        }
    }

    /// Evict the least recently used bucket from one shard. A full bucket (one
    /// that has refilled to `burst`) is indistinguishable from a missing one, so
    /// an LRU victim also tends to be the cheapest to lose; preferring it
    /// explicitly would need the burst stored per entry for no additional
    /// guarantee, since LRU already bounds the map.
    fn evict_oldest(shard: &mut HashMap<String, Bucket>) {
        let victim = shard
            .iter()
            .min_by_key(|(_, bucket)| bucket.last)
            .map(|(key, _)| key.clone());
        if let Some(victim) = victim {
            shard.remove(&victim);
        }
    }

    /// Total entries, summed across shards. Test-only: production code never
    /// needs the count (the cap is enforced per shard).
    #[cfg(test)]
    fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .len()
            })
            .sum()
    }
}

// ---------------------------------------------------------------------------
// Per-IP connection slots
// ---------------------------------------------------------------------------

/// One client IP's in-flight request semaphore.
struct ConnSlot {
    sem: Arc<Semaphore>,
    /// Last time a request used this slot; the eviction order among idle slots.
    last: Instant,
}

/// Per-IP concurrency caps, as a sharded map of semaphores.
///
/// A semaphore per IP (rather than a counter) means the permit *is* the
/// bookkeeping: [`Admission`] holding an `OwnedSemaphorePermit` releases the
/// slot when it drops, so no code path can forget to decrement — an early
/// return, a 444, or a panic that unwinds through the request all release.
struct ConnSlots {
    shards: Vec<Mutex<HashMap<String, ConnSlot>>>,
    /// Permits per IP, i.e. the configured `connections_per_ip`.
    limit: usize,
    per_shard_cap: usize,
}

impl ConnSlots {
    fn new(limit: usize, cap: usize) -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
            limit,
            per_shard_cap: cap.div_ceil(SHARDS).max(1),
        }
    }

    /// Take one in-flight slot for `ip`, or `None` when that IP is already at
    /// its cap. Creates the IP's semaphore on first use.
    fn try_acquire(&self, ip: &str, now: Instant) -> Option<OwnedSemaphorePermit> {
        let mut shard = self.shards[shard_index(ip)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(slot) = shard.get_mut(ip) {
            slot.last = now;
            return slot.sem.clone().try_acquire_owned().ok();
        }

        if shard.len() >= self.per_shard_cap {
            Self::evict_one(&mut shard, self.limit);
        }
        // A fresh semaphore always has a permit, so this cannot fail; `.ok()`
        // keeps the code total rather than unwrapping a `Result`.
        let sem = Arc::new(Semaphore::new(self.limit));
        let permit = sem.clone().try_acquire_owned().ok();
        shard.insert(ip.to_string(), ConnSlot { sem, last: now });
        permit
    }

    /// Free one entry: an idle semaphore (all its permits returned) if there is
    /// one, else the least recently used. Evicting an idle slot drops no live
    /// permit, so it cannot let an IP exceed its cap; a busy slot is only chosen
    /// when every one of the shard's ~512 entries is in flight, and even then
    /// the process-wide cap still bounds the total.
    fn evict_one(shard: &mut HashMap<String, ConnSlot>, limit: usize) {
        let idle = shard
            .iter()
            .find(|(_, slot)| slot.sem.available_permits() == limit)
            .map(|(key, _)| key.clone());
        let victim = idle.or_else(|| {
            shard
                .iter()
                .min_by_key(|(_, slot)| slot.last)
                .map(|(key, _)| key.clone())
        });
        if let Some(victim) = victim {
            shard.remove(&victim);
        }
    }
}

// ---------------------------------------------------------------------------
// The limiter
// ---------------------------------------------------------------------------

/// The live admission state, built from [`Limits`] and swapped on SIGHUP.
///
/// One instance per process. Cloning is not supported on purpose: it owns the
/// semaphores that *are* the counters, so a copy would be a second, independent
/// set of limits. It is shared behind an `ArcSwap` instead (see
/// [`crate::proxy::ProxyService`]).
pub struct Limiter {
    /// Process-wide in-flight cap: (configured cap, semaphore).
    max_connections: Option<(usize, Arc<Semaphore>)>,
    /// Per-client-IP in-flight cap: (configured cap, slots).
    connections_per_ip: Option<(usize, ConnSlots)>,
    /// Per-client-IP request-rate bucket, when configured.
    rate: Option<RateSpec>,
    /// Bucket storage shared by the global rate and every location `limit_req`.
    buckets: Buckets,
}

/// The admission permits for one request, held for as long as the request is
/// being proxied and released by `Drop` — including on the 444 and error paths,
/// which is why nothing has to release them explicitly.
///
/// The fields are never read; holding them is the point.
#[allow(dead_code)]
pub struct Admission {
    _global: Option<OwnedSemaphorePermit>,
    _per_ip: Option<OwnedSemaphorePermit>,
}

impl Limiter {
    /// Build the live state from a validated [`Limits`] section. Validation
    /// (non-zero caps, positive rates) happens in `Config::from_str`, so this
    /// constructor is total: an invalid config never reaches it.
    pub fn new(limits: &Limits) -> Self {
        let max_connections = limits
            .max_connections
            .map(|cap| (cap, Arc::new(Semaphore::new(cap))));
        let connections_per_ip = limits
            .connections_per_ip
            .map(|cap| (cap, ConnSlots::new(cap, MAX_CONN_SLOT_KEYS)));
        Self {
            max_connections,
            connections_per_ip,
            rate: limits.rate,
            buckets: Buckets::new(MAX_BUCKETS),
        }
    }

    /// Admit one request against the process-wide cap, the per-IP cap and the
    /// global per-IP rate, in that order (cheapest first: a semaphore try, then
    /// a bucket lookup, then the per-IP slot which may allocate a semaphore).
    ///
    /// Non-blocking throughout: a request that cannot be admitted now is
    /// rejected now, with the response for the limit it hit. `now` is injected
    /// so the refill behaviour is testable without sleeping.
    pub fn admit(&self, peer: Option<IpAddr>, now: Instant) -> Result<Admission, Box<Response>> {
        let global = match &self.max_connections {
            Some((cap, sem)) => match sem.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    tracing::warn!(
                        limit = "max_connections",
                        cap = cap,
                        key = "process",
                        "connection limit exceeded",
                    );
                    return Err(Box::new(rejection_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                    )));
                }
            },
            None => None,
        };

        if let Some(rate) = &self.rate {
            let key = format!("global|ip:{}", ip_key(peer));
            if self.buckets.check_at(&key, rate, now) == Decision::Reject {
                tracing::warn!(
                    limit = "limits.rate",
                    key = %key,
                    rps = rate.rps,
                    burst = rate.burst,
                    "request rate limit exceeded",
                );
                return Err(Box::new(rejection_response(StatusCode::TOO_MANY_REQUESTS)));
            }
        }

        let per_ip = match &self.connections_per_ip {
            Some((cap, slots)) => {
                let key = ip_key(peer);
                match slots.try_acquire(&key, now) {
                    Some(permit) => Some(permit),
                    None => {
                        tracing::warn!(
                            limit = "connections_per_ip",
                            cap = cap,
                            key = %key,
                            "connection limit exceeded",
                        );
                        return Err(Box::new(rejection_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                        )));
                    }
                }
            }
            None => None,
        };

        Ok(Admission {
            _global: global,
            _per_ip: per_ip,
        })
    }

    /// Decide one location's `limit_req` for this request, at `now`.
    ///
    /// The bucket key is the location's namespace — `owner` (the configured
    /// domain whose routing config the location belongs to, or the catch-all's
    /// label) plus the location's *configured* path prefix, both fixed at config
    /// load — with what `key` selects appended: the client IP, the requested
    /// `domain`, or nothing for one shared bucket. Neither the request path nor
    /// any other client-controlled string is part of the key: the cardinality of
    /// the bucket map is determined by the config and the number of distinct
    /// clients, never by the request.
    pub fn check_request_at(
        &self,
        limit: &RequestLimit,
        owner: &str,
        domain: &str,
        location: &str,
        peer: Option<IpAddr>,
        now: Instant,
    ) -> Decision {
        let namespace = format!("{owner}{location}");
        let key = match limit.key {
            KeyKind::Ip => format!("{namespace}|ip:{}", ip_key(peer)),
            KeyKind::Domain => format!("{namespace}|domain:{domain}"),
            KeyKind::Location => format!("{namespace}|location"),
        };
        let decision = self.buckets.check_at(&key, &limit.rate, now);
        if decision == Decision::Reject {
            tracing::warn!(
                limit = "limit_req",
                key = %key,
                rps = limit.rate.rps,
                burst = limit.rate.burst,
                status = limit.status.code().as_u16(),
                "request rate limit exceeded",
            );
        }
        decision
    }
}

/// The bucket-key form of a client address. A request with no resolvable peer
/// address (no `SocketInfo`, no PROXY header — not expected on the TLS path)
/// shares one bucket rather than escaping the limit: `-` is a valid key, and a
/// shared bucket is the fail-closed reading.
fn ip_key(peer: Option<IpAddr>) -> String {
    match peer {
        Some(ip) => ip.to_string(),
        None => "-".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    fn ip(last: u8) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)))
    }

    fn spec(rps: f64, burst: f64) -> RateSpec {
        RateSpec { rps, burst }
    }

    fn config(text: &str) -> crate::Config {
        crate::Config::from_str(text).expect("config should parse")
    }

    // -- refill arithmetic ---------------------------------------------------

    #[test]
    fn bucket_admits_a_full_burst_then_rejects_immediately() {
        let buckets = Buckets::new(MAX_BUCKETS);
        let now = Instant::now();
        let limit = spec(1.0, 3.0);
        for _ in 0..3 {
            assert_eq!(
                buckets.check_at("k", &limit, now),
                Decision::Allow,
                "a new bucket starts full"
            );
        }
        assert_eq!(buckets.check_at("k", &limit, now), Decision::Reject);
    }

    #[test]
    fn bucket_refills_from_elapsed_time() {
        let buckets = Buckets::new(MAX_BUCKETS);
        let start = Instant::now();
        let limit = spec(10.0, 10.0);
        for _ in 0..10 {
            assert_eq!(buckets.check_at("k", &limit, start), Decision::Allow);
        }
        assert_eq!(buckets.check_at("k", &limit, start), Decision::Reject);
        // 500ms at 10 rps = 5 tokens.
        let later = start + Duration::from_millis(500);
        for _ in 0..5 {
            assert_eq!(buckets.check_at("k", &limit, later), Decision::Allow);
        }
        assert_eq!(buckets.check_at("k", &limit, later), Decision::Reject);
    }

    #[test]
    fn bucket_refill_stops_at_burst_after_a_long_idle_gap() {
        let buckets = Buckets::new(MAX_BUCKETS);
        let start = Instant::now();
        let limit = spec(100.0, 4.0);
        assert_eq!(buckets.check_at("k", &limit, start), Decision::Allow);
        // A day idle would be 8.6M tokens unbounded; the cap keeps it at 4.
        let idle = start + Duration::from_secs(24 * 60 * 60);
        for _ in 0..4 {
            assert_eq!(buckets.check_at("k", &limit, idle), Decision::Allow);
        }
        assert_eq!(buckets.check_at("k", &limit, idle), Decision::Reject);
    }

    #[test]
    fn bucket_fractional_rate_admits_one_per_interval() {
        let buckets = Buckets::new(MAX_BUCKETS);
        let start = Instant::now();
        let limit = spec(0.5, 1.0);
        assert_eq!(buckets.check_at("k", &limit, start), Decision::Allow);
        assert_eq!(buckets.check_at("k", &limit, start), Decision::Reject);
        let half = start + Duration::from_millis(1_000);
        assert_eq!(
            buckets.check_at("k", &limit, half),
            Decision::Reject,
            "0.5 tokens for one second is not yet a request"
        );
        let full = start + Duration::from_millis(2_000);
        assert_eq!(buckets.check_at("k", &limit, full), Decision::Allow);
    }

    #[test]
    fn buckets_of_two_keys_are_independent() {
        let buckets = Buckets::new(MAX_BUCKETS);
        let now = Instant::now();
        let limit = spec(1.0, 2.0);
        assert_eq!(buckets.check_at("a", &limit, now), Decision::Allow);
        assert_eq!(buckets.check_at("a", &limit, now), Decision::Allow);
        assert_eq!(buckets.check_at("a", &limit, now), Decision::Reject);
        assert_eq!(
            buckets.check_at("b", &limit, now),
            Decision::Allow,
            "one key's spend must not touch another's budget"
        );
    }

    #[test]
    fn bucket_map_evicts_instead_of_growing_past_its_cap() {
        // 16 entries total, one per shard.
        let buckets = Buckets::new(SHARDS);
        let now = Instant::now();
        let limit = spec(1.0, 1.0);
        for i in 0..1_000 {
            buckets.check_at(&format!("key-{i}"), &limit, now);
        }
        assert!(
            buckets.len() <= SHARDS,
            "bucket map grew to {} entries with a cap of {SHARDS}",
            buckets.len()
        );
    }

    #[test]
    fn bucket_eviction_drops_the_least_recently_used_key() {
        // One entry per shard, so any second key that lands in the same shard
        // must evict the first.
        let buckets = Buckets::new(SHARDS);
        let now = Instant::now();
        let limit = spec(0.001, 1.0);
        let oldest = "oldest";
        let shard = shard_index(oldest);
        let newer = (0..10_000)
            .map(|i| format!("key-{i}"))
            .find(|key| shard_index(key) == shard)
            .expect("another key lands in the same shard");

        assert_eq!(buckets.check_at(oldest, &limit, now), Decision::Allow);
        assert_eq!(
            buckets.check_at(oldest, &limit, now),
            Decision::Reject,
            "the bucket is spent"
        );
        assert_eq!(buckets.check_at(&newer, &limit, now), Decision::Allow);
        assert_eq!(
            buckets.check_at(oldest, &limit, now),
            Decision::Allow,
            "the spent bucket was evicted, so `oldest` starts full again"
        );
        assert!(buckets.len() <= SHARDS);
    }

    // -- global and per-IP admission -----------------------------------------

    fn limiter(yaml_limits: &str) -> Limiter {
        let parsed: Limits = serde_norway::from_str(yaml_limits).expect("limits should parse");
        parsed.validate().expect("limits should validate");
        Limiter::new(&parsed)
    }

    #[test]
    fn global_connection_cap_rejects_beyond_the_process_limit() {
        let limiter = limiter("max_connections: 2\n");
        let now = Instant::now();
        let Ok(first) = limiter.admit(ip(1), now) else {
            panic!("first request must be admitted")
        };
        let Ok(second) = limiter.admit(ip(2), now) else {
            panic!("second request must be admitted")
        };
        let Err(rejected) = limiter.admit(ip(3), now) else {
            panic!("third request is over the process cap")
        };
        assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            rejected
                .headers()
                .get(HeaderName::from_static("retry-after"))
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        assert_eq!(
            rejected
                .headers()
                .get(HeaderName::from_static("connection"))
                .and_then(|v| v.to_str().ok()),
            Some("close")
        );
        // Releasing a permit frees the slot again (no leak on the allow path).
        drop(first);
        assert!(limiter.admit(ip(3), now).is_ok());
        drop(second);
    }

    #[test]
    fn per_ip_connection_cap_is_counted_per_client() {
        let limiter = limiter("connections_per_ip: 1\n");
        let now = Instant::now();
        let Ok(a) = limiter.admit(ip(1), now) else {
            panic!("first request from ip 1 must be admitted")
        };
        assert!(
            limiter.admit(ip(1), now).is_err(),
            "a second concurrent request from one IP must be rejected"
        );
        assert!(
            limiter.admit(ip(2), now).is_ok(),
            "another IP keeps its own slot"
        );
        drop(a);
        assert!(
            limiter.admit(ip(1), now).is_ok(),
            "dropping the permit released the slot"
        );
    }

    #[test]
    fn global_rate_limit_is_counted_per_client_ip() {
        let limiter = limiter("rate:\n  rps: 1\n  burst: 2\n");
        let now = Instant::now();
        assert!(limiter.admit(ip(1), now).is_ok());
        assert!(limiter.admit(ip(1), now).is_ok());
        let Err(rejected) = limiter.admit(ip(1), now) else {
            panic!("third request is over the burst")
        };
        assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            rejected
                .headers()
                .get(HeaderName::from_static("connection")),
            None,
            "429 keeps the connection (only 503 closes it)"
        );
        assert!(
            limiter.admit(ip(2), now).is_ok(),
            "another IP has its own bucket"
        );
    }

    // -- per-location limits -------------------------------------------------

    fn request_limit(rps: f64, burst: f64, key: KeyKind, status: RejectStatus) -> RequestLimit {
        RequestLimit {
            rate: RateSpec { rps, burst },
            key,
            status,
        }
    }

    #[test]
    fn domain_key_isolates_domains_for_one_ip() {
        let limiter = limiter("{}");
        let now = Instant::now();
        let limit = request_limit(1.0, 1.0, KeyKind::Domain, RejectStatus::TooManyRequests);
        assert_eq!(
            limiter.check_request_at(&limit, "a.example", "a.example", "/api", ip(1), now),
            Decision::Allow
        );
        assert_eq!(
            limiter.check_request_at(&limit, "a.example", "a.example", "/api", ip(1), now),
            Decision::Reject
        );
        assert_eq!(
            limiter.check_request_at(&limit, "b.example", "b.example", "/api", ip(1), now),
            Decision::Allow,
            "the second domain has its own bucket"
        );
    }

    #[test]
    fn ip_key_isolates_clients_within_one_location() {
        let limiter = limiter("{}");
        let now = Instant::now();
        let limit = request_limit(1.0, 1.0, KeyKind::Ip, RejectStatus::TooManyRequests);
        assert_eq!(
            limiter.check_request_at(&limit, "a.example", "a.example", "/api", ip(1), now),
            Decision::Allow
        );
        assert_eq!(
            limiter.check_request_at(&limit, "a.example", "a.example", "/api", ip(1), now),
            Decision::Reject
        );
        assert_eq!(
            limiter.check_request_at(&limit, "a.example", "a.example", "/api", ip(2), now),
            Decision::Allow
        );
    }

    #[test]
    fn location_key_shares_one_bucket_across_clients_and_domains() {
        let limiter = limiter("{}");
        let now = Instant::now();
        let limit = request_limit(1.0, 1.0, KeyKind::Location, RejectStatus::TooManyRequests);
        assert_eq!(
            limiter.check_request_at(&limit, "a.example", "a.example", "/api", ip(1), now),
            Decision::Allow
        );
        assert_eq!(
            limiter.check_request_at(&limit, "a.example", "b.example", "/api", ip(2), now),
            Decision::Reject,
            "one bucket for the location, whatever the client or the host"
        );
    }

    #[test]
    fn absent_limits_enforce_nothing() {
        // Rate limiting is opt-in: with no `limits` section the limiter holds
        // no caps, no per-IP slots and no bucket, so admission can never
        // refuse -- however hard a single client leans on it.
        let limiter = Limiter::new(&Limits::default());
        let now = Instant::now();
        let peer = Some("198.51.100.7".parse().expect("client address"));
        for _ in 0..10_000 {
            assert!(
                limiter.admit(peer, now).is_ok(),
                "an unconfigured limiter refused a request"
            );
        }
    }

    #[test]
    fn rejection_status_is_429_by_default_and_503_when_configured() {
        let default = RequestLimit {
            rate: RateSpec {
                rps: 1.0,
                burst: 1.0,
            },
            key: KeyKind::Ip,
            status: RejectStatus::TooManyRequests,
        };
        assert_eq!(default.rejection().status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            default
                .rejection()
                .headers()
                .get(HeaderName::from_static("connection")),
            None
        );

        let unavailable = RequestLimit {
            status: RejectStatus::ServiceUnavailable,
            ..default
        };
        let response = unavailable.rejection();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(HeaderName::from_static("retry-after"))
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        assert_eq!(
            response
                .headers()
                .get(HeaderName::from_static("connection"))
                .and_then(|v| v.to_str().ok()),
            Some("close")
        );
    }

    // -- config parsing ------------------------------------------------------

    #[test]
    fn config_parses_the_limits_section() {
        let cfg = config(
            r#"
limits:
  max_connections: 5000
  connections_per_ip: 200
  rate:
    rps: 100
    burst: 200
domains:
  - name: api.example.com
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
"#,
        );
        let limits = cfg.limits.expect("limits section");
        assert_eq!(limits.max_connections, Some(5000));
        assert_eq!(limits.connections_per_ip, Some(200));
        let rate = limits.rate.expect("rate bucket");
        assert_eq!(rate.rps, 100.0);
        assert_eq!(rate.burst, 200.0);
    }

    #[test]
    fn config_without_limits_section_has_no_limits() {
        let cfg = config(
            r#"
domains:
  - name: api.example.com
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
"#,
        );
        assert!(cfg.limits.is_none());
    }

    #[test]
    fn config_parses_a_location_limit_req() {
        let cfg = config(
            r#"
domains:
  - name: api.example.com
    locations:
      - path: /api
        proxy_pass: "http://127.0.0.1:5000"
        limit_req:
          rps: 20
          burst: 40
          key: domain
          status: 503
"#,
        );
        let loc = &cfg.domains[0].locations[0];
        let resolved = crate::proxy::resolve_location(loc, "/api").expect("location resolves");
        let limit = resolved.limit.expect("limit_req resolved");
        assert_eq!(limit.rate.rps, 20.0);
        assert_eq!(limit.rate.burst, 40.0);
        assert_eq!(limit.key, KeyKind::Domain);
        assert_eq!(limit.status, RejectStatus::ServiceUnavailable);
    }

    #[test]
    fn config_limit_req_defaults_to_ip_key_and_429() {
        let cfg = config(
            r#"
domains:
  - name: api.example.com
    locations:
      - path: /api
        proxy_pass: "http://127.0.0.1:5000"
        limit_req:
          rps: 20
          burst: 40
"#,
        );
        let resolved =
            crate::proxy::resolve_location(&cfg.domains[0].locations[0], "/api").expect("resolves");
        let limit = resolved.limit.expect("limit_req resolved");
        assert_eq!(limit.key, KeyKind::Ip);
        assert_eq!(limit.status, RejectStatus::TooManyRequests);
    }

    /// A rejected config's error in both its `Display` and `Debug` form: a serde
    /// error is wrapped in rama's context type, and which layer carries the
    /// message differs between the two representations, so assertions that only
    /// care "the right reason was reported" check both.
    fn parse_error(text: &str) -> String {
        let err = crate::Config::from_str(text).expect_err("config must be rejected");
        format!("{err} | {err:?}")
    }

    #[test]
    fn config_rejects_zero_rps() {
        let err = parse_error(
            r#"
limits:
  rate:
    rps: 0
    burst: 10
domains:
  - name: api.example.com
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
"#,
        );
        assert!(err.contains("rps"), "got: {err}");
    }

    #[test]
    fn config_rejects_zero_burst() {
        let err = parse_error(
            r#"
limits:
  rate:
    rps: 10
    burst: 0
domains:
  - name: api.example.com
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
"#,
        );
        assert!(err.contains("burst"), "got: {err}");
    }

    #[test]
    fn config_rejects_zero_connection_caps() {
        let err = parse_error(
            r#"
limits:
  max_connections: 0
domains:
  - name: api.example.com
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
"#,
        );
        assert!(err.contains("max_connections"), "got: {err}");

        let err = parse_error(
            r#"
limits:
  connections_per_ip: 0
domains:
  - name: api.example.com
    locations:
      - proxy_pass: "http://127.0.0.1:5000"
"#,
        );
        assert!(err.contains("connections_per_ip"), "got: {err}");
    }

    #[test]
    fn config_rejects_unknown_limit_req_key() {
        let err = parse_error(
            r#"
domains:
  - name: api.example.com
    locations:
      - path: /api
        proxy_pass: "http://127.0.0.1:5000"
        limit_req:
          rps: 20
          burst: 40
          key: path
"#,
        );
        assert!(err.contains("unknown variant"), "got: {err}");
        assert!(err.contains("path"), "got: {err}");
    }

    #[test]
    fn config_rejects_unsupported_limit_req_status() {
        let err = parse_error(
            r#"
domains:
  - name: api.example.com
    locations:
      - path: /api
        proxy_pass: "http://127.0.0.1:5000"
        limit_req:
          rps: 20
          burst: 40
          status: 403
"#,
        );
        assert!(err.contains("status"), "got: {err}");
    }

    #[test]
    fn config_rejects_zero_rps_in_a_location_limit() {
        let err = parse_error(
            r#"
domains:
  - name: api.example.com
    locations:
      - path: /api
        proxy_pass: "http://127.0.0.1:5000"
        limit_req:
          rps: 0
          burst: 40
"#,
        );
        assert!(err.contains("rps"), "got: {err}");
    }
}
