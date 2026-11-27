//! Process-wide metrics registry and the text it renders.
//!
//! The proxy is otherwise blind: once it is running, the only evidence of what
//! it is doing is the access log, which is per-request prose rather than
//! something a scraper can rate. This module is the machine-readable half —
//! counters a monitoring system can scrape (Prometheus exposition, served on
//! the reserved `service` domain at `/metrics`) plus a compact JSON summary for
//! a human (`/status`).
//!
//! Two properties shape the design:
//!
//!   - **No lock on the request path.** Every counter is a plain atomic, read
//!     and written with `Relaxed`. Causal order between counters does not
//!     matter to a scraper (it reads at a point in time and computes rates),
//!     and an atomic that does not touch the cache line of another thread's
//!     `Arc` refcount keeps a hot proxy line cheap.
//!   - **Bounded cardinality.** A label value is never taken from the request:
//!     domains are interned to a small dense index at config load (capped at
//!     [`MAX_DOMAIN_SLOTS`], with an overflow bucket) and cached in each
//!     [`crate::proxy::RouteConfig`], methods are normalized to a fixed
//!     vocabulary, and a status is stored by its numeric code. No path and no
//!     raw `Host` ever becomes a label, so a scan of random hostnames cannot
//!     make the scrape grow without bound.
//!
//! Per-domain state lives in fixed-size arrays of atomics allocated once, when
//! the domain is first interned (config load, not request time). A proxy with
//! 20 configured domains therefore carries ~800 KiB of counters, never more;
//! nothing on the request path allocates.
//!
//! Rendering is a pure function of a [`Snapshot`] — a plain-data copy of the
//! counters — so the exposition format (escaping, cumulative histogram
//! buckets, ordering) is unit-testable without a running proxy.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;

/// Total number of domain label slots, including the two reserved ones
/// ([`UNMATCHED_INDEX`], [`OVERFLOW_INDEX`]). A config with more distinct
/// domains than this still serves correctly; every domain past the cap shares
/// the `(overflow)` label, which keeps the scrape bounded at the cost of some
/// detail. 256 slots is far past any sane host count and costs roughly 40 KiB
/// per configured domain.
pub const MAX_DOMAIN_SLOTS: usize = 256;

/// Slot for a request that matched no configured domain (the `default`
/// catch-all, and every rejected request — a 444 never reaches a backend, so
/// attributing it to a hostname would invent a destination).
pub const UNMATCHED_INDEX: u16 = 0;

/// Slot shared by every domain interned after the table is full.
pub const OVERFLOW_INDEX: u16 = 1;

const UNMATCHED_LABEL: &str = "(unmatched)";
const OVERFLOW_LABEL: &str = "(overflow)";

/// Path of the JSON status page on the reserved domain. Fixed rather than
/// configurable: `/metrics` and `/health` are the paths a deploy may need to
/// move (a scrape behind an ingress that rewrites paths), while `/status` is a
/// debugging aid reached by hand.
pub const STATUS_PATH: &str = "/status";

/// The method vocabulary. HTTP methods are case-sensitive tokens (RFC 9110
/// §9.1) and a client may send any token at all, so anything unfamiliar is
/// folded into `OTHER` instead of becoming a label of its own.
const METHODS: [&str; 10] = [
    "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "CONNECT", "OTHER",
];
const OTHER_METHOD: usize = METHODS.len() - 1;

/// Statuses are stored by exact code, `100..=599`. 444 (nginx's "close with
/// nothing") is inside that window even though it is not an IANA code.
const STATUS_MIN: u16 = 100;
const STATUS_COUNT: usize = 500;

/// Status classes for `cauterp_responses_total`. `other` is unreachable from
/// the proxy (every response it produces has a 1xx–5xx code) but keeps a
/// malformed status from being silently attributed to 5xx.
const CLASSES: [&str; 6] = ["1xx", "2xx", "3xx", "4xx", "5xx", "other"];
const CLASS_COUNT: usize = CLASSES.len();
const OTHER_CLASS: usize = CLASS_COUNT - 1;

/// Duration histogram boundaries in seconds (Prometheus' conventional HTTP
/// latency buckets). Both the numeric limits and their rendered labels are
/// spelled out so the exposition never depends on float formatting (`0.1`
/// must render as `0.1`, not `0.10000000000000001`).
const BUCKET_LIMITS: [f64; 12] = [
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];
const BUCKET_LABELS: [&str; 12] = [
    "0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10",
];
const BUCKET_COUNT: usize = BUCKET_LIMITS.len();

/// Backend failure kinds for `cauterp_upstream_errors_total`.
const UPSTREAM_KINDS: [&str; 4] = ["connect", "timeout", "stale_retry", "status_5xx"];
const UPSTREAM_KIND_COUNT: usize = UPSTREAM_KINDS.len();

/// Why a request was refused before it reached a backend
/// (`cauterp_rejected_total`). `rate_limit`, `denied` and `auth` have no call
/// site yet — access control is a separate work package — but the vocabulary
/// is fixed here so a scraper's query does not have to change when it lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// The TLS SNI and the HTTP `Host`/`:authority` disagree (anti-smuggling).
    SniHostMismatch,
    /// Neither the SNI nor the request host names a configured domain.
    UnknownDomain,
    /// The connection carried no SNI at all.
    NoSni,
    /// Rate limited before routing.
    RateLimit,
    /// Denied by an access-control rule.
    Denied,
    /// Authentication required or rejected.
    Auth,
}

impl RejectReason {
    const ALL: [RejectReason; 6] = [
        RejectReason::SniHostMismatch,
        RejectReason::UnknownDomain,
        RejectReason::NoSni,
        RejectReason::RateLimit,
        RejectReason::Denied,
        RejectReason::Auth,
    ];

    fn index(self) -> usize {
        match self {
            RejectReason::SniHostMismatch => 0,
            RejectReason::UnknownDomain => 1,
            RejectReason::NoSni => 2,
            RejectReason::RateLimit => 3,
            RejectReason::Denied => 4,
            RejectReason::Auth => 5,
        }
    }

    /// The `reason` label value.
    pub fn as_str(self) -> &'static str {
        match self {
            RejectReason::SniHostMismatch => "sni_host_mismatch",
            RejectReason::UnknownDomain => "unknown_domain",
            RejectReason::NoSni => "no_sni",
            RejectReason::RateLimit => "rate_limit",
            RejectReason::Denied => "denied",
            RejectReason::Auth => "auth",
        }
    }
}

const REASON_COUNT: usize = RejectReason::ALL.len();

/// A backend failure (`cauterp_upstream_errors_total`). `StaleRetry` counts a
/// request that had to be replayed on a fresh connection because the pooled one
/// had been closed by the backend while idle — a recovered condition, not a
/// failure the client saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamError {
    /// The backend connection could not be established or the request failed.
    Connect,
    /// The backend did not answer within `--backend-timeout-secs` (504).
    Timeout,
    /// A pooled connection was found dead and the request was replayed.
    StaleRetry,
    /// The backend answered with a 5xx.
    Status5xx,
}

impl UpstreamError {
    fn index(self) -> usize {
        match self {
            UpstreamError::Connect => 0,
            UpstreamError::Timeout => 1,
            UpstreamError::StaleRetry => 2,
            UpstreamError::Status5xx => 3,
        }
    }
}

/// `cauterp_config_reloads_total` label values: `ok` / `failed`.
const RELOAD_RESULTS: [&str; 2] = ["ok", "failed"];

// ---------------------------------------------------------------------------
// Per-domain counters
// ---------------------------------------------------------------------------

/// The counters for one domain label slot. Every field is a fixed-size array or
/// a single atomic, so a recording call is a handful of `Relaxed` increments
/// with no allocation and no lock.
struct DomainMetrics {
    /// Pre-validated label value (`(unmatched)`, `(overflow)`, or a configured
    /// domain name).
    label: String,
    /// `[method][status]`, flattened: `methods * STATUS_COUNT`.
    requests: Box<[AtomicU64]>,
    /// One counter per status class.
    classes: [AtomicU64; CLASS_COUNT],
    /// Bytes of response body actually streamed to clients.
    response_bytes: AtomicU64,
    /// Non-cumulative bucket counts; the exposition accumulates them at render
    /// time. Observing a duration above the last finite bucket increments only
    /// `duration_count`, which is what the `+Inf` bucket reports.
    duration_buckets: [AtomicU64; BUCKET_COUNT],
    /// Sum of observed seconds, stored as `f64::to_bits` (there is no
    /// `AtomicF64`; a `compare_exchange` loop over the bit pattern is the
    /// standard stand-in).
    duration_sum_bits: AtomicU64,
    duration_count: AtomicU64,
    upstream_errors: [AtomicU64; UPSTREAM_KIND_COUNT],
}

impl DomainMetrics {
    fn new(label: &str) -> Self {
        Self {
            label: label.to_string(),
            requests: (0..METHODS.len() * STATUS_COUNT)
                .map(|_| AtomicU64::new(0))
                .collect(),
            classes: std::array::from_fn(|_| AtomicU64::new(0)),
            response_bytes: AtomicU64::new(0),
            duration_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            duration_sum_bits: AtomicU64::new(0),
            duration_count: AtomicU64::new(0),
            upstream_errors: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

/// Index of `method` in [`METHODS`]; any unknown token is `OTHER`.
fn method_index(method: &str) -> usize {
    METHODS
        .iter()
        .position(|known| *known == method)
        .unwrap_or(OTHER_METHOD)
}

/// Offset of `status` inside the per-domain status range, or `None` for a code
/// outside `100..=599` (which cannot be rendered as a three-digit label).
fn status_slot(status: u16) -> Option<usize> {
    if (STATUS_MIN..STATUS_MIN + STATUS_COUNT as u16).contains(&status) {
        Some((status - STATUS_MIN) as usize)
    } else {
        None
    }
}

/// Index of the status class a code belongs to.
fn class_index(status: u16) -> usize {
    match status / 100 {
        1 => 0,
        2 => 1,
        3 => 2,
        4 => 3,
        5 => 4,
        _ => OTHER_CLASS,
    }
}

/// Add `value` to an `f64` stored in an atomic's bit pattern.
fn add_f64(cell: &AtomicU64, value: f64) {
    let mut current = cell.load(Ordering::Relaxed);
    loop {
        let next = (f64::from_bits(current) + value).to_bits();
        match cell.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}

/// Whether a name is safe to use as a `domain` label value. Config loading
/// already normalizes hostnames (`normalize_domain_name`), so this is the last
/// line of defence, not the primary validation: anything outside the hostname
/// alphabet (ASCII alphanumerics, `.`, `-`, `_`) is refused and folded into the
/// overflow bucket rather than escaped into the scrape.
fn is_label_safe_domain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Domain-name → slot interner.
///
/// Slots are append-only and never recycled: a route resolved against an older
/// config keeps its (still valid) index across a hot reload, which is why an
/// index can be cached in [`crate::proxy::RouteConfig`]. The consequence is
/// that reloading a config with an ever-changing set of names eventually fills
/// the table and everything new lands in the overflow bucket — bounded detail,
/// never unbounded memory.
struct Interner {
    capacity: usize,
    ids: HashMap<String, u16>,
    slots: Vec<Arc<DomainMetrics>>,
}

impl Interner {
    fn new(capacity: usize) -> Self {
        let slots = vec![
            Arc::new(DomainMetrics::new(UNMATCHED_LABEL)),
            Arc::new(DomainMetrics::new(OVERFLOW_LABEL)),
        ];
        Self {
            capacity,
            ids: HashMap::new(),
            slots,
        }
    }

    /// Resolve `name` to its slot, allocating one while the table has room.
    ///
    /// Only allocated slots are memoized: a name that fell into the overflow
    /// bucket costs one hash lookup per request but cannot grow `ids` without
    /// bound across reloads.
    fn resolve(&mut self, name: &str) -> u16 {
        if let Some(&index) = self.ids.get(name) {
            return index;
        }
        if self.slots.len() >= self.capacity || !is_label_safe_domain(name) {
            return OVERFLOW_INDEX;
        }
        let index = self.slots.len() as u16;
        self.slots.push(Arc::new(DomainMetrics::new(name)));
        self.ids.insert(name.to_string(), index);
        index
    }
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// An immutable view of the domain table, swapped as a whole when a new domain
/// is interned. `ArcSwap` (already a dependency for config hot-reload) makes
/// the request path's read a single atomic load instead of a lock.
struct DomainTable {
    slots: Vec<Arc<DomainMetrics>>,
}

/// The process-wide counters.
pub struct Registry {
    started: Instant,
    started_at: String,
    table: ArcSwap<DomainTable>,
    interner: Mutex<Interner>,
    rejected: [AtomicU64; REASON_COUNT],
    reloads: [AtomicU64; 2],
    active: AtomicI64,
}

impl Registry {
    fn new() -> Self {
        let interner = Interner::new(MAX_DOMAIN_SLOTS);
        let table = DomainTable {
            slots: interner.slots.clone(),
        };
        Self {
            started: Instant::now(),
            started_at: format_started_at(),
            table: ArcSwap::from_pointee(table),
            interner: Mutex::new(interner),
            rejected: std::array::from_fn(|_| AtomicU64::new(0)),
            reloads: std::array::from_fn(|_| AtomicU64::new(0)),
            active: AtomicI64::new(0),
        }
    }

    /// Resolve a configured domain name to its label slot (see
    /// [`Interner::resolve`]).
    fn domain_index(&self, name: &str) -> u16 {
        // A poisoned mutex only means another thread panicked while interning;
        // the table is still consistent (the push either happened or it did
        // not), so recovering the guard is correct and keeps metrics from
        // turning a request-path panic into a permanent one.
        let mut interner = self
            .interner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = interner.slots.len();
        let index = interner.resolve(name);
        if interner.slots.len() != before {
            self.table.store(Arc::new(DomainTable {
                slots: interner.slots.clone(),
            }));
        }
        index
    }

    fn record_request(&self, domain: u16, method: &str, status: u16, elapsed: Duration) {
        let table = self.table.load();
        let Some(slot) = table.slots.get(domain as usize) else {
            return;
        };
        // A status outside 100..=599 has no valid three-digit label and cannot
        // be produced by rama's HTTP layer, so the request is not recorded.
        let Some(status_slot) = status_slot(status) else {
            return;
        };
        slot.requests[method_index(method) * STATUS_COUNT + status_slot]
            .fetch_add(1, Ordering::Relaxed);
        slot.classes[class_index(status)].fetch_add(1, Ordering::Relaxed);

        let secs = elapsed.as_secs_f64();
        if let Some(bucket) = BUCKET_LIMITS.iter().position(|limit| secs <= *limit) {
            slot.duration_buckets[bucket].fetch_add(1, Ordering::Relaxed);
        }
        add_f64(&slot.duration_sum_bits, secs);
        slot.duration_count.fetch_add(1, Ordering::Relaxed);
    }

    fn record_upstream_error(&self, domain: u16, kind: UpstreamError) {
        let table = self.table.load();
        if let Some(slot) = table.slots.get(domain as usize) {
            slot.upstream_errors[kind.index()].fetch_add(1, Ordering::Relaxed);
        }
    }

    fn add_response_bytes(&self, domain: u16, bytes: u64) {
        let table = self.table.load();
        if let Some(slot) = table.slots.get(domain as usize) {
            slot.response_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn record_rejected(&self, reason: RejectReason) {
        self.rejected[reason.index()].fetch_add(1, Ordering::Relaxed);
    }

    fn record_config_reload(&self, ok: bool) {
        self.reloads[usize::from(!ok)].fetch_add(1, Ordering::Relaxed);
    }

    fn enter(&'static self) -> ActiveRequest {
        self.active.fetch_add(1, Ordering::Relaxed);
        ActiveRequest { registry: self }
    }

    /// Copy the counters into plain data for rendering.
    fn snapshot(&self) -> Snapshot {
        let table = self.table.load();
        let mut domains = Vec::with_capacity(table.slots.len());
        for slot in table.slots.iter() {
            let mut requests = Vec::new();
            for (method_slot, &method) in METHODS.iter().enumerate() {
                for status_offset in 0..STATUS_COUNT {
                    let count = slot.requests[method_slot * STATUS_COUNT + status_offset]
                        .load(Ordering::Relaxed);
                    if count > 0 {
                        requests.push(RequestCount {
                            method,
                            status: STATUS_MIN + status_offset as u16,
                            count,
                        });
                    }
                }
            }
            domains.push(DomainSnapshot {
                name: slot.label.clone(),
                requests,
                classes: std::array::from_fn(|i| slot.classes[i].load(Ordering::Relaxed)),
                response_bytes: slot.response_bytes.load(Ordering::Relaxed),
                duration_buckets: std::array::from_fn(|i| {
                    slot.duration_buckets[i].load(Ordering::Relaxed)
                }),
                duration_sum: f64::from_bits(slot.duration_sum_bits.load(Ordering::Relaxed)),
                duration_count: slot.duration_count.load(Ordering::Relaxed),
                upstream_errors: std::array::from_fn(|i| {
                    slot.upstream_errors[i].load(Ordering::Relaxed)
                }),
            });
        }
        Snapshot {
            version: env!("CARGO_PKG_VERSION"),
            uptime_seconds: self.started.elapsed().as_secs_f64(),
            started_at: self.started_at.clone(),
            active_requests: self.active.load(Ordering::Relaxed).max(0) as u64,
            rejected: std::array::from_fn(|i| self.rejected[i].load(Ordering::Relaxed)),
            reloads: std::array::from_fn(|i| self.reloads[i].load(Ordering::Relaxed)),
            domains,
        }
    }
}

/// Guard for `cauterp_active_requests`: increments on construction and
/// decrements on drop, so a request that ends by early return, by panic, or by
/// being dropped mid-await still leaves the gauge accurate.
pub struct ActiveRequest {
    registry: &'static Registry,
}

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.registry.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The one registry. Initialised on first use — during config load, since
/// interning happens there — which is also when `started_at` is taken; a
/// process lifetime measured from config load rather than from `main`'s first
/// instruction is wrong by microseconds.
fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(Registry::new)
}

fn format_started_at() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Recording (call sites)
// ---------------------------------------------------------------------------

/// Resolve a configured domain name to the slot stored in
/// [`crate::proxy::RouteConfig`].
///
/// Called at config load for every proxied domain — the request path then reads
/// the cached `u16` out of the route and never comes here. The reserved service
/// domain is the one exception: it has no route, so `serve_reserved` resolves
/// its name per request, which is a memoized hash lookup behind the interner's
/// mutex on a path that is by definition low volume.
pub fn domain_index(name: &str) -> u16 {
    registry().domain_index(name)
}

/// Record a completed request: `cauterp_requests_total`,
/// `cauterp_responses_total` and one observation of
/// `cauterp_request_duration_seconds`. `domain` is the slot from
/// [`domain_index`]; `elapsed` is the time from accepting the request to
/// producing its response headers (a streamed body is not waited for).
pub fn record_request(domain: u16, method: &str, status: u16, elapsed: Duration) {
    registry().record_request(domain, method, status, elapsed)
}

/// Record a backend failure against its domain.
pub fn record_upstream_error(domain: u16, kind: UpstreamError) {
    registry().record_upstream_error(domain, kind)
}

/// Add the body bytes actually streamed to a client.
pub fn add_response_bytes(domain: u16, bytes: u64) {
    registry().add_response_bytes(domain, bytes)
}

/// Record a request refused before routing (the 444 path).
pub fn record_rejected(reason: RejectReason) {
    registry().record_rejected(reason)
}

/// Record one config reload attempt (startup load is not a reload).
pub fn record_config_reload(ok: bool) {
    registry().record_config_reload(ok)
}

/// Mark a request in flight for as long as the returned guard lives.
pub fn enter_request() -> ActiveRequest {
    registry().enter()
}

/// Copy the current counters for rendering.
pub fn snapshot() -> Snapshot {
    registry().snapshot()
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/// One `cauterp_requests_total` sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestCount {
    pub method: &'static str,
    pub status: u16,
    pub count: u64,
}

/// Plain-data copy of one domain's counters.
#[derive(Debug, Clone)]
pub struct DomainSnapshot {
    pub name: String,
    /// Non-zero `(method, status)` samples only, in method then status order.
    pub requests: Vec<RequestCount>,
    pub classes: [u64; CLASS_COUNT],
    pub response_bytes: u64,
    /// Non-cumulative bucket counts, aligned with [`BUCKET_LABELS`].
    pub duration_buckets: [u64; BUCKET_COUNT],
    pub duration_sum: f64,
    pub duration_count: u64,
    pub upstream_errors: [u64; UPSTREAM_KIND_COUNT],
}

impl Default for DomainSnapshot {
    fn default() -> Self {
        Self {
            name: String::new(),
            requests: Vec::new(),
            classes: [0; CLASS_COUNT],
            response_bytes: 0,
            duration_buckets: [0; BUCKET_COUNT],
            duration_sum: 0.0,
            duration_count: 0,
            upstream_errors: [0; UPSTREAM_KIND_COUNT],
        }
    }
}

impl DomainSnapshot {
    /// Number of requests recorded against this domain.
    fn request_count(&self) -> u64 {
        self.requests.iter().map(|r| r.count).sum()
    }

    /// Whether anything at all was recorded. An idle domain contributes no
    /// series, which keeps the scrape of a many-domain proxy readable.
    fn is_idle(&self) -> bool {
        self.requests.is_empty()
            && self.classes.iter().all(|&c| c == 0)
            && self.response_bytes == 0
            && self.duration_count == 0
            && self.upstream_errors.iter().all(|&c| c == 0)
    }
}

/// Plain-data copy of every counter, the input to both renderers.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub version: &'static str,
    pub uptime_seconds: f64,
    pub started_at: String,
    pub active_requests: u64,
    pub rejected: [u64; REASON_COUNT],
    /// `[ok, failed]`.
    pub reloads: [u64; 2],
    pub domains: Vec<DomainSnapshot>,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION"),
            uptime_seconds: 0.0,
            started_at: String::new(),
            active_requests: 0,
            rejected: [0; REASON_COUNT],
            reloads: [0; 2],
            domains: Vec::new(),
        }
    }
}

impl Snapshot {
    /// Requests recorded across every domain.
    pub fn requests_total(&self) -> u64 {
        self.domains.iter().map(DomainSnapshot::request_count).sum()
    }

    /// Everything that went wrong, for the `/status` summary: requests the
    /// proxy refused plus backend failures the client saw. A recovered
    /// `stale_retry` is not an error — the client got its answer — so it is
    /// excluded.
    pub fn errors_total(&self) -> u64 {
        let backend = self.domains.iter().map(|d| {
            d.upstream_errors[UpstreamError::Connect.index()]
                + d.upstream_errors[UpstreamError::Timeout.index()]
                + d.upstream_errors[UpstreamError::Status5xx.index()]
        });
        self.rejected.iter().sum::<u64>() + backend.sum::<u64>()
    }
}

/// Escape a label value for the Prometheus text exposition format: `\`, `"`
/// and a newline are the three characters with an escape (the format defines no
/// others).
fn escape_label_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// Escape a string for a JSON string literal.
fn escape_json(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            other => out.push(other),
        }
    }
    out
}

/// Render a [`Snapshot`] in the Prometheus text exposition format
/// (`text/plain; version=0.0.4`).
///
/// Series are emitted in a fixed order — globals, then each metric's samples
/// across domains in slot order — so the output is deterministic and diffable.
/// A domain with no recorded activity contributes no samples.
pub fn render(snapshot: &Snapshot) -> String {
    let mut out = String::with_capacity(2048);

    let _ = writeln!(
        out,
        "# HELP cauterp_build_info cauterp build information (always 1)."
    );
    let _ = writeln!(out, "# TYPE cauterp_build_info gauge");
    let _ = writeln!(
        out,
        "cauterp_build_info{{version=\"{}\"}} 1",
        escape_label_value(snapshot.version)
    );

    let _ = writeln!(
        out,
        "# HELP cauterp_uptime_seconds Seconds since the proxy started."
    );
    let _ = writeln!(out, "# TYPE cauterp_uptime_seconds gauge");
    let _ = writeln!(out, "cauterp_uptime_seconds {:.3}", snapshot.uptime_seconds);

    let _ = writeln!(
        out,
        "# HELP cauterp_active_requests Requests currently being served."
    );
    let _ = writeln!(out, "# TYPE cauterp_active_requests gauge");
    let _ = writeln!(out, "cauterp_active_requests {}", snapshot.active_requests);

    let _ = writeln!(
        out,
        "# HELP cauterp_config_reloads_total Config reload attempts by result."
    );
    let _ = writeln!(out, "# TYPE cauterp_config_reloads_total counter");
    for (index, &result) in RELOAD_RESULTS.iter().enumerate() {
        let _ = writeln!(
            out,
            "cauterp_config_reloads_total{{result=\"{result}\"}} {}",
            snapshot.reloads[index]
        );
    }

    let _ = writeln!(
        out,
        "# HELP cauterp_rejected_total Requests rejected before reaching a backend."
    );
    let _ = writeln!(out, "# TYPE cauterp_rejected_total counter");
    for (index, reason) in RejectReason::ALL.iter().enumerate() {
        let _ = writeln!(
            out,
            "cauterp_rejected_total{{reason=\"{}\"}} {}",
            reason.as_str(),
            snapshot.rejected[index]
        );
    }

    let active: Vec<&DomainSnapshot> = snapshot
        .domains
        .iter()
        .filter(|domain| !domain.is_idle())
        .collect();

    if !active.is_empty() {
        let _ = writeln!(
            out,
            "# HELP cauterp_requests_total Requests by domain, method and status."
        );
        let _ = writeln!(out, "# TYPE cauterp_requests_total counter");
        for domain in &active {
            let label = escape_label_value(&domain.name);
            for request in &domain.requests {
                let _ = writeln!(
                    out,
                    "cauterp_requests_total{{domain=\"{label}\",method=\"{}\",status=\"{}\"}} {}",
                    request.method, request.status, request.count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP cauterp_responses_total Responses by domain and status class."
        );
        let _ = writeln!(out, "# TYPE cauterp_responses_total counter");
        for domain in &active {
            let label = escape_label_value(&domain.name);
            for (class, &count) in CLASSES.iter().zip(domain.classes.iter()) {
                if count == 0 {
                    continue;
                }
                let _ = writeln!(
                    out,
                    "cauterp_responses_total{{domain=\"{label}\",class=\"{class}\"}} {count}"
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP cauterp_response_bytes_total Response body bytes streamed to clients."
        );
        let _ = writeln!(out, "# TYPE cauterp_response_bytes_total counter");
        for domain in &active {
            let _ = writeln!(
                out,
                "cauterp_response_bytes_total{{domain=\"{}\"}} {}",
                escape_label_value(&domain.name),
                domain.response_bytes
            );
        }

        let _ = writeln!(
            out,
            "# HELP cauterp_request_duration_seconds Seconds from request to response headers."
        );
        let _ = writeln!(out, "# TYPE cauterp_request_duration_seconds histogram");
        for domain in &active {
            let label = escape_label_value(&domain.name);
            // Stored buckets are exclusive; the exposition requires cumulative
            // ("less than or equal to") counts, including `+Inf` = the total.
            let mut cumulative = 0u64;
            for (&boundary, &count) in BUCKET_LABELS.iter().zip(domain.duration_buckets.iter()) {
                cumulative += count;
                let _ = writeln!(
                    out,
                    "cauterp_request_duration_seconds_bucket{{domain=\"{label}\",le=\"{boundary}\"}} {cumulative}"
                );
            }
            let _ = writeln!(
                out,
                "cauterp_request_duration_seconds_bucket{{domain=\"{label}\",le=\"+Inf\"}} {}",
                domain.duration_count
            );
            let _ = writeln!(
                out,
                "cauterp_request_duration_seconds_sum{{domain=\"{label}\"}} {:.6}",
                domain.duration_sum
            );
            let _ = writeln!(
                out,
                "cauterp_request_duration_seconds_count{{domain=\"{label}\"}} {}",
                domain.duration_count
            );
        }

        let _ = writeln!(
            out,
            "# HELP cauterp_upstream_errors_total Backend failures by domain and kind."
        );
        let _ = writeln!(out, "# TYPE cauterp_upstream_errors_total counter");
        for domain in &active {
            let label = escape_label_value(&domain.name);
            for (kind, &count) in UPSTREAM_KINDS.iter().zip(domain.upstream_errors.iter()) {
                if count == 0 {
                    continue;
                }
                let _ = writeln!(
                    out,
                    "cauterp_upstream_errors_total{{domain=\"{label}\",kind=\"{kind}\"}} {count}"
                );
            }
        }
    }

    out
}

/// Render the compact JSON status document served at [`STATUS_PATH`].
///
/// Deliberately a single flat object with no dependencies (no `serde_json` in
/// this crate): the shape is fixed, it is small, and the values are numbers and
/// already-validated label strings.
pub fn render_status_json(snapshot: &Snapshot) -> String {
    let mut out = String::with_capacity(256);
    let _ = write!(
        out,
        "{{\"version\":\"{}\",\"uptime_seconds\":{:.3},\"started_at\":\"{}\",\
         \"requests_total\":{},\"errors_total\":{},\"domains\":{{",
        escape_json(snapshot.version),
        snapshot.uptime_seconds,
        escape_json(&snapshot.started_at),
        snapshot.requests_total(),
        snapshot.errors_total(),
    );
    let mut first = true;
    for domain in &snapshot.domains {
        let count = domain.request_count();
        if count == 0 {
            continue;
        }
        if !first {
            out.push(',');
        }
        first = false;
        let _ = write!(out, "\"{}\":{count}", escape_json(&domain.name));
    }
    out.push('}');
    out.push('}');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(name: &str) -> DomainSnapshot {
        DomainSnapshot {
            name: name.to_string(),
            ..DomainSnapshot::default()
        }
    }

    // --- escaping ---------------------------------------------------------

    #[test]
    fn label_values_escape_backslash_quote_and_newline() {
        assert_eq!(escape_label_value(r#"a"b\c"#), r#"a\"b\\c"#);
        assert_eq!(escape_label_value("a\nb"), "a\\nb");
        assert_eq!(escape_label_value("plain.example"), "plain.example");
    }

    #[test]
    fn exposition_escapes_a_label_value() {
        let mut snapshot = Snapshot::default();
        snapshot.domains.push(DomainSnapshot {
            requests: vec![RequestCount {
                method: "GET",
                status: 200,
                count: 1,
            }],
            ..domain("weird\"host\\name\nline")
        });
        let text = render(&snapshot);
        assert!(
            text.contains(r#"cauterp_requests_total{domain="weird\"host\\name\nline",method="GET",status="200"} 1"#),
            "escaped label missing from:\n{text}"
        );
    }

    // --- histogram --------------------------------------------------------

    #[test]
    fn histogram_buckets_are_rendered_cumulative() {
        let mut snapshot = Snapshot::default();
        let mut buckets = [0u64; BUCKET_COUNT];
        buckets[0] = 2; // <= 0.001
        buckets[2] = 1; // <= 0.01 and above 0.005
        buckets[5] = 3; // <= 0.1 and above 0.05
        snapshot.domains.push(DomainSnapshot {
            duration_buckets: buckets,
            duration_count: 6,
            duration_sum: 0.21,
            ..domain("app.local")
        });

        let text = render(&snapshot);
        assert!(text.contains(
            r#"cauterp_request_duration_seconds_bucket{domain="app.local",le="0.001"} 2"#
        ));
        assert!(text.contains(
            r#"cauterp_request_duration_seconds_bucket{domain="app.local",le="0.005"} 2"#
        ));
        assert!(text.contains(
            r#"cauterp_request_duration_seconds_bucket{domain="app.local",le="0.01"} 3"#
        ));
        assert!(text.contains(
            r#"cauterp_request_duration_seconds_bucket{domain="app.local",le="0.05"} 3"#
        ));
        assert!(
            text.contains(
                r#"cauterp_request_duration_seconds_bucket{domain="app.local",le="0.1"} 6"#
            )
        );
        assert!(text.contains(
            r#"cauterp_request_duration_seconds_bucket{domain="app.local",le="+Inf"} 6"#
        ));
        assert!(
            text.contains(r#"cauterp_request_duration_seconds_sum{domain="app.local"} 0.210000"#)
        );
        assert!(text.contains(r#"cauterp_request_duration_seconds_count{domain="app.local"} 6"#));
    }

    #[test]
    fn observation_lands_in_the_smallest_fitting_bucket() {
        let registry = Registry::new();
        let index = registry.domain_index("app.local");
        registry.record_request(index, "GET", 200, Duration::from_micros(3_000));
        registry.record_request(index, "GET", 200, Duration::from_secs(30));

        let snapshot = registry.snapshot();
        let domain = &snapshot.domains[index as usize];
        assert_eq!(domain.duration_count, 2);
        assert_eq!(domain.duration_buckets[1], 1, "3ms fits the 5ms bucket");
        assert_eq!(
            domain.duration_buckets.iter().sum::<u64>(),
            1,
            "a 30s observation is above every finite bucket and lands only in +Inf"
        );
        assert!((domain.duration_sum - 30.003).abs() < 1e-9);
    }

    #[test]
    fn request_counts_are_stored_by_status_and_class() {
        let registry = Registry::new();
        let index = registry.domain_index("app.local");
        for status in [200, 200, 404, 444, 502] {
            registry.record_request(index, "GET", status, Duration::from_millis(1));
        }

        let snapshot = registry.snapshot();
        let domain = &snapshot.domains[index as usize];
        assert_eq!(
            domain.requests,
            vec![
                RequestCount {
                    method: "GET",
                    status: 200,
                    count: 2
                },
                RequestCount {
                    method: "GET",
                    status: 404,
                    count: 1
                },
                RequestCount {
                    method: "GET",
                    status: 444,
                    count: 1
                },
                RequestCount {
                    method: "GET",
                    status: 502,
                    count: 1
                },
            ]
        );
        assert_eq!(domain.classes, [0, 2, 0, 2, 1, 0]);
        assert_eq!(snapshot.requests_total(), 5);
    }

    #[test]
    fn out_of_range_status_is_not_recorded() {
        let registry = Registry::new();
        let index = registry.domain_index("app.local");
        registry.record_request(index, "GET", 600, Duration::from_millis(1));

        let snapshot = registry.snapshot();
        let domain = &snapshot.domains[index as usize];
        assert!(domain.requests.is_empty());
        assert_eq!(domain.duration_count, 0);
        assert!(domain.is_idle());
    }

    // --- label normalisation ---------------------------------------------

    #[test]
    fn status_class_mapping_covers_every_class() {
        assert_eq!(CLASSES[class_index(100)], "1xx");
        assert_eq!(CLASSES[class_index(204)], "2xx");
        assert_eq!(CLASSES[class_index(301)], "3xx");
        assert_eq!(CLASSES[class_index(444)], "4xx");
        assert_eq!(CLASSES[class_index(502)], "5xx");
        assert_eq!(CLASSES[class_index(99)], "other");
        assert_eq!(CLASSES[class_index(600)], "other");
    }

    #[test]
    fn method_normalisation_keeps_known_tokens_only() {
        assert_eq!(METHODS[method_index("GET")], "GET");
        assert_eq!(METHODS[method_index("DELETE")], "DELETE");
        assert_eq!(METHODS[method_index("PROPFIND")], "OTHER");
        assert_eq!(
            METHODS[method_index("get")],
            "OTHER",
            "HTTP methods are case-sensitive tokens"
        );
        assert_eq!(METHODS[method_index("")], "OTHER");
    }

    // --- interning --------------------------------------------------------

    #[test]
    fn overflow_bucket_takes_domains_past_the_cap() {
        let mut interner = Interner::new(4);
        let first = interner.resolve("a.local");
        let second = interner.resolve("b.local");
        // Slots 0 and 1 are the reserved `(unmatched)` and `(overflow)` ones.
        assert_eq!((first, second), (2, 3));
        assert_eq!(interner.resolve("c.local"), OVERFLOW_INDEX);
        assert_eq!(interner.resolve("d.local"), OVERFLOW_INDEX);
        assert_eq!(
            interner.resolve("a.local"),
            first,
            "an interned name keeps its slot once the table is full"
        );
        assert_eq!(
            interner.slots.len(),
            4,
            "the table never grows past the cap"
        );
    }

    #[test]
    fn unsafe_label_names_fall_into_the_overflow_bucket() {
        let mut interner = Interner::new(MAX_DOMAIN_SLOTS);
        for name in ["quote\"name", "new\nline", "", "back\\slash"] {
            assert_eq!(interner.resolve(name), OVERFLOW_INDEX, "{name:?}");
        }
        assert_eq!(interner.resolve("fine.example"), 2);
    }

    #[test]
    fn unmatched_and_overflow_slots_are_reserved() {
        let mut interner = Interner::new(MAX_DOMAIN_SLOTS);
        assert_eq!(
            interner.slots[UNMATCHED_INDEX as usize].label,
            UNMATCHED_LABEL
        );
        assert_eq!(
            interner.slots[OVERFLOW_INDEX as usize].label,
            OVERFLOW_LABEL
        );
        assert_eq!(interner.resolve("a.local"), 2);
    }

    #[test]
    fn active_requests_return_to_zero_when_the_guard_drops() {
        let registry: &'static Registry = Box::leak(Box::new(Registry::new()));
        {
            let _first = registry.enter();
            let _second = registry.enter();
            assert_eq!(registry.snapshot().active_requests, 2);
        }
        assert_eq!(registry.snapshot().active_requests, 0);
    }

    // --- exposure ---------------------------------------------------------

    #[test]
    fn exposition_has_one_help_type_pair_per_metric() {
        let mut snapshot = Snapshot::default();
        snapshot.domains.push(DomainSnapshot {
            requests: vec![RequestCount {
                method: "GET",
                status: 200,
                count: 1,
            }],
            classes: [0, 1, 0, 0, 0, 0],
            response_bytes: 12,
            duration_count: 1,
            ..domain("app.local")
        });
        let text = render(&snapshot);
        for metric in [
            "cauterp_build_info",
            "cauterp_uptime_seconds",
            "cauterp_requests_total",
            "cauterp_responses_total",
            "cauterp_response_bytes_total",
            "cauterp_request_duration_seconds",
            "cauterp_upstream_errors_total",
            "cauterp_rejected_total",
            "cauterp_active_requests",
            "cauterp_config_reloads_total",
        ] {
            assert_eq!(
                text.matches(&format!("# TYPE {metric} ")).count(),
                1,
                "exactly one TYPE line for {metric}"
            );
        }
        assert!(text.contains(r#"cauterp_response_bytes_total{domain="app.local"} 12"#));
        assert!(text.contains(r#"cauterp_responses_total{domain="app.local",class="2xx"} 1"#));
    }

    #[test]
    fn idle_domains_contribute_no_series() {
        let mut snapshot = Snapshot::default();
        snapshot.domains.push(domain("idle.local"));
        let text = render(&snapshot);
        assert!(!text.contains("domain=\"idle.local\""));
        assert!(text.contains("cauterp_uptime_seconds"));
    }

    #[test]
    fn status_json_carries_totals_and_per_domain_counts() {
        let mut snapshot = Snapshot {
            version: "1.2.3",
            uptime_seconds: 12.5,
            started_at: "2026-11-28T00:00:00Z".to_string(),
            active_requests: 1,
            rejected: [1, 0, 2, 0, 0, 0],
            ..Snapshot::default()
        };
        snapshot.domains.push(DomainSnapshot {
            requests: vec![
                RequestCount {
                    method: "GET",
                    status: 200,
                    count: 3,
                },
                RequestCount {
                    method: "POST",
                    status: 502,
                    count: 1,
                },
            ],
            upstream_errors: [0, 0, 0, 1],
            ..domain("app.local")
        });
        snapshot.domains.push(domain(UNMATCHED_LABEL));

        assert_eq!(
            render_status_json(&snapshot),
            "{\"version\":\"1.2.3\",\"uptime_seconds\":12.500,\
             \"started_at\":\"2026-11-28T00:00:00Z\",\"requests_total\":4,\
             \"errors_total\":4,\"domains\":{\"app.local\":4}}"
        );
    }

    #[test]
    fn status_json_escapes_strings() {
        let snapshot = Snapshot {
            started_at: "a\"b\\c\nd".to_string(),
            ..Snapshot::default()
        };
        let text = render_status_json(&snapshot);
        assert!(text.contains(r#""started_at":"a\"b\\c\u000ad""#), "{text}");
    }
}
