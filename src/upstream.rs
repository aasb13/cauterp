//! Upstream groups: balancing, passive health, retries and backend TLS.
//!
//! A `locations` entry used to name exactly one backend through `proxy_pass`.
//! Real deployments need more than that — several replicas behind one public
//! name, a retry when one of them has gone away, and TLS settings for a backend
//! that does not present a publicly trusted certificate. This module owns the
//! whole of that: a *group* of [`UpstreamMember`]s plus the state that keeps
//! balancing decisions meaningful across requests.
//!
//! ## Why the state lives here
//!
//! Everything mutable about a group — the round-robin cursor, each member's
//! in-flight count, each member's passive-health record — is inside the group,
//! and a group is only ever reached through the `Arc` held by
//! [`crate::proxy::Action::Proxy`]. Two consequences follow, and both are the
//! point:
//!
//!   - **A SIGHUP reload starts fresh state.** The reload rebuilds the routing
//!     table, so every group is a new object with a clean cursor and no parked
//!     members. That is the honest outcome: the operator changed the config, so
//!     health observed under the old config says nothing about the new one.
//!   - **In-flight requests keep their own snapshot.** A request that resolved
//!     its group before the swap keeps balancing against the members it started
//!     with, exactly like the old `RouteConfig` snapshot it is part of.
//!
//! ## Selection is a pure decision over that state
//!
//! [`UpstreamGroup::select`] takes a [`Selection`] (client IP, domain, the
//! current instant, and which members have already failed this request) and
//! returns an index. It performs no I/O and takes no locks across an await, so
//! every balancing rule can be tested synchronously — which is what the tests at
//! the bottom of this file do. The clock is a parameter, never `Instant::now()`
//! inside the decision, so a park/cooldown sequence is deterministic in a test.
//!
//! ## Health: passive by default, probed on request
//!
//! Without a `health_check` table on the location, cauterp sends no
//! health-check traffic of its own: a member is judged only by the requests it
//! is asked to serve. [`FAILURES_BEFORE_PARK`] consecutive transport failures
//! park a member (it is skipped) for a second, and each further park doubles
//! that up to [`PARK_MAX`]; one success resets the member entirely. Parking is
//! a *selection* bias, never a hard failure: when every member is parked the
//! group serves the least-failed one, because a proxy that answers 502 while a
//! possibly-healthy backend exists is worse than a proxy that tries.
//!
//! A location that configures `health_check` adds a probe loop on top of that
//! same record instead of a second one: every verdict goes through
//! [`UpstreamGroup::apply_probe`] into the member's existing [`Health`], so a
//! failed probe advances the streak a failed request would have advanced and a
//! passing probe unwinds it through [`UpstreamGroup::note_success`]. Only the
//! park differs — a probe-written park lasts exactly one interval, because the
//! loop is its own clock and re-decides the member at the next round, where the
//! passive 1s..30s doubling exists for a stream of requests that must be told
//! apart from each other.

use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use rama::Service;
use rama::error::BoxError;
use rama::http::{Body, Method, Request, Version, header};
use rama::rt::Executor;
use serde::Deserialize;

use crate::proxy::BackendClient;

/// The most `retries` a group may configure.
///
/// Every retry is another attempt inside the same `--backend-timeout-secs`
/// budget, so the cap is what keeps a pathological config from turning one
/// client request into a burst of backend traffic.
pub const MAX_RETRIES: u8 = 5;

/// Consecutive transport failures that park a member. Three is enough to stop
/// routing to a backend that has gone away without parking one that lost a
/// single race against a restart.
const FAILURES_BEFORE_PARK: u32 = 3;

/// The first park duration. Doubles per consecutive park, capped by
/// [`PARK_MAX`]: 1s, 2s, 4s, 8s, 16s, 30s, 30s, …
const PARK_BASE_SECS: u64 = 1;

/// Longest a member is ever parked. A backend that comes back is picked up
/// within half a minute without an operator doing anything.
const PARK_MAX: Duration = Duration::from_secs(30);

/// Marks probe traffic in the backend's own access log, so an operator who sees
/// it does not read a health check as a client request that came from nowhere.
const HEALTH_CHECK_USER_AGENT: &str = concat!(
    "cauterp/",
    env!("CARGO_PKG_VERSION"),
    " (upstream health check)"
);

/// A location's `health_check` table after validation: what cauterp probes, how
/// often, and how many consecutive failures take a member out of rotation.
///
/// A spec, not a health record: the probe loop reads it and every verdict lands
/// in the member's existing [`Health`], so the group keeps exactly one notion of
/// how each member is doing no matter which side reported it.
#[derive(Debug, Clone)]
pub struct ProbeSpec {
    /// Absolute request path for the probe (`/` by default).
    pub path: String,
    /// Time between rounds, and the length of a park a failed probe writes, so a
    /// parked member is skipped exactly until the next round re-decides it.
    pub interval: Duration,
    /// Deadline for one probe.
    pub timeout: Duration,
    /// Consecutive failed probes that park a member.
    pub unhealthy_after: u32,
}

impl ProbeSpec {
    /// Validate a raw `health_check` table at config load, where the error names
    /// the location instead of surfacing from a background task later.
    pub(crate) fn from_config(cfg: &crate::HealthCheckConfig) -> Result<Self, BoxError> {
        let path = cfg.path.trim();
        if !path.starts_with('/') {
            return Err(format!(
                "location health_check: path must be absolute (start with `/`): {:?}",
                cfg.path
            )
            .into());
        }
        // A query has no meaning on a health probe and would be silently
        // forwarded, so it is a config error rather than an odd request.
        if path.contains('?') || path.contains('#') {
            return Err(format!(
                "location health_check: path must not carry a query or fragment: {:?}",
                cfg.path
            )
            .into());
        }
        if cfg.interval == 0 {
            return Err("location health_check: interval must be at least 1 second".into());
        }
        if cfg.timeout == 0 {
            return Err("location health_check: timeout must be at least 1 second".into());
        }
        if cfg.unhealthy_after == 0 {
            return Err("location health_check: unhealthy_after must be at least 1".into());
        }
        Ok(Self {
            path: path.to_string(),
            interval: Duration::from_secs(cfg.interval),
            timeout: Duration::from_secs(cfg.timeout),
            unhealthy_after: cfg.unhealthy_after,
        })
    }
}

/// The verdict of one probe.
///
/// nginx's default `match`, chosen deliberately: 2xx and 3xx are healthy, and a
/// transport error, a deadline miss or any 4xx/5xx is a failure. A `404` on a
/// health path is a misconfiguration, and a member that answers it is not
/// healthy — reading "something answered" as success would hide exactly the
/// mistake an operator needs to see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    Healthy,
    Unhealthy,
}

/// How a group spreads requests across its members.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    /// Rotate through the members in weight order: a member with weight 3 is
    /// picked three times for each pick of a weight-1 member, and every member
    /// gets the same share over any full cycle.
    #[default]
    RoundRobin,
    /// Send each request to the member with the fewest requests in flight, so a
    /// slow member receives fewer new requests instead of growing a queue.
    /// Ties go to the heavier member, then to the earlier one.
    LeastConn,
    /// Derive the member from the client IP and the domain, so one client sticks
    /// to one member for as long as the member list is unchanged. Stateless: no
    /// session table exists to grow or to lose.
    IpHash,
}

/// One member of a group as written in the config.
#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamMemberConfig {
    /// `http://host:port` or `https://host:port`, with the same restrictions as
    /// a single `proxy_pass` (the request's own path is forwarded unchanged, so
    /// a member URL may not carry one).
    pub proxy_pass: String,
    /// Share of the round-robin cycle this member takes. Defaults to 1.
    #[serde(default = "default_weight")]
    pub weight: u32,
}

/// Serde default for [`UpstreamMemberConfig::weight`].
fn default_weight() -> u32 {
    1
}

/// The `upstream_tls` table: how cauterp authenticates *itself* to an `https://`
/// member and how it verifies that member's certificate.
#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamTls {
    /// Verify the backend's certificate chain and name. Default true — the
    /// setting exists for a lab backend with a self-signed certificate, not as
    /// a routine knob, so turning it off is an explicit act.
    #[serde(default = "default_true")]
    pub verify: bool,
    /// PEM file of additional trust anchors. Additive: the process-wide roots
    /// still apply, so a backend using a public certificate needs nothing here.
    #[serde(default)]
    pub trusted_ca: Option<String>,
    /// SNI (and certificate-name) to present when it differs from the host in
    /// the member URL — a backend reached by IP, or by a name that is not the
    /// name in its certificate.
    #[serde(default)]
    pub server_name: Option<String>,
    /// PEM file with the client certificate chain for mutual TLS.
    #[serde(default)]
    pub client_cert: Option<String>,
    /// PEM file with the private key matching [`UpstreamTls::client_cert`].
    #[serde(default)]
    pub client_key: Option<String>,
}

/// Serde default for [`UpstreamTls::verify`].
fn default_true() -> bool {
    true
}

impl UpstreamTls {
    /// Whether the process-wide pooled client can serve a group with these
    /// options: all defaults mean "system roots, verify, no mTLS, SNI from the
    /// URL", which is exactly what that client is built with.
    fn is_default(&self) -> bool {
        self.verify
            && self.trusted_ca.is_none()
            && self.server_name.is_none()
            && self.client_cert.is_none()
            && self.client_key.is_none()
    }

    /// Reject an incomplete or unusable TLS table at config load, where the
    /// error names the location instead of surfacing per request.
    fn validate(&self) -> Result<(), BoxError> {
        match (&self.client_cert, &self.client_key) {
            (Some(cert), Some(key)) => {
                if cert.trim().is_empty() || key.trim().is_empty() {
                    return Err(
                        "location upstream_tls: client_cert and client_key must be PEM file paths"
                            .into(),
                    );
                }
            }
            (None, None) => {}
            _ => {
                return Err(
                    "location upstream_tls: client_cert and client_key must be set together \
                     (mutual TLS needs both halves)"
                        .into(),
                );
            }
        }
        if let Some(ca) = &self.trusted_ca {
            if ca.trim().is_empty() {
                return Err("location upstream_tls: trusted_ca must be a PEM file path".into());
            }
            if !self.verify {
                return Err(
                    "location upstream_tls: trusted_ca has no effect with verify: false \
                     (it adds trust anchors, and nothing is verified)"
                        .into(),
                );
            }
        }
        if let Some(name) = &self.server_name {
            if name.trim().is_empty() {
                return Err("location upstream_tls: server_name must not be empty".into());
            }
            // Parse now so a malformed name is a config error, not a TLS
            // failure on the first request that reaches an https member.
            name.parse::<rama::net::address::Host>()
                .map_err(|e| format!("location upstream_tls: server_name {name:?}: {e}"))?;
        }
        Ok(())
    }
}

/// One backend inside a group.
pub struct UpstreamMember {
    /// `https://` rather than plain `http://` — the scheme of the member URL.
    https: bool,
    /// `host:port` from the member URL: the connection target, the request
    /// URI's authority, and the access-log `backend` field.
    authority: String,
    /// Relative share of the round-robin cycle (≥ 1).
    weight: u32,
    /// Requests currently being served by this member. Incremented for exactly
    /// the span of one backend call, which is what `least_conn` reads.
    in_flight: AtomicUsize,
    /// Passive health, behind a mutex because a park records an `Instant`.
    /// Contention is one lock per request on one member — negligible next to
    /// the backend round trip it accompanies.
    health: Mutex<Health>,
}

/// What passive health knows about one member.
#[derive(Debug, Default)]
struct Health {
    /// Failures since the last success, whether a request attempt or a probe
    /// reported them. The streak is shared so one number decides parking;
    /// `≥ FAILURES_BEFORE_PARK` always parks, and a configured
    /// [`ProbeSpec::unhealthy_after`] can park it sooner.
    consecutive_failures: u32,
    /// How many times the member has been parked in a row; drives the doubling.
    park_level: u32,
    /// End of the current park, if the member is parked.
    parked_until: Option<Instant>,
    /// Transport failures over the member's whole life. Never reset, so it is a
    /// stable tie-breaker when every member is parked and one must be tried.
    total_failures: u64,
}

impl UpstreamMember {
    /// Build a member from an already-parsed member URL.
    pub(crate) fn new(https: bool, authority: String, weight: u32) -> Self {
        Self {
            https,
            authority,
            weight,
            in_flight: AtomicUsize::new(0),
            health: Mutex::new(Health::default()),
        }
    }

    /// Lock the health record. A panic while the lock was held leaves the health
    /// numbers at worst stale; refusing to serve every later request over it
    /// would turn one bad request into an outage, so a poisoned lock is taken
    /// back rather than propagated.
    fn health(&self) -> std::sync::MutexGuard<'_, Health> {
        self.health.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether this member may be selected at `now`.
    fn is_eligible_at(&self, now: Instant) -> bool {
        self.health().parked_until.is_none_or(|until| now >= until)
    }
}

/// A group of backends one `location` forwards to.
pub struct UpstreamGroup {
    members: Vec<UpstreamMember>,
    strategy: Strategy,
    retries: u8,
    /// Resolved `upstream_tls` table, `None` when the location has none.
    tls: Option<UpstreamTls>,
    /// Resolved `health_check` table, `None` when the location wants no probes.
    /// Its presence is what tells [`UpstreamGroup::spawn_probe`] there is work.
    probe: Option<ProbeSpec>,
    /// Position in the weighted round-robin cycle. `Relaxed` suffices: the
    /// cursor only has to make progress, it synchronizes nothing else.
    cursor: AtomicUsize,
    /// Pooled client for a group whose TLS options differ from the process-wide
    /// defaults. Built on first use so that config parsing (including
    /// `--validate`) never constructs an HTTP client; see
    /// [`UpstreamGroup::pooled_client`].
    pooled: OnceLock<BackendClient>,
    /// Non-pooled client for an upgrade handshake into this group, for the same
    /// reason and with the same lifetime.
    upgrade: OnceLock<BackendClient>,
}

impl fmt::Debug for UpstreamGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamGroup")
            .field(
                "members",
                &self
                    .members
                    .iter()
                    .map(|m| (&m.authority, m.https, m.weight))
                    .collect::<Vec<_>>(),
            )
            .field("strategy", &self.strategy)
            .field("retries", &self.retries)
            .field("tls", &self.tls)
            .field("probe", &self.probe)
            .finish_non_exhaustive()
    }
}

/// The inputs to one selection: who is asking, when, and which members this
/// request has already failed on.
///
/// A `Selection` is built per attempt, so after a retry the failed member is in
/// `exclude` and the clock has moved — a member whose park expired during the
/// previous attempt is immediately eligible again.
#[derive(Debug, Clone, Copy)]
pub struct Selection<'a> {
    /// Client address for `ip_hash`. `None` when the connection carries no
    /// usable peer address, in which case `ip_hash` falls back to round robin.
    pub peer_ip: Option<IpAddr>,
    /// The public domain, so one client IP spreads across domains instead of
    /// pinning all of a client's traffic onto a single member.
    pub domain: &'a str,
    /// The current instant, injected so park/cooldown logic is testable.
    pub now: Instant,
    /// Members already attempted for this request; a retry never repeats one.
    pub exclude: &'a [usize],
}

impl UpstreamGroup {
    /// Build a validated group. The checks here are the ones that need the whole
    /// group (an `upstream_tls` table only means something when some member is
    /// `https://`), so they stay next to the type rather than in the config
    /// parser.
    pub(crate) fn new(
        members: Vec<UpstreamMember>,
        strategy: Strategy,
        retries: u8,
        tls: Option<UpstreamTls>,
        probe: Option<ProbeSpec>,
    ) -> Result<Self, BoxError> {
        if members.is_empty() {
            return Err("location upstreams: at least one upstream member is required".into());
        }
        if let Some(member) = members.iter().find(|m| m.weight == 0) {
            return Err(format!(
                "location upstreams: weight must be at least 1 (member {} has 0)",
                member.authority
            )
            .into());
        }
        if retries > MAX_RETRIES {
            return Err(format!(
                "location retries: {retries} exceeds the maximum of {MAX_RETRIES}"
            )
            .into());
        }
        if let Some(tls) = &tls {
            tls.validate()?;
            if !members.iter().any(|m| m.https) {
                return Err(
                    "location upstream_tls: only valid when some member is https://".into(),
                );
            }
        }
        Ok(Self {
            members,
            strategy,
            retries,
            tls,
            probe,
            cursor: AtomicUsize::new(0),
            pooled: OnceLock::new(),
            upgrade: OnceLock::new(),
        })
    }

    /// The probe plan for this group, `None` when the location configured no
    /// `health_check`. Whoever builds a routing snapshot reads it to decide
    /// which groups need a probe loop.
    pub fn probe_spec(&self) -> Option<&ProbeSpec> {
        self.probe.as_ref()
    }

    /// How many retries the location allows (attempts after the first).
    pub fn retries(&self) -> u8 {
        self.retries
    }

    /// How many members the group has. Never zero for a group that was built.
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    /// `host:port` of a member — the request URI authority and the access-log
    /// `backend` value.
    pub fn authority(&self, idx: usize) -> &str {
        &self.members[idx].authority
    }

    /// Whether a member is reached over TLS.
    pub fn https(&self, idx: usize) -> bool {
        self.members[idx].https
    }

    /// Indices that may receive a request at `now` — every member not currently
    /// parked. Empty means every member is parked.
    pub fn eligible_at(&self, now: Instant) -> Vec<usize> {
        self.members
            .iter()
            .enumerate()
            .filter(|(_, member)| member.is_eligible_at(now))
            .map(|(idx, _)| idx)
            .collect()
    }

    /// Choose the member for one attempt, or `None` when every member has
    /// already been attempted for this request.
    ///
    /// When no member is eligible (all parked) this still returns a member —
    /// the least-failed one — because the alternative is answering 502 while a
    /// backend that might be healthy sits there. Parking biases selection; it
    /// never removes the last candidate.
    pub fn select(&self, sel: &Selection<'_>) -> Option<usize> {
        let pool: Vec<usize> = self
            .eligible_at(sel.now)
            .into_iter()
            .filter(|idx| !sel.exclude.contains(idx))
            .collect();
        if pool.is_empty() {
            return self.least_failed(sel.exclude);
        }
        Some(match self.strategy {
            Strategy::RoundRobin => self.round_robin(&pool),
            Strategy::LeastConn => self.least_conn(&pool),
            Strategy::IpHash => self.ip_hash(sel, &pool),
        })
    }

    /// Hold a member's in-flight slot for as long as the guard lives.
    pub fn enter(&self, idx: usize) -> InFlightGuard<'_> {
        let counter = &self.members[idx].in_flight;
        counter.fetch_add(1, Ordering::Relaxed);
        InFlightGuard { counter }
    }

    /// Requests currently in flight on a member (`least_conn`'s input).
    #[cfg(test)]
    pub fn in_flight(&self, idx: usize) -> usize {
        self.members[idx].in_flight.load(Ordering::Relaxed)
    }

    /// Record a completed backend round trip: the member is healthy again, so
    /// its failure streak, park level and park all clear.
    pub fn note_success(&self, idx: usize) {
        let mut health = self.members[idx].health();
        health.consecutive_failures = 0;
        health.park_level = 0;
        health.parked_until = None;
    }

    /// Record a transport failure and park the member once its streak reaches
    /// [`FAILURES_BEFORE_PARK`]. A parked member returns when its park expires;
    /// failing again after that re-parks it for twice as long.
    ///
    /// A member that is already parked is not re-parked on every further
    /// failure: one streak produces one park, and only the next failure *after*
    /// the cooldown extends it. Otherwise a burst of requests that all raced the
    /// same dead backend would walk the park straight to the cap.
    pub fn note_transport_failure(&self, idx: usize, now: Instant) {
        let mut health = self.members[idx].health();
        health.consecutive_failures = health.consecutive_failures.saturating_add(1);
        health.total_failures = health.total_failures.saturating_add(1);
        let already_parked = health.parked_until.is_some_and(|until| now < until);
        if !already_parked && health.consecutive_failures >= FAILURES_BEFORE_PARK {
            // 1s, 2s, 4s, 8s, 16s, 32s → capped at PARK_MAX. The shift is
            // bounded by the saturating park level, so this cannot overflow.
            let park =
                Duration::from_secs(PARK_BASE_SECS << health.park_level.min(5)).min(PARK_MAX);
            health.parked_until = Some(now + park);
            health.park_level = health.park_level.saturating_add(1);
        }
    }

    /// Feed one probe verdict into a member's health.
    ///
    /// Deliberately the same record the request path writes: a passing probe
    /// goes through [`UpstreamGroup::note_success`], so it clears the streak, the
    /// park level *and* a passive park exactly like a request that reached the
    /// member. A failing probe advances the shared streak and, at
    /// [`ProbeSpec::unhealthy_after`], parks the member for one interval.
    ///
    /// Two deliberate departures from [`UpstreamGroup::note_transport_failure`]:
    /// the park is `now + interval` instead of the 1s..30s doubling (the probe
    /// loop re-decides the member at its next round, so a longer park is dead
    /// time and a shorter one proves nothing), and `total_failures` is left
    /// alone — that counter measures the requests a member failed to serve and
    /// is the tie-breaker when every member is parked.
    pub fn apply_probe(&self, idx: usize, outcome: ProbeOutcome, now: Instant) {
        if outcome == ProbeOutcome::Healthy {
            return self.note_success(idx);
        }
        let Some(spec) = &self.probe else {
            // Unreachable through the probe loop (it only runs for a group with
            // a spec); a no-op keeps a stray call from inventing health state.
            return;
        };
        let mut health = self.members[idx].health();
        health.consecutive_failures = health.consecutive_failures.saturating_add(1);
        let already_parked = health.parked_until.is_some_and(|until| now < until);
        if !already_parked && health.consecutive_failures >= spec.unhealthy_after {
            health.parked_until = Some(now + spec.interval);
            // A probe park is not part of the passive ladder: the next passive
            // park should still start at 1s rather than inherit a level from a
            // clock the requests never saw.
            health.park_level = 0;
        }
    }

    /// Of the members not yet attempted, the one with the fewest lifetime
    /// failures (ties: heavier member, then earlier member).
    fn least_failed(&self, exclude: &[usize]) -> Option<usize> {
        self.members
            .iter()
            .enumerate()
            .filter(|(idx, _)| !exclude.contains(idx))
            .min_by_key(|(idx, member)| {
                let health = member.health();
                (
                    health.total_failures,
                    std::cmp::Reverse(member.weight),
                    *idx,
                )
            })
            .map(|(idx, _)| idx)
    }

    /// Weighted round robin: walk the cursor through a cycle whose length is the
    /// pool's total weight, so each member occupies a band as wide as its
    /// weight. Eligible-only pooling means the cycle shortens while a member is
    /// parked instead of wasting picks on it.
    fn round_robin(&self, pool: &[usize]) -> usize {
        let total: usize = pool
            .iter()
            .map(|&idx| self.members[idx].weight as usize)
            .sum();
        let pos = (self.cursor.fetch_add(1, Ordering::Relaxed) % total) as u32;
        self.walk(pool, pos)
    }

    /// `ip_hash`: a stable hash of client IP and domain maps to a position in
    /// the pool's weight cycle. No state, so every worker agrees and a reload
    /// (which rebuilds nothing here) leaves the mapping alone as long as the
    /// member list is unchanged.
    fn ip_hash(&self, sel: &Selection<'_>, pool: &[usize]) -> usize {
        let Some(ip) = sel.peer_ip else {
            // No peer address means no key to hash: spread the request instead
            // of pinning every such client to one member.
            return self.round_robin(pool);
        };
        let total: u32 = pool.iter().map(|&idx| self.members[idx].weight).sum();
        self.walk(pool, fnv1a_position(ip, sel.domain, total))
    }

    /// The member whose cumulative-weight band contains `pos`.
    fn walk(&self, pool: &[usize], mut pos: u32) -> usize {
        for &idx in pool {
            let weight = self.members[idx].weight;
            if pos < weight {
                return idx;
            }
            pos -= weight;
        }
        // `pos` is always < the pool's total weight, so the loop returns; keep a
        // total fallback rather than panicking in a request path.
        *pool.last().expect("pool is non-empty")
    }

    /// Fewest requests in flight wins; ties go to the heavier member so a
    /// weight-3 replica still takes more of the traffic, then to the earlier one
    /// for determinism.
    fn least_conn(&self, pool: &[usize]) -> usize {
        pool.iter()
            .copied()
            .min_by_key(|&idx| {
                (
                    self.members[idx].in_flight.load(Ordering::Relaxed),
                    std::cmp::Reverse(self.members[idx].weight),
                    idx,
                )
            })
            .expect("pool is non-empty")
    }

    /// The pooled backend client for this group.
    ///
    /// A group whose TLS options are all default uses the process-wide client
    /// (`shared`), so ordinary traffic keeps sharing one connection pool. A
    /// group that configures TLS gets its own pooled client, built once on first
    /// use: pooling has to be per TLS configuration, because a pooled connection
    /// is keyed by authority alone and must never be reused for a request that
    /// was supposed to be verified differently.
    pub fn pooled_client<'a>(
        &'a self,
        shared: &'a BackendClient,
    ) -> Result<&'a BackendClient, BoxError> {
        self.client(&self.pooled, true, shared)
    }

    /// The non-pooled backend client for an upgrade handshake into this group.
    /// Same split as [`UpstreamGroup::pooled_client`], for the client that must
    /// keep its connection out of the pool (see `upgrade_proxy_layer`).
    pub fn upgrade_client<'a>(
        &'a self,
        shared: &'a BackendClient,
    ) -> Result<&'a BackendClient, BoxError> {
        self.client(&self.upgrade, false, shared)
    }

    fn client<'a>(
        &'a self,
        slot: &'a OnceLock<BackendClient>,
        pooled: bool,
        shared: &'a BackendClient,
    ) -> Result<&'a BackendClient, BoxError> {
        let Some(tls) = &self.tls else {
            return Ok(shared);
        };
        if tls.is_default() {
            return Ok(shared);
        }
        if let Some(client) = slot.get() {
            return Ok(client);
        }
        let built = crate::proxy::build_group_client(tls, pooled)?;
        // `get_or_init` may discard `built` if another thread won the race; that
        // costs one wasted client on the first concurrent request and nothing
        // afterwards.
        Ok(slot.get_or_init(|| built))
    }
}

/// Start the probe loop for a group that configured a `health_check`.
///
/// Called once per group per config generation, from the route map being built
/// in `main.rs` — never from `proxy::resolve_location`, which is a pure function
/// the config tests call with no runtime to spawn on.
///
/// The loop holds a [`Weak`] on purpose. A generation ends when a SIGHUP swaps
/// the routing map, which drops the map's reference to its groups (a request
/// still serving the old snapshot keeps one alive for its own lifetime, and the
/// loop ends when the last reference goes). The failed upgrade is then the whole
/// mechanism that stops the old generation's probes; a cancellation token would
/// need a registry of live tokens plus a cancel on every swap to say what
/// ownership already says.
pub fn spawn_probe(exec: &Executor, shared: BackendClient, group: &Arc<UpstreamGroup>) {
    let Some(spec) = group.probe_spec().cloned() else {
        return;
    };
    let weak = Arc::downgrade(group);
    exec.spawn_cancellable_task(async move { probe_loop(weak, spec, shared).await });
}

/// Probe every member once per interval until the group generation is gone.
///
/// Rounds are sequential and start one interval after the generation becomes
/// active: passive health already covers the first requests, and a burst of
/// probes at startup would only compete with them. A member that answers slowly
/// delays the round rather than stacking a second one on top of it.
async fn probe_loop(weak: Weak<UpstreamGroup>, spec: ProbeSpec, shared: BackendClient) {
    loop {
        tokio::time::sleep(spec.interval).await;
        let Some(group) = weak.upgrade() else {
            return;
        };
        // The group's own client, so an https member is probed with the
        // `upstream_tls` settings its requests are sent with; a group with no
        // TLS table uses the caller's pooled client.
        let client = match group.pooled_client(&shared) {
            Ok(client) => BackendClient::clone(client),
            Err(error) => {
                tracing::error!(
                    error = %error,
                    members = group.member_count(),
                    "health check: cannot build the backend client; stopping probes for this group",
                );
                return;
            }
        };
        for idx in 0..group.member_count() {
            let outcome = probe_member(&group, &client, idx, &spec).await;
            group.apply_probe(idx, outcome, Instant::now());
        }
    }
}

/// Send one `GET` to member `idx` at the configured path and judge it.
async fn probe_member(
    group: &UpstreamGroup,
    client: &BackendClient,
    idx: usize,
    spec: &ProbeSpec,
) -> ProbeOutcome {
    let scheme = if group.https(idx) { "https" } else { "http" };
    let authority = group.authority(idx);
    // The member's own authority, not the public domain: the probe asks the
    // backend this group would connect to, which is exactly the thing whose
    // health is in question.
    let built = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .header(header::HOST, authority)
        .header(header::USER_AGENT, HEALTH_CHECK_USER_AGENT)
        .body(Body::empty());
    let (Ok(mut request), Ok(uri)) = (
        built,
        format!("{scheme}://{authority}{}", spec.path).parse(),
    ) else {
        tracing::warn!(
            member = %authority,
            path = %spec.path,
            "health check: cannot build the probe request",
        );
        return ProbeOutcome::Unhealthy;
    };
    *request.uri_mut() = uri;
    // No replay for a probe: a stale pooled connection that fails here will be
    // gone from the pool, and the next round's fresh connection is the retry.
    // The deadline is per probe, which is why it does not share the request
    // path's whole-sequence backend budget.
    match tokio::time::timeout(spec.timeout, client.serve(request)).await {
        Ok(Ok(response)) => {
            let status = response.status();
            if status.is_success() || status.is_redirection() {
                ProbeOutcome::Healthy
            } else {
                ProbeOutcome::Unhealthy
            }
        }
        Ok(Err(_)) | Err(_) => ProbeOutcome::Unhealthy,
    }
}

/// Increments a member's in-flight count on creation and decrements it on drop,
/// so a cancelled or failed request cannot leak a slot and make `least_conn`
/// believe a dead member is busy forever.
pub struct InFlightGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// FNV-1a over the client address bytes and the domain, reduced to a position
/// inside a weight cycle of `total`.
///
/// FNV-1a is chosen for being tiny, dependency-free and stable across builds;
/// nothing about a backend choice needs cryptographic strength. Including the
/// domain keeps a client that visits several proxied hosts from sending all of
/// them to the same replica.
fn fnv1a_position(ip: IpAddr, domain: &str, total: u32) -> u32 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let step = |hash: u64, byte: u8| (hash ^ u64::from(byte)).wrapping_mul(PRIME);

    let mut hash = OFFSET_BASIS;
    match ip {
        IpAddr::V4(v4) => {
            for byte in v4.octets() {
                hash = step(hash, byte);
            }
        }
        IpAddr::V6(v6) => {
            for byte in v6.octets() {
                hash = step(hash, byte);
            }
        }
    }
    for byte in domain.bytes() {
        hash = step(hash, byte);
    }
    (hash % u64::from(total)) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A group of `(authority, weight)` members, all plain HTTP.
    fn group(strategy: Strategy, members: &[(&str, u32)]) -> UpstreamGroup {
        let members = members
            .iter()
            .map(|(authority, weight)| UpstreamMember::new(false, authority.to_string(), *weight))
            .collect();
        UpstreamGroup::new(members, strategy, 0, None, None).expect("valid group")
    }

    /// A two-member plain-HTTP group that is actively probed every
    /// `interval_secs` and parks a member after `unhealthy_after` failures.
    fn probed_group(unhealthy_after: u32, interval_secs: u64) -> UpstreamGroup {
        let members = [("a:80", 1), ("b:80", 1)]
            .iter()
            .map(|(authority, weight)| UpstreamMember::new(false, authority.to_string(), *weight))
            .collect();
        let spec = ProbeSpec {
            path: "/healthz".into(),
            interval: Duration::from_secs(interval_secs),
            timeout: Duration::from_secs(2),
            unhealthy_after,
        };
        UpstreamGroup::new(members, Strategy::RoundRobin, 0, None, Some(spec)).expect("valid group")
    }

    fn selection<'a>(now: Instant, exclude: &'a [usize]) -> Selection<'a> {
        Selection {
            peer_ip: None,
            domain: "example.test",
            now,
            exclude,
        }
    }

    fn picks(group: &UpstreamGroup, count: usize) -> Vec<usize> {
        let now = Instant::now();
        (0..count)
            .map(|_| group.select(&selection(now, &[])).expect("a member"))
            .collect()
    }

    #[test]
    fn weighted_round_robin_follows_weights() {
        let g = group(
            Strategy::RoundRobin,
            &[("10.0.0.1:80", 3), ("10.0.0.2:80", 1)],
        );
        let picks = picks(&g, 400);
        let heavy = picks.iter().filter(|&&i| i == 0).count();
        let light = picks.iter().filter(|&&i| i == 1).count();
        assert_eq!((heavy, light), (300, 100));
    }

    #[test]
    fn round_robin_visits_every_member_in_one_cycle() {
        let g = group(
            Strategy::RoundRobin,
            &[("a:80", 1), ("b:80", 1), ("c:80", 2)],
        );
        let first_cycle = picks(&g, 4);
        assert_eq!(first_cycle, vec![0, 1, 2, 2]);
    }

    #[test]
    fn least_conn_prefers_the_idle_member() {
        let g = group(Strategy::LeastConn, &[("a:80", 1), ("b:80", 1)]);
        let guard = g.enter(0);
        assert_eq!(g.in_flight(0), 1);
        let now = Instant::now();
        assert_eq!(g.select(&selection(now, &[])), Some(1));
        drop(guard);
        assert_eq!(g.in_flight(0), 0);
    }

    #[test]
    fn least_conn_breaks_ties_by_weight_then_index() {
        let g = group(Strategy::LeastConn, &[("a:80", 1), ("b:80", 3)]);
        let now = Instant::now();
        // Both idle: the heavier member wins the tie.
        assert_eq!(g.select(&selection(now, &[])), Some(1));

        let even = group(Strategy::LeastConn, &[("a:80", 2), ("b:80", 2)]);
        assert_eq!(even.select(&selection(now, &[])), Some(0));
    }

    #[test]
    fn ip_hash_is_stable_per_client_and_spreads_across_clients() {
        let g = group(Strategy::IpHash, &[("a:80", 1), ("b:80", 1)]);
        let now = Instant::now();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let sel = Selection {
            peer_ip: Some(ip),
            domain: "example.test",
            now,
            exclude: &[],
        };
        let first = g.select(&sel).expect("a member");
        for _ in 0..50 {
            assert_eq!(
                g.select(&sel),
                Some(first),
                "one client must stick to one member"
            );
        }

        let mut seen = [false; 2];
        for last_octet in 0..32u8 {
            let address: IpAddr = format!("198.51.100.{last_octet}").parse().unwrap();
            let sel = Selection {
                peer_ip: Some(address),
                domain: "example.test",
                now,
                exclude: &[],
            };
            seen[g.select(&sel).expect("a member")] = true;
        }
        assert!(
            seen.iter().all(|hit| *hit),
            "different clients must spread: {seen:?}"
        );
    }

    #[test]
    fn ip_hash_without_a_peer_address_falls_back_to_round_robin() {
        let g = group(Strategy::IpHash, &[("a:80", 1), ("b:80", 1)]);
        let now = Instant::now();
        let first = g.select(&selection(now, &[]));
        let second = g.select(&selection(now, &[]));
        assert_ne!(first, second, "no peer address means no key to pin to");
    }

    #[test]
    fn parked_member_is_skipped_and_returns_after_the_cooldown() {
        let g = group(Strategy::RoundRobin, &[("a:80", 1), ("b:80", 1)]);
        let start = Instant::now();
        for _ in 0..FAILURES_BEFORE_PARK {
            g.note_transport_failure(0, start);
        }
        assert_eq!(g.eligible_at(start), vec![1]);
        assert_eq!(g.eligible_at(start + Duration::from_millis(999)), vec![1]);
        assert_eq!(g.eligible_at(start + Duration::from_secs(1)), vec![0, 1]);

        // While parked, every pick lands on the healthy member.
        for _ in 0..8 {
            assert_eq!(g.select(&selection(start, &[])), Some(1));
        }
    }

    #[test]
    fn each_consecutive_park_doubles_up_to_the_cap() {
        let g = group(Strategy::RoundRobin, &[("a:80", 1)]);
        let mut now = Instant::now();
        let park_lengths = [1u64, 2, 4, 8, 16, 30, 30];
        for park_len in park_lengths {
            for _ in 0..FAILURES_BEFORE_PARK {
                g.note_transport_failure(0, now);
            }
            assert!(
                g.eligible_at(now).is_empty(),
                "member should be parked at {park_len}"
            );
            assert!(
                g.eligible_at(now + Duration::from_secs(park_len) - Duration::from_millis(1))
                    .is_empty(),
                "park of {park_len}s must still hold 1ms before it ends"
            );
            assert!(
                g.eligible_at(now + Duration::from_secs(park_len))
                    .contains(&0),
                "park of {park_len}s should be over"
            );
            now += Duration::from_secs(park_len);
        }

        // Further failures during one park must not skip ahead in the doubling.
        // `now` is already past every park above, so this starts a fresh streak.
        let extra = now;
        for _ in 0..(FAILURES_BEFORE_PARK * 3) {
            g.note_transport_failure(0, extra);
        }
        assert!(
            g.eligible_at(extra + Duration::from_millis(500)).is_empty(),
            "a burst of failures inside one park must not shorten it"
        );
        assert_eq!(g.eligible_at(extra + Duration::from_secs(30)), vec![0]);
    }

    #[test]
    fn a_success_clears_the_park_and_the_failure_streak() {
        let g = group(Strategy::RoundRobin, &[("a:80", 1)]);
        let start = Instant::now();
        for _ in 0..FAILURES_BEFORE_PARK {
            g.note_transport_failure(0, start);
        }
        assert!(g.eligible_at(start).is_empty());

        g.note_success(0);
        assert_eq!(
            g.eligible_at(start),
            vec![0],
            "a success unparks immediately"
        );

        // The next park starts the doubling over instead of continuing it.
        for _ in 0..FAILURES_BEFORE_PARK {
            g.note_transport_failure(0, start);
        }
        assert!(g.eligible_at(start + Duration::from_millis(999)).is_empty());
        assert_eq!(g.eligible_at(start + Duration::from_secs(1)), vec![0]);
    }

    #[test]
    fn every_member_parked_still_serves_the_least_failed() {
        let g = group(Strategy::RoundRobin, &[("a:80", 1), ("b:80", 1)]);
        let now = Instant::now();
        for _ in 0..FAILURES_BEFORE_PARK {
            g.note_transport_failure(0, now);
        }
        for _ in 0..(FAILURES_BEFORE_PARK * 2) {
            g.note_transport_failure(1, now);
        }
        assert!(g.eligible_at(now).is_empty());
        assert_eq!(g.select(&selection(now, &[])), Some(0));

        // A retry that already failed on the least-failed member cannot repeat
        // it, so the other one is tried rather than the request failing.
        assert_eq!(g.select(&selection(now, &[0])), Some(1));
    }

    #[test]
    fn selection_never_repeats_an_attempted_member() {
        let g = group(Strategy::RoundRobin, &[("a:80", 1), ("b:80", 1)]);
        let now = Instant::now();
        let first = g.select(&selection(now, &[])).expect("a member");
        let second = g
            .select(&selection(now, &[first]))
            .expect("the other member");
        assert_ne!(first, second);
        let both = [first, second];
        assert_eq!(g.select(&selection(now, &both)), None);
    }

    #[test]
    fn group_validation_rejects_bad_shapes() {
        assert!(UpstreamGroup::new(vec![], Strategy::RoundRobin, 0, None, None).is_err());

        let zero_weight = UpstreamGroup::new(
            vec![UpstreamMember::new(false, "a:80".into(), 0)],
            Strategy::RoundRobin,
            0,
            None,
            None,
        );
        assert!(zero_weight.is_err());

        let too_many_retries = UpstreamGroup::new(
            vec![UpstreamMember::new(false, "a:80".into(), 1)],
            Strategy::RoundRobin,
            MAX_RETRIES + 1,
            None,
            None,
        );
        assert!(too_many_retries.is_err());

        // A TLS table with no https member is a config mistake, not a no-op.
        let tls_without_https = UpstreamGroup::new(
            vec![UpstreamMember::new(false, "a:80".into(), 1)],
            Strategy::RoundRobin,
            0,
            Some(UpstreamTls {
                verify: true,
                trusted_ca: Some("/etc/cauterp/ca.pem".into()),
                server_name: None,
                client_cert: None,
                client_key: None,
            }),
            None,
        );
        assert!(tls_without_https.is_err());

        // A trust anchor with verification off is contradictory, not a no-op.
        let ca_without_verify = UpstreamGroup::new(
            vec![UpstreamMember::new(true, "a:443".into(), 1)],
            Strategy::RoundRobin,
            0,
            Some(UpstreamTls {
                verify: false,
                trusted_ca: Some("/etc/cauterp/ca.pem".into()),
                server_name: None,
                client_cert: None,
                client_key: None,
            }),
            None,
        );
        assert!(ca_without_verify.is_err());

        // Mutual TLS needs both halves.
        let half_mtls = UpstreamGroup::new(
            vec![UpstreamMember::new(true, "a:443".into(), 1)],
            Strategy::RoundRobin,
            0,
            Some(UpstreamTls {
                verify: true,
                trusted_ca: None,
                server_name: None,
                client_cert: Some("/etc/cauterp/client.pem".into()),
                client_key: None,
            }),
            None,
        );
        assert!(half_mtls.is_err());

        // A server_name that is not a hostname is rejected at load.
        let bad_server_name = UpstreamGroup::new(
            vec![UpstreamMember::new(true, "a:443".into(), 1)],
            Strategy::RoundRobin,
            0,
            Some(UpstreamTls {
                verify: true,
                trusted_ca: None,
                server_name: Some("not a hostname".into()),
                client_cert: None,
                client_key: None,
            }),
            None,
        );
        assert!(bad_server_name.is_err());
    }

    #[test]
    fn probe_failures_park_only_at_the_configured_streak() {
        let g = probed_group(3, 5);
        let now = Instant::now();
        for _ in 0..2 {
            g.apply_probe(0, ProbeOutcome::Unhealthy, now);
        }
        assert_eq!(
            g.eligible_at(now),
            vec![0, 1],
            "two failures of the three configured must not park a member"
        );

        g.apply_probe(0, ProbeOutcome::Unhealthy, now);
        assert_eq!(
            g.eligible_at(now),
            vec![1],
            "the third consecutive failed probe parks the member"
        );
        assert_eq!(
            g.select(&selection(now, &[])),
            Some(1),
            "a probe-parked member is skipped by selection like a passive park"
        );
    }

    #[test]
    fn a_healthy_probe_restarts_the_probe_streak() {
        let g = probed_group(3, 5);
        let now = Instant::now();
        for _ in 0..2 {
            g.apply_probe(0, ProbeOutcome::Unhealthy, now);
        }
        g.apply_probe(0, ProbeOutcome::Healthy, now);
        for _ in 0..2 {
            g.apply_probe(0, ProbeOutcome::Unhealthy, now);
        }
        assert_eq!(
            g.eligible_at(now),
            vec![0, 1],
            "a passing probe resets the streak exactly like a successful request"
        );

        g.apply_probe(0, ProbeOutcome::Unhealthy, now);
        assert_eq!(g.eligible_at(now), vec![1]);
    }

    #[test]
    fn a_healthy_probe_clears_a_passive_park() {
        let g = probed_group(3, 5);
        let now = Instant::now();
        for _ in 0..FAILURES_BEFORE_PARK {
            g.note_transport_failure(0, now);
        }
        assert_eq!(g.eligible_at(now), vec![1]);

        g.apply_probe(0, ProbeOutcome::Healthy, now);
        assert_eq!(
            g.eligible_at(now),
            vec![0, 1],
            "one good probe unparks exactly like one good request"
        );
    }

    #[test]
    fn a_probe_park_expires_at_the_next_probe_round() {
        let g = probed_group(2, 5);
        let start = Instant::now();
        for _ in 0..2 {
            g.apply_probe(0, ProbeOutcome::Unhealthy, start);
        }
        assert_eq!(g.eligible_at(start), vec![1]);
        assert_eq!(
            g.eligible_at(start + Duration::from_secs(4)),
            vec![1],
            "a probe park holds for the interval, not the passive 1s"
        );
        assert_eq!(
            g.eligible_at(start + Duration::from_secs(5)),
            vec![0, 1],
            "the next round is when the probe decides the member again"
        );
    }

    #[test]
    fn a_probe_park_leaves_the_passive_park_ladder_alone() {
        let g = probed_group(2, 5);
        let start = Instant::now();
        for _ in 0..2 {
            g.apply_probe(0, ProbeOutcome::Unhealthy, start);
        }

        // The probe park expires at the next round; a passive park from there
        // must start the doubling at 1s instead of inheriting a park level.
        let next_round = start + Duration::from_secs(5);
        for _ in 0..FAILURES_BEFORE_PARK {
            g.note_transport_failure(0, next_round);
        }
        assert_eq!(
            g.eligible_at(next_round + Duration::from_millis(999)),
            vec![1],
            "member 0 must stay parked for the full 1s while member 1 keeps serving"
        );
        assert_eq!(
            g.eligible_at(next_round + Duration::from_secs(1)),
            vec![0, 1],
            "the first passive park after a probe park lasts 1s"
        );
    }
}
