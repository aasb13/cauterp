# AGENTS.md

Guide for agents working in the **cauterp** repository — an SNI-aware,
fail-closed TLS-terminating reverse proxy built on the
[`rama`](https://ramaproxy.org/) framework (Rust, edition 2024).

## Config schema (nginx-style `locations`)

The schema is the nginx-shaped `locations` one introduced in commit `1b6f981`
(replacing `backend` / `[[domains.routes]]` / `[domains.backend_tls]`). The file
is YAML (`config.yaml`, parsed with `serde_norway`). `config.yaml` in the repo
root is the **annotated canonical reference**: it documents every section, its
defaults and the reason each knob exists. Read it before this list.

If you change the schema, update **all four places together**: the config
structs (`Config`/`DomainConfig`/`DefaultConfig`/`ServiceConfig` in
`src/main.rs`, plus `proxy::Location`, `upstream::UpstreamTls`,
`tls::DomainTlsConfig`, `ratelimit::Limits`/`LimitReq`,
`access::BasicAuthConfig` in their feature modules), the `DEFAULT_CONFIG`
constant in `src/main.rs`, the committed `config.yaml`, and the README.

```yaml
trusted_proxies: ["127.0.0.1/32"]          # optional: believe X-Forwarded-For from these peers
limits:                                    # optional admission control, counted in in-flight requests
  max_connections: 5000
  connections_per_ip: 200
  rate: { rps: 100, burst: 200 }

domains:
  - name: app.example.com
    forward_host: true                     # opt-in X-Forwarded-Host
    forward_port: true                     # opt-in X-Forwarded-Port (=443)
    error_page: { "404": /srv/www/404.html }   # status -> absolute file
    tls:                                   # per-domain TLS policy
      min_version: "1.2"                   # or "1.3"
      alpn: ["h2", "http/1.1"]
      client_auth: require                 # none | request | require
      client_ca: /etc/cauterp/client-ca.pem
    locations:
      - path: /api                         # segment-boundary prefix; defaults to "/"
        upstreams:                         # or `proxy_pass: "http://host:port"` for one member
          - proxy_pass: "http://10.0.0.1:8080"
            weight: 3
          - proxy_pass: "https://10.0.0.2:8443"
        strategy: round_robin              # round_robin | least_conn | ip_hash
        retries: 1                         # 0..=5, replayable requests only
        health_check:                      # optional, only beside `upstreams`
          path: /healthz                   # default "/", absolute, no query
          interval: 5                      # seconds between rounds, default 5
          timeout: 2                       # seconds per probe, default 2
          unhealthy_after: 3               # consecutive failures, default 3
        upstream_tls:                      # applies to the https:// members
          verify: true
          trusted_ca: /etc/cauterp/ca.pem
          server_name: backend.internal
          client_cert: /etc/cauterp/client.pem
          client_key: /etc/cauterp/client.key
      - path: /admin
        return: 403                        # or { status: 301, location: ... }
                                           # or { status: 200, body: ..., content_type: ... }
      - path: /static
        root: /srv/www/site                # root + index/spa/autoindex

default:                                   # optional catch-all host
  locations:
    - proxy_pass: "http://127.0.0.1:9999"

service:                                   # optional reserved domain (proxy answers itself)
  name: service.local
  reserve_default: false
  metrics: true
  metrics_path: /metrics
  health_path: /health
```

Key points about the current schema:

- **The schema is closed.** The top level, each `domains` entry, `default`,
  `service`, a `locations` entry and its `return` carry
  `#[serde(deny_unknown_fields)]`, so a typo such as `proxy_pas` is a startup
  error naming the field, its line and the accepted alternatives — not a
  silently ignored key (see `docs/config.md`). Validation collects every problem
  in one pass, each prefixed with the entry it is about
  (`domains[2] "app.example.com": locations[1]: ...`), because a config is fixed
  in one edit, not one restart per mistake.
- **Exactly one action per location**: `proxy_pass` (one backend), `upstreams`
  (a group), `return` (a direct answer) or `root` (static files). Any other
  combination, and any of `strategy`/`retries`/`upstream_tls` on a non-upstream
  location, is a config error. `health_check` goes further and demands
  `upstreams` — there is no group to probe beside a single `proxy_pass`, a
  `return` or a `root`.
- **Path matching** is a segment-boundary prefix match, longest wins: `/api`
  matches `/api` and `/api/...` but not `/api-v2`. A path matching no location
  answers `404`. Request paths are forwarded unchanged — no rewrite, no regex,
  no query-string routing.
- **Upstream balancing**: `weight` shares the round-robin cycle; `strategy` is
  `round_robin` (default), `least_conn` or `ip_hash`; `retries` (`upstream::MAX_RETRIES`
  = 5) retries a transport failure on a different member, but only for an
  idempotent request whose body is complete — a POST is never replayed. Three
  consecutive transport failures park a member for 1s, doubling to 30s; one
  success resets it, and a fully parked group still serves its least-failed
  member. A stale pooled connection is replayed once regardless of `retries`.
- **Optional `health_check`** probes the members instead of waiting for requests
  to fail: one loop per group sends a `GET` to `path` on every member each
  `interval`, and `unhealthy_after` consecutive failures park the member. It
  writes the *same* per-member health record the request path writes (a failure
  advances the shared streak, a pass goes through `note_success`); the only
  difference is the park, which lasts one interval (`parked_until = now +
  interval`) rather than joining the passive 1s..30s doubling, so the next round
  re-decides the member. 2xx/3xx pass; a transport error, a deadline or any
  4xx/5xx fails. A probe goes to the member's own authority through the group's
  client (`pooled_client`, so `upstream_tls` applies). The loops hold a `Weak`
  on their group and end when a SIGHUP drops the old routing generation — that
  ownership is why there is no cancellation token. `src/upstream.rs` owns
  `ProbeSpec` and the pure verdict (`apply_probe`); `main.rs` spawns the loops
  from the route map on the listener's graceful executor, never from
  `resolve_location`, which stays a pure function the tests call.
- **`upstream_tls`** applies to `https://` members only, and every field is
  optional: verification is on against the system roots by default,
  `trusted_ca` adds anchors (additive), `server_name` overrides the SNI and
  certificate name, and `client_cert`/`client_key` (which must be set together)
  enable mTLS. A table with no `https` member, or `trusted_ca` beside
  `verify: false`, is a config error.
- **Per-location access control**: `allow`/`deny` (CIDRs or `all`),
  `basic_auth` (`realm` + `users_file`), `max_body_bytes` (413 above the cap;
  `0` rejects any declared body), `add_header` (overwrites backend values,
  framing headers rejected). It applies to `return` and `root` locations too.
  Validation order is allow/deny, then basic auth, then the body cap.
- **Per-location `limit_req`**: a token bucket with `rps`/`burst`, keyed by `ip`
  (default), `domain` or `location`, rejecting with `status` 429 (default) or
  503 and `Retry-After: 1`.
- **Static files**: `root` (must be absolute), `index` (default
  `["index.html"]`), `spa` (serve the index for an unmatched path), `autoindex`
  (HTML listing); the last three are valid only beside a `root`.
- **Per-domain `error_page`**: status → absolute file, for locally produced
  404s and upstream `500`/`502`/`503`/`504`; a backend's own 4xx is never
  replaced. The `default` catch-all's table parses but is not applied today —
  set it on a `domains` entry.
- **Per-domain `tls`**: `min_version` (`"1.2"` default, or `"1.3"`), `alpn`
  (only `h2` and `http/1.1`, in preference order), `client_auth`
  (`none`/`request`/`require`) and `client_ca` (required exactly when
  `client_auth` is not `none`). The `default` catch-all and the reserved
  `service` domain have no `tls` block and always use the process default.
- **`trusted_proxies`** (top level): CIDRs whose `X-Forwarded-For` chain is
  believed. The chain is walked right-to-left to the first address outside the
  list, and *that* address is what `allow`/`deny` match. Without it the TCP peer
  (or the PROXY-protocol source) is the client and a client-supplied
  `X-Forwarded-For` is ignored.
- **`limits`** (top level): `max_connections` (in-flight requests,
  process-wide), `connections_per_ip`, and `rate` (one bucket per client IP)
  applied before routing, so an unknown host and a direct answer are limited
  too. An over-limit request is rejected with 503 immediately, never queued.
- **`default`** is the opt-in catch-all: its certificate terminates unmatched
  (or absent) SNI and its locations serve those requests. Omit it and unknown
  SNI keeps failing closed at the handshake.
- **`service`** reserves a domain the proxy answers itself, with no backend:
  `/metrics` (Prometheus text), `/health` (`200 ok`), `/status` (JSON) and a
  hello page at `/`; anything else there is 404 and a non-GET on a configured
  path is 405. `metrics: false` turns off `/metrics` and `/status` but leaves
  `/health`; `metrics_path`/`health_path` may move, but not to `/` or
  `/status`. `reserve_default: true` also serves the no-domain route from the
  same handlers. `name` needs a certificate like any host and must not also
  appear under `domains`.
- **No `backend`, `routes` or `path_prefix`.** A domain with no `locations` is
  valid and answers `404` for every path, like nginx with no `location` block.

## Build / test / run

```sh
cargo build                              # debug build
cargo build --release                    # release (LTO, single codegen unit, stripped)
cargo test                               # all unit tests (the `#[cfg(test)]` blocks in src/*.rs)
cargo test -- --test-threads=1           # if any test has ordering sensitivity
cargo fmt --all -- --check               # formatting check (edition pinned in .rustfmt.toml)
cargo clippy --all-targets               # lints (CI runs -D warnings, so keep it clean)

cargo run --release                      # run with defaults (needs root/CAP_NET_BIND_SERVICE for :443/:80)
cargo run --release -- --validate        # validate config + certs, then exit (exit 0 = ok)
```

The `Makefile` wraps these (`make build`, `release`, `check`, `smoke`,
`validate`, `install`, `docker`, `clean`), and every target passes `--locked` so
a build never rewrites `Cargo.lock`. `make check` is fmt + clippy + tests + the
`--dump-config` round trip; `make smoke` builds the release profile and runs
`scripts/smoke-test.sh` against a real listener.

CI lives in `.github/workflows/ci.yml` and runs those two targets: `check` on
every push and pull request, `smoke` as a second job (release build + end-to-end
test). There is no other CI and no test harness beyond `cargo test`. `--validate`
remains the pre-deploy gate.

### Local run without root

```sh
CAUTERP_HTTPS_ADDR=127.0.0.1:8443 \
CAUTERP_HTTP_ADDR=127.0.0.1:8080 \
CAUTERP_CONFIG=config.yaml \
CAUTERP_CERTS_DIR=certs \
cargo run --release
```

You must generate certs first (`certs/<domain>/{fullchain,privkey}.pem`) — see
the README's "Certificates" section. The `certs/` dir is gitignored.

## Module layout

```
src/main.rs         Config structs + parse/validate/normalize, the closed-schema
                    error reporting and `--dump-config`, CLI (clap), listeners
                    (:443 TLS, :80 redirect), graceful shutdown, SIGHUP
                    hot-reload, cert-expiry monitor, and the wiring of every
                    module below. Config parsing/validation tests.
src/tls.rs          CertStore: per-domain cert loading and validation, SNI
                    resolution (exact name, then longest wildcard suffix),
                    per-domain TLS policy, fail-closed handshake
                    (DynamicConfigProvider), cert-expiry checking.
                    ArcSwap-backed for hot-reload.
src/proxy.rs        ProxyService: Host/SNI enforcement, nginx-style location
                    matching, access control, `return`/`root` answers, upstream
                    member selection with retries, X-Forwarded-* handling,
                    HTTP-upgrade tunneling, access-log context, the `444` close
                    (a connection-level write gate under TLS: zero response
                    bytes) and 502/504 responses. Location/Return/Action types,
                    resolve_location, RouteConfig::select_location.
src/upstream.rs     UpstreamGroup: weighted round robin, least_conn and ip_hash
                    selection, passive-health parking and the optional
                    health_check probe loop, the retry budget, and the
                    per-group upstream_tls client. Selection and probe verdicts
                    are pure decisions over the group state with the clock
                    injected.
src/access.rs       Per-location allow/deny, basic auth (constant-time digests),
                    max_body_bytes, add_header, and real_client_ip — the
                    trusted_proxies X-Forwarded-For walk, published to the whole
                    request path by TrustedProxiesService.
src/ratelimit.rs    Limiter: process-wide and per-IP concurrency caps plus the
                    token buckets behind `limits.rate` and a location's
                    `limit_req`, kept in bounded shards.
src/files.rs        `root` locations: traversal-safe resolution under the root,
                    index/spa/autoindex, conditional and range responses, and the
                    `error_page` bodies.
src/metrics.rs      Process-wide atomic counters with bounded label cardinality,
                    the Prometheus exposition at /metrics and the /status JSON.
src/control.rs      The Unix control socket: one command line per connection,
                    one reply line, a fixed vocabulary
                    (`ping`/`help`/`version`/`ports`, `listen close|open`,
                    plus `OK` for an empty line), and its CLI client
                    (`cauterp <COMMAND>`).
src/ports.rs        One supervisor per listener: releasing the bound socket to
                    another process and binding the same address again without
                    stopping the daemon.
src/fingerprint.rs  JA3/JA4/PeetPrint extraction from ClientHello + logging.
                    Single public function: log_fingerprint.
src/logging.rs      tracing subscriber init, daily-rotating access.log +
                    error.log (text/json/combined), gzip archival and retention.
```

## Architecture and control flow

The port-443 service stack, outermost first (the composition is in the `:443`
task in `src/main.rs`):

```
TcpListener(:443)
  -> [HaProxyLayer]                  // PROXY protocol, opt-in; outside the peeker
       -> PeekTlsClientHelloService  // parse ClientHello for every connection
            -> FingerprintService    // log JA3/JA4/PeetPrint + SNI + source IP
                 -> ConsumeErrLayer + TlsAcceptorLayer  // terminate TLS, fail closed
                      -> HttpServer::auto
                           -> TrustedProxiesService    // publish the trusted_proxies list
                                -> UpgradeLayer        // HTTP upgrade -> raw byte tunnel
                                     -> BodyLimitLayer // request-body cap
                                          -> ProxyService   // everything below
```

Two ordering facts are easy to get wrong and both matter: the PROXY-protocol
layer sits *outside* the TLS peeker because the header arrives before the
ClientHello, and `TrustedProxiesService` sits outside the upgrade layer so a
handshake that the tunnel re-enters the proxy with still carries the trusted
list. `ConsumeErrLayer` downgrades TLS-acceptor errors to WARN because for a
fail-closed proxy a rejected handshake is an expected adversarial outcome, not a
daemon fault.

Port 80 is a plain-HTTP 301 redirect to `https://` (same host, path, query).

The control socket (`--control-socket`, default `/run/cauterp/control.sock`,
empty disables) is a separate Unix-socket listener: one command line per
connection, one reply line, and a fixed vocabulary: `ping`, `help`, `version`,
`ports` and `listen close|open`, plus `OK` for an empty line as a liveness
probe. The binary is its own client: `cauterp <COMMAND>` joins its arguments
into one line, sends it to `--control-socket` and prints the reply
(`control::run_client`), so the CLI needs no config or certificates. It exists
so the admin channel is filesystem-gated from the start — never network, never
TLS.

`listen close` releases a listening port (selector: `https`, `http`, a port
number, or `all`) and `listen open` binds it again, both without a restart. The
listener task owns the bound socket inside the accept future it polls, so
dropping that future closes the port while the daemon and its already accepted
connections keep running; `src/ports.rs` holds the supervisor that makes that
decision. A failed rebind leaves the port released and answers `ERR` with the
bind error, and a released port has no socket at all, so an unrelated process
can bind it.

### Request path (`ProxyService::serve_inner` → `serve_inner_with`)

1. **Admission control** (`ratelimit::Limiter`) runs first, before the SNI/authority
   comparison, routing or any log line about the request: the process-wide and
   per-IP in-flight permits plus the global per-IP token bucket. A rejection is
   the configured status with an empty body and no access-log entry, so a flood
   is stopped at the cheapest possible point.
2. **SNI** comes from the parsed ClientHello rama stored in `SecureTransport`;
   the **request authority** is the URI authority when present (h2 `:authority`,
   h1 absolute-form), else the `Host:` header, both canonicalized through
   `normalize_domain_name`. Authority carried in two places at once and
   disagreeing is already malformed (RFC 7230 §5.4, RFC 9113) and answers `444`
   rather than a guess.
3. **Anti-smuggling invariant**: if SNI and authority are both present and
   **disagree**, respond `444` — even for the catch-all and service domains.
4. **Destination** resolution, in precedence order: the reserved `service`
   domain (the proxy answers it itself), an exact or wildcard configured domain,
   the reserved `reserve_default` route, the `default` catch-all; no match ⇒
   `444` (close the connection with no response bytes, nginx-style). Rejections
   log a WARN and produce no access line.
5. `RouteConfig::select_location` picks the **longest matching** `path` prefix
   (segment-boundary: `/api` matches `/api` and `/api/...` but **not**
   `/api-v2`). No match ⇒ `404`, passed through the domain's `error_page` table.
6. The location's own **`limit_req`** is checked here (the bucket key needs the
   matched location), then **access control** — `allow`/`deny`, basic auth,
   `max_body_bytes` — before anything is forwarded and before
   `strip_forwarded_headers`, because `real_client_ip` still needs the
   client-supplied `X-Forwarded-For` chain. A denial is a bare `403`/`401`/`413`.
7. The matched `Action` runs: `Return` (status, redirect or body), `Files`
   (`crate::files::serve` under the location's root, with `spa`/`autoindex`),
   or `Proxy`. A proxy request selects a member of the upstream group
   (`UpstreamGroup::select` — weight, strategy, parked members, and the failing
   members already tried), rewrites the URI to that member's authority, forwards
   through the group's pooled client, retries per the group's budget, and maps
   upstream `500`/`502`/`503`/`504` through `error_page`.
8. **Access logging** covers proxied requests only, written when the response
   body finishes (`CountingBody`). A `444`, an admission or access rejection, a
   `return`, a static response and a service endpoint answer all leave the
   access log alone and appear as WARN/INFO lines instead.

The reserved service domain's own handlers are `serve_reserved`: `GET /health`,
`GET /metrics` and `GET /status` (with `metrics_path`/`health_path`
configurable), the hello page at `/`, `404` elsewhere and `405` for a non-GET on
a configured endpoint.

### Fail-closed TLS (`src/tls.rs`, `CertStore::get_config`)

A TLS ClientHello with no SNI, or an SNI with no matching cert on disk, aborts
the handshake — **no certificate is presented**, no default cert is sent. This
is the core security property. The `default` config section opts *into* a
catch-all cert instead. `client_auth: require` is the third abort path: no
valid client certificate and the handshake ends before any HTTP request exists.
JA3/JA4/PeetPrint are logged for **every** connection, including rejected
handshakes.

### Hot-reload (SIGHUP)

`SIGHUP` (or `systemctl reload cauterp`) re-reads `config.yaml`, every cert/key
and the basic-auth users files, then atomically swaps the in-memory snapshots
via `ArcSwap`: routing, TLS policies and certs, the `limits` limiter, the
trusted-proxy list and the service config. The reload is **all-or-nothing**: if
config parse, routing build or any cert load fails, nothing is swapped and the
old config/certs keep serving; the failure names its stage (`config parse`,
`routing build`, `cert load`) and path. The handler is in `src/main.rs` (the
SIGHUP task next to the cert monitor). CLI-arg settings (listen addresses, log
dir, certs dir, control socket, proxy-protocol mode, log format, log retention,
timeouts, shutdown grace) are **not** hot-reloadable — they require a restart.

A reload costs no interruption but resets every rate-limit bucket and every
upstream group's balancing and health state, because both are rebuilt from the
new config. That is the intended reading: state observed under the old config
says nothing about the new one.

A restart costs a short interruption whose length is the graceful drain
(`--shutdown-grace-secs`, default 5s): the listener is closed for the whole
drain. Streaming responses (a `/video/*.mp4` download was measured at 67s)
hold a connection guard until the transfer ends or the grace expires, so the
drain routinely runs to the full limit when a download is in flight. Keep the
grace small; a restart with no long download in flight drains in milliseconds.

## Conventions and patterns

- **Edition 2024, MSRV 1.96.** Uses `let ... &&` chains, `if let ... &&` guards,
  and other 2024-edition syntax. Don't "fix" these to older syntax.
- **`panic = "unwind"` is deliberate** in the release profile (see `Cargo.toml`
  comment): a single bad request must not take down the daemon. Preserve this;
  do not change to `panic = "abort"`.
- **Domain names are canonicalized once** at config load (`normalize_domain_name`:
  ASCII-lowercase, strip one trailing `.`). Every internal map (cert store, route
  map, fingerprint log, Host/SNI comparison) shares this canonical key. When
  adding a new consumer of a domain name, use the normalized form.
- **Path prefixes are normalized once** at config load (`normalize_path_prefix`:
  leading `/`, no trailing `/` except root `/`, rejects non-`/`-prefixed paths).
  Locations are sorted **longest path first** so the first match is the longest
  match; duplicates (after normalization) are rejected.
- **`X-Forwarded-*` are overwritten, not appended** (untrusted client values are
  stripped first). `X-Forwarded-Host`/`X-Forwarded-Port` are opt-in per domain
  (`forward_host`/`forward_port`, default false) and otherwise stripped.
- **`proxy_pass` must be `http://host:port` or `https://host:port` only** — no
  path, no query (the request's own path is forwarded unchanged). A trailing `/`
  on the authority is stripped; anything after it is a config error. Every
  `upstreams[].proxy_pass` member is parsed by the same `resolve_member`, so it
  obeys exactly the same rules.
- **Comments are doc-comments explaining *why*** (security rationale, rama
  quirks, nginx-equivalence notes). Match this style: prefer `///` prose over
  inline `//` what-comments. The codebase has a strong "document the reasoning,
  not the mechanics" convention.
- **Backend HTTP client is shared and pooled.** `build_backend_client` builds
  one `EasyHttpWebClient` with
  `try_with_default_connection_pool()` for the whole process; it is `Clone`
  (cheap, `Arc`-shared) and reused for the lifetime of the listener. This is the
  single most important throughput property — do not replace it with a
  per-request client. A group that configures `upstream_tls` gets its own pool
  (`UpstreamGroup::pooled_client`) because the client's TLS options differ; the
  default group still clones the shared one.
- **HTTP-upgrade tunneling is a raw byte tunnel**, not frame parsing. The
  `UpgradeLayer` + `HttpUpgradeMatcher` routes any h1 upgrade (`Connection:
  upgrade` + any `Upgrade` token, e.g. WebSocket, `DERP`,
  `tailscale-control-protocol`) and h2 WebSocket extended-CONNECT to
  `UpgradeProxyResponder` (forwards the handshake to the backend) and
  `UpgradeTunnel` (bridges the two upgraded streams with
  `tokio::io::copy_bidirectional`). The tunnel is below the HTTP layer and is
  **not** subject to `body_idle_timeout`.

## Testing approach

- All tests are **unit tests** in `#[cfg(test)] mod tests` blocks at the bottom
  of `src/main.rs` (config parse/validate/normalize), `src/proxy.rs` (location
  matching, header stripping, `CountingBody` byte counting, the upgrade tunnel),
  and the feature modules that own a decision worth pinning down:
  `src/tls.rs` (wildcard/SNI resolution, TLS policy), `src/upstream.rs`
  (balancing, parking, probe verdicts, retry eligibility), `src/access.rs`
  (CIDR rules, the forwarded-for walk, digest comparison), `src/ratelimit.rs`
  (refill and burst arithmetic, eviction), `src/files.rs` (traversal rejection,
  conditionals, ranges), `src/metrics.rs` (rendering) and `src/logging.rs`
  (formats, request ids, rotation). There is no `tests/` integration directory
  and no test harness beyond `cargo test`.
- `src/control.rs` tests the command dispatch and the request/reply framing
  separately: the dispatch cases are plain assertions on `dispatch`, and the
  framing tests drive `handle_conn` over a `tokio::io::duplex` pair (CRLF
  trimming, one reply terminator, EOF before any byte gets no reply).
- Config tests use `Config::from_str(r#"..."#)` with inline YAML — this is the
  pattern for any new config-validation test. Cover both the happy path and the
  rejection (assert `.is_err()` or `.unwrap_err()`).
- Tests are otherwise **synchronous unit tests** — parsing, normalization,
  routing selection, balancing choice, header manipulation — with one exception:
  the upgrade-tunnel test in `src/proxy.rs` runs an `HttpServer` on an ephemeral
  loopback port. The pooled-connection regression it guards (an upgraded
  backend connection being handed to the next request) cannot be observed
  synchronously. If you add a feature with runtime behavior, consider whether a
  synchronous unit test of the decision function is sufficient (the existing
  code favors extracting pure logic into testable functions, and passing the
  clock in as a parameter: `resolve_location`, `select_location`,
  `prefix_matches`, `UpstreamGroup::select`, `Limiter::admit`).

## Deployment notes

- **systemd**: `scripts/install-systemd.sh` (idempotent, run as root) builds
  with `--locked` as the invoking user, installs the binary to
  `/usr/local/bin/cauterp` via an atomic rename (safe while the service runs),
  creates a `cauterp` system user, seeds `/etc/cauterp/`, installs the unit, and
  validates the installed config (`--dump-config`, plus `--validate` as the
  service user when certs exist). It does **not** enable/start the service
  unless `--start` is passed; `--no-build`, `--no-validate` and
  `--uninstall [--purge]` cover the rest. Non-default paths are written to a
  `cauterp.service.d` drop-in rather than into the unit. The unit uses
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` (no `setcap` on the binary), runs
  as `User=cauterp`, and hardens with `ProtectSystem=strict` etc. It sets
  `RuntimeDirectory=cauterp` so `/run/cauterp/control.sock` is bindable —
  `ProtectSystem=strict` would otherwise leave `/run` read-only and the daemon
  silently starts without its control socket.
- **Docker**: multi-stage `Dockerfile` (builder on `rust:1-bookworm`, runtime on
  `debian:bookworm-slim`, non-root `cauterp` user). Default internal ports
  8443/8080; `docker-compose.yml` maps host 443→8443, 80→8080.
  `docker compose kill -s SIGHUP` hot-reloads.
- **Logging**: `access.log.YYYY-MM-DD` (one line per *proxied* request, written
  when the response body finishes, including 502s; a `444`, a rejection, a
  `return`, a static response or a service-endpoint answer is logged at
  WARN/INFO instead and leaves this file alone) and `error.log.YYYY-MM-DD`
  (WARN+). Both in `CAUTERP_LOG_DIR`; a background task wakes hourly, gzips any
  log file dated before today, and deletes archives past `--log-retain-days`
  (default 14, `0` keeps them).
  `--log-format`/`LOG_FORMAT` is `text`, `json` or `combined` (Apache/NCSA plus
  `request_ms`, `upstream_ms`, `request_id`). Access lines also go to
  stderr/journald under the `cauterp::access` target
  (`logging::ACCESS_LOG_TARGET`), so `journalctl -u cauterp -g cauterp::access`
  finds them.

## Working with an agent

The rules below are how an automating agent works in this repository. They are
not style preferences: each one exists because its absence cost real work once.

### Building is a scarce resource

- **A worktree is for editing and committing only. Nothing is built or tested
  inside one.**
- **Do not build or test while a change is being written.** No `cargo check`,
  `build`, `clippy` or `test` mid-change. The machine is shared with the
  person's own work and thrashing it during development is not acceptable.
- **Verification happens once, in the main checkout on `master`, after the work
  branches are merged.** A worktree never builds: no `check`, no `cargo test`,
  not "just the crate". A per-branch run measures a tree nobody ships and
  proves nothing about `master`, so integration comes first and the one run
  covers all of it. That run uses the main checkout's `target/`, never a second
  target directory: duplicated artifacts are gigabytes, and several agents
  doing it fills the person's disk.
- **There is exactly one build directory, and it is the main checkout's
  `target/`. A private one is never the answer.** Not for a worktree, not for a
  cross-target check (the same directory plus `--target <triple>`, whose
  artifacts land in `target/<triple>/`), and not when the shared directory seems
  to be serving stale artifacts. Cargo keys a unit by package path, so a
  `target/` built from another checkout can be served to yours as fresh and the
  run silently measures a tree that is not yours. The remedy is `touch` on the
  files you changed plus a sentinel — one case that passes only with your change
  — checked after the gate as well, because a gate's own `cargo build` can
  replace the binary under a run that already started. An agent that catches
  itself wanting its own `CARGO_TARGET_DIR` has found the symptom, not a
  solution.
- **Never take a lock of your own.** Cargo locks its build directory natively,
  so concurrent builds are already safe; an extra `flock` only queues agents
  behind each other for no benefit.
- **Never verify while the main checkout holds uncommitted first-party edits** —
  that is the same freshness hazard from the other side.

The verification set, run once on integrated `master`, in the main checkout
(`make check` runs the same three cargo commands):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Those three commands are the verdict on integrated `master`; CI repeats them as
`make check` and adds the end-to-end run, neither of which replaces this one.
A change to config parsing, cert loading or the reload path also runs
`cargo run --release -- --validate`, the pre-deploy gate described above; it
needs a generated `certs/` directory, and a report that skips it says so and
why.

If `cargo` itself fails with `error: unknown proxy name: 'ZCode-…'`, the rustup
proxy is dispatching on a mangled `argv[0]`; prepend the toolchain's bin
directory and retry:

```sh
export PATH="$HOME/.rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin:$PATH"
```

### Git

- **Never switch branches in the main checkout.** The person works there by
  hand; a branch switch under them files their commits onto someone else's
  branch. Branch work happens in worktrees.
- **One writer at a time in a shared checkout.** Commits are tree-global: a
  commit made by one agent captures another's half-finished edits.
- **Commit as you go, and never abandon the work.** One plain declarative
  sentence per commit. A commit is a checkpoint on a branch, not a gate: it need
  not compile, because nothing is built until the branches are integrated. Work
  that stalls or is handed back still gets committed to its branch with a note of
  where it stands, so the next agent can pick it up; multi-hour work never sits
  only in the working tree, where no reflog reaches it and a discarded worktree
  takes it with it.
- **Clean up after yourself.** No stray unneeded files survive the work: no
  scratch scripts, generated logs, rustc diagnostic dumps (`*.long-type-*.txt`),
  copied artifacts, temporary worktrees or throwaway branches. A file you
  created that the tree does not track and the task does not need is deleted,
  not left in `git status`; if one has to stay, the report names it and says
  why.
- Stage explicit paths. Never `git add -A`, never `git commit -a`. Another
  thread's dirty paths are not yours to stage, stash or reformat.
- **Never discard uncommitted work** — no `git reset --hard`, `git checkout --`,
  `git restore`, `git clean` — without a labelled
  `git stash push --include-untracked -m "<what this reverts>"` first, and say
  which stash holds it. Reverting restores the paths the request names, never
  the whole tree.
- Commit messages: one plain declarative sentence, no `feat:`/`fix:` prefix.
- **Do not push.** Integration means merging the work branches into the local
  `master`; the single verification run then covers that tree. Push only when
  the person asks for it.

### Invariants that outrank convenience

These are cauterp's own, repeated here because they are the ones an agent breaks
by accident:

- **Fail-closed TLS.** A ClientHello with no SNI, or an SNI with no cert on
  disk, aborts the handshake with no certificate presented. Never add a
  fallback cert to make a handshake succeed; the `default` section is the only
  opt-in.
- **Anti-smuggling.** An SNI and an HTTP `Host` that disagree answer `444`,
  including on the catch-all and the service domain. A new lookup path that
  answers before that comparison is a security bug.
- **Hot-reload is all-or-nothing.** A config parse or cert load failure swaps
  nothing and the old config keeps serving. Never swap part of the state.
- **One pooled backend client.** `build_backend_client` is process-wide and
  `Clone`; never replace it with a per-request client.
- **`panic = "unwind"` stays.** One bad request must not take down the daemon.

### Reporting

State only what the run showed. "It should work" is not a result; a verification
that asserted nothing is worse than a red one. Report the outcome, the commit
shas, what the single verification run covered, what it could not cover and why,
and the one decision that needs the person.

### Working: author, integrator, verify, hand back

Work moves in one loop, and each role is separate.

**Authors work only on code, only in their own worktree.** An author writes and
commits on its branch; it builds nothing and touches nothing outside the branch.

**One integrator owns `master`.** When the work branches are in, the integrator
merges all of them into `master` and runs the verification set once on that
tree. There is no per-branch run and no per-author run: a branch is merged to be
measured, never measured on its own.

**A failing run goes back to the author that owns the code**, as a diagnosis —
the file, the line, the error text, what the run expected — never "the build is
red". That author fixes it on its own branch and commits, the integrator merges
again, and the run repeats. The loop ends when the run is clean; it is the
normal way work lands, not a failure of it.

**Intermediate commits are checkpoints, not gates.** They need not compile,
because nothing is verified until the tree is integrated, and history is not the
product — do not rewrite it to look tidy.

**Cleanup is part of finishing.** When the run is clean and the work is done, the
integrator deletes the worktrees and their branches and removes the scratch files
the work created. Nothing an author made outside its branch survives the loop,
and `git status` in the main checkout afterwards shows only the intended change.
