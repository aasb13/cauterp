# Architecture

cauterp is a single process that terminates TLS on one port, redirects plain
HTTP on another, and answers a small admin channel on a Unix socket. This page
describes how those listeners are assembled, what each source module owns, the
sequence a request passes through, and where the states that survive a request —
routing, certificates, admission counters — are kept and replaced. The schema
itself is on [docs/config.md](config.md); each feature's rules are on the page
linked beside its module below.

## The `:443` stack

The listener is composed in `src/main.rs`, innermost service first, each step
wrapping the one under it:

```text
TcpListener(:443)
  -> [HaProxyLayer]                    // PROXY protocol; opt-in, outside the peeker
       -> PeekTlsClientHelloService    // parse the ClientHello of every connection
            -> FingerprintService      // JA3/JA4/PeetPrint + SNI + source, at INFO
                 -> ConsumeErrLayer    // acceptor errors logged at WARN
                      -> TlsAcceptorLayer      // terminate TLS; fail closed
                           -> SilentCloseService   // the 444 write gate
                                -> HttpServer::auto
                                     -> TrustedProxiesService  // publish the trusted list
                                          -> UpgradeLayer      // HTTP upgrades -> byte tunnel
                                               -> BodyLimitLayer   // request-body cap
                                                    -> ProxyService
```

Most of those positions are load-bearing, and several are easy to get
backwards.

- **The PROXY layer is outside the TLS peeker.** A PROXY header travels on the
  raw TCP stream *before* the ClientHello, so it has to be consumed before
  anything tries to parse a TLS record. `HaProxyLayer` strips the header and
  inserts a `Forwarded` extension carrying the real client address, which the
  fingerprint logger and the proxy read in preference to the TCP peer
  (`SocketInfo`). The layer is composed only when `--proxy-protocol` is not
  `off` (the default), and `peek` mode additionally turns on auto-detection so a
  direct client without a header is still served.
- **Fingerprinting sits between the peeker and the acceptor.** At that point the
  parsed `ClientHello` and the peer address both exist, whether or not the
  handshake will later succeed, so `fingerprint::log_fingerprint` records
  probing and scanning traffic too, not only requests that reached the HTTP
  layer.
- **`ConsumeErrLayer` and the acceptor sit above the HTTP server.**
  `HttpServer` requires an infallible service, and a rejected handshake is an
  expected adversarial outcome for a fail-closed proxy, so
  `ConsumeErrLayer::trace_as_warning()` downgrades those errors from ERROR to
  WARN and leaves ERROR for real daemon faults. `TlsAcceptorLayer` is built with
  `with_store_client_hello(true)` so `ProxyService` can read back the SNI the
  handshake negotiated.
- **`SilentCloseService` is under the acceptor, on the decrypted stream.** A
  `444` has to stop bytes the HTTP stack has already committed to writing, which
  no service inside that stack can undo. The gate therefore lives where writes
  happen: it discards the response and still sends `close_notify`. A gate above
  the acceptor would only see the encrypted handshake and could just cut the
  connection.
- **`TrustedProxiesService` is the outermost HTTP-layer service.** It copies the
  current trusted-proxy list onto every request as an extension, and it has to
  be outside `UpgradeLayer` because an upgrade handshake re-enters the proxy
  through the tunnel and must still carry the list. `UpgradeLayer` itself is
  above `BodyLimitLayer`: the upgrade responder calls `serve_inner` on the raw
  `ProxyService`, because a handshake has no body to limit, while every other
  request falls through to the body-limited path. `BodyLimitLayer` caps the
  streamed body by bytes (not by a declared `Content-Length`), defaulting to
  10 MiB from `--max-request-body-bytes`; `0` disables it.

`HttpServer::auto` serves both HTTP/1.1 and HTTP/2 on the one listener, for
whichever protocol the per-domain ALPN list negotiated.

## The `:80` listener

Port 80 runs a `service_fn` that answers every request with `301` and a
`Location` of `https://<host><path>?<query>`. `$host` comes from the `Host`
header with any port removed, and the path and query are copied verbatim, which
is nginx's `return 301 https://$host$request_uri`. There is no config lookup,
no TLS, and no other route on that listener.

## The control socket

When `--control-socket` is not empty (default `/run/cauterp/control.sock`), a
Unix-socket accept loop is started in `src/control.rs`. It is a plain
`tokio::spawn`, and a bind failure is logged at WARN and ignored: terminating
TLS and forwarding do not depend on the admin channel. One command line per
connection, one reply line, and a fixed vocabulary from `dispatch` — `ping`,
`help`, `version`, `ports` and `listen close|open`, plus `OK` for an empty line.
It is filesystem-gated from the start: never the network, never TLS.

The same file holds the client half (`run_client`): `cauterp <COMMAND>` connects
to the socket, sends one line and prints the reply, which is how the binary
doubles as the CLI.

`listen` reaches the listeners through `src/ports.rs`. Each listener task owns a
supervisor that holds the bound socket inside the accept future, so dropping
that future (a `listen close` command) closes the port without touching the
daemon; `listen open` binds the same address again and re-enters the accept
loop. Connections already accepted live in their own tasks and are not
disturbed.

## Modules

- `src/main.rs` — the config structs and the parse/validate/normalize pass, the
  clap CLI, logging initialisation, both TCP listeners, the graceful-shutdown
  graph, the SIGHUP handler, the 24-hour cert-expiry monitor, and the wiring of
  every other module. It is the only place that knows the composition order
  shown above, and it also holds `normalize_domain_name`, `lookup_domain` and
  the domain-name set the fingerprint service reads.
- `src/tls.rs` — `CertStore`: one pre-built `rustls::ServerConfig` per domain,
  certificate and key loading and cross-checking, the SNI resolver
  (`DynamicConfigProvider::get_config`), and the expiry snapshot the monitor
  compares against. The decision that matters is that an unresolvable SNI
  returns an error rather than a fallback certificate unless a `default`
  section opted into one. See [docs/tls.md](tls.md).
- `src/proxy.rs` — `ProxyService` and the whole request decision: authority and
  SNI enforcement, `resolve_location` and `prefix_matches` at config load,
  `RouteConfig::select_location` at request time, the `Action` enum, the
  `SilentClose` connection gate behind the `444`, the upgrade responder and
  tunnel, `CountingBody`, and the access-log context. It answers for everything
  it will not route, so its `Service` error type is `Infallible`.
- `src/upstream.rs` — `UpstreamGroup`: the member list, weighted round robin,
  `least_conn` and `ip_hash`, per-member passive health with the 1s..30s
  doubling park, the retry budget, and the optional `health_check` probe loop
  (`ProbeSpec`, `apply_probe`, `spawn_probe`, `probe_loop`). Selection and probe
  verdicts are pure functions over the group state with the clock passed in.
  See [docs/upstreams.md](upstreams.md).
- `src/access.rs` — per-location `allow`/`deny`, basic auth with hashed
  constant-time comparison, `max_body_bytes`, `add_header`, and
  `real_client_ip` / `TrustedProxiesService`, the only definition of "who is
  this client" for access rules. Every rule is compiled at config load so the
  request path parses nothing. See [docs/access-control.md](access-control.md).
- `src/ratelimit.rs` — `Limiter`: the process-wide and per-IP concurrency
  semaphores, the global per-IP token bucket, and the per-location `limit_req`
  buckets, all in bounded shards. Admission is non-blocking, and the permits
  live as long as the request does. See [docs/rate-limiting.md](rate-limiting.md).
- `src/files.rs` — `StaticFiles` and `serve`: percent-decode, reject any `..`
  segment, canonicalize, and require the resolved path to stay under the
  configured root, then index/spa/autoindex, conditional and range responses.
  The traversal boundary is checked on the resolved path, not the requested
  string. See [docs/static-files.md](static-files.md).
- `src/metrics.rs` — process-wide atomics with bounded label cardinality,
  `render` for the Prometheus exposition and `render_status_json` for `/status`,
  plus the per-domain label slots (`domain_index`) that keep the hot path from
  hashing a hostname. See [docs/observability.md](observability.md).
- `src/control.rs` — the Unix-socket listener, `dispatch`, and the one-line
  request/reply framing.
- `src/ports.rs` — one supervisor per listener: release the bound port on
  command, bind it again, and report which listeners are `listening` or
  `released`.
- `src/fingerprint.rs` — one public function, `log_fingerprint`, emitting JA3,
  JA4 and PeetPrint at INFO for every connection the peeker saw, including ones
  that will fail the handshake.
- `src/logging.rs` — tracing setup, the daily-rotating `access.log` and
  `error.log` with gzip archival and retention, `LogFormat`, `emit_access`, and
  request-id minting. See [docs/access-log.md](access-log.md).

## The request path

`ProxyService::serve` captures what the access line needs before the request is
consumed — peer address, method, target, path, user agent, referer, negotiated
TLS version, and the JA3/JA4 read back from the stored `ClientHello` — settles
the request id with `logging::resolve_request_id` (writing it back onto the
request), then calls `serve_inner`. From there:

1. **Admission.** `serve_inner` forwards to `serve_inner_with`, which asks
   `Limiter::admit` with the peer address before the SNI comparison, routing or
   any per-request log line. The address is the PROXY-protocol source or the TCP
   peer, never the `X-Forwarded-For` chain, so a client cannot choose its own
   bucket. The returned `Admission` guard holds the concurrency permits to the
   end of the function; a rejection is the configured status with an empty body
   and no access-log entry.
2. **Authority.** The SNI comes from the `SecureTransport` the acceptor stored.
   The requested authority is the URI authority when present, else the `Host:`
   header. If both exist and disagree the request is malformed (RFC 7230 §5.4,
   RFC 9113) and is refused.
3. **Destination.** In precedence order: the reserved `service` domain answered
   by `serve_reserved`, an exact or wildcard configured domain through
   `lookup_domain`, the `reserve_default` route, the `default` catch-all; no
   match is a refusal. An SNI and authority that disagree are refused here as
   well, so neither the catch-all nor the service domain can be reached by a
   mismatched pair.
4. **Location.** `RouteConfig::select_location` returns the first location whose
   segment-boundary prefix matches, which is the longest match because the list
   is sorted longest-first at load time. No match answers `404` through the
   domain's `error_page` table.
5. **Location limits and access control.** The location's own `limit_req` is
   checked with `Limiter::check_request_at`, then `AccessControl::evaluate`
   applies allow/deny, basic auth and the declared body cap, in that order and
   before any header is stripped. A denial is a bare `403`/`401`/`413` with no
   access-log entry.
6. **Action.** `Action::Return` answers from `return_response`; `Action::Files`
   calls `files::serve`; `Action::Proxy` selects a member with
   `UpstreamGroup::select`, rewrites the URI to that member with
   `upstream_uri`, adapts the request to HTTP/1.1, restores the public `Host`,
   strips every client-supplied `X-Forwarded-*`, and sets its own
   `X-Forwarded-For`, `X-Real-IP` and `X-Forwarded-Proto`. One deadline
   (`--backend-timeout-secs`, default 30) covers the first attempt and every
   retry; a stale pooled connection is replayed once on the same member, and
   `retries` transport failures are retried on members not yet tried.
7. **Response.** Hop-by-hop headers are stripped (except on an upgrade), an
   upstream `500`/`502`/`503`/`504` is passed through the domain's `error_page`,
   and `finish` records the metrics and wraps the body in `CountingBody` so
   `cauterp_response_bytes_total` counts what actually crossed the wire.
8. **Access log.** For a proxied request, `serve` wraps the body in a second
   `CountingBody` whose completion callback calls `logging::emit_access`: the
   line is written once the body has finished, or at drop if the client
   disappears mid-stream. A refusal, an admission or access rejection, a
   `return`, a static response and a reserved response never reach this path.

The `444` itself is produced by `refuse`, which trips the connection's
`SilentClose` flag and builds a `Connection: close` response the gate never
writes: the client sees the connection close and no status line.

## Shared state and reload

Everything that survives a request is an `ArcSwap` handle created in
`src/main.rs` and cloned into the listeners and the SIGHUP task: the routing map
(`BackendMap`), the optional catch-all (`DefaultRouteMap`), the reserved service
config (`ServiceMap`), the admission state (`LimitMap`), the domain-name set read
by the fingerprint service, the trusted-proxy list, and the `CertStore`'s own
maps of per-domain `ServerConfig`s and expiry timestamps.

Each request loads the snapshots it needs once and keeps those guards for its
whole life, so a reload never changes the config under a request already in
flight. A new connection or request sees the new generation immediately.

On SIGHUP the handler re-reads the config file, rebuilds the routing map, the
domain set, the limiter and the trusted list, and re-loads every certificate and
users file. Only when every stage succeeded does it store the new snapshots;
each failure names its stage (`config parse`, `routing build`, `cert load`) and
the path, and nothing is swapped. The limiter is rebuilt rather than adjusted,
so a reload resets every rate bucket and concurrency counter, and the routing
map is rebuilt, so every group's balancing and health state starts fresh.

Health-probe loops are not owned by the reload. `probe_groups` collects the
groups of a generation and hands them to a supervisor task, which starts one
`probe_loop` per group; each loop holds a `Weak` on its group and ends as soon as
that group's last strong reference is gone. A reload therefore stops the old
generation's loops by dropping the map that held their groups, with no
cancellation list to reconcile.

## Where the invariants are enforced

| invariant | where |
| --- | --- |
| A handshake with no SNI, or an unknown one, presents no certificate | `CertStore::get_config` in `src/tls.rs`, which returns an error unless a `default` cert exists |
| SNI and request authority must agree | `ProxyService::serve_inner_with` in `src/proxy.rs`, twice: authority against `Host:`, then SNI against authority |
| A refused request writes no HTTP bytes | `refuse` trips `SilentClose`; `SilentCloseIo::poll_write` in `src/proxy.rs` discards the write |
| A reload is all-or-nothing | the SIGHUP task in `src/main.rs`, which stores nothing until parse, routing build and every cert load have succeeded |
| Client `X-Forwarded-*` cannot reach a backend | `strip_forwarded_headers` in `src/proxy.rs`, before the trusted values are set |
| A static path cannot escape its root | `Root::resolve` in `src/files.rs`, which canonicalizes and requires the result to stay under the root |
| A flood is stopped before it costs a route lookup | `Limiter::admit` in `src/ratelimit.rs`, the first thing `serve_inner_with` does |
