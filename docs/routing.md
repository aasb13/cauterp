# Routing and forwarding

A request that reaches cauterp has already been accepted by the fail-closed
handshake, so its SNI is one the listener was willing to present a certificate
for. This page follows it from there: how the SNI and the request's own host are
compared, how a host becomes a routing table entry, how a location is selected
inside that entry, and what the backend finally receives. TLS policy, access
control, rate limits, static files and member selection own their own pages —
[docs/tls.md](tls.md), [docs/access-control.md](access-control.md),
[docs/rate-limiting.md](rate-limiting.md), [docs/static-files.md](static-files.md),
[docs/upstreams.md](upstreams.md) — and are linked rather than restated here.

The decisions below are made in `src/proxy.rs`, in `ProxyService::serve` and
`serve_inner_with`, over a routing table that `src/main.rs` builds at startup
and on every SIGHUP.

## The two hostnames

The SNI comes from the ClientHello that the acceptor parsed and stored on the
connection (`.with_store_client_hello(true)` in the `:443` stack); rama
propagates it onto the request as `SecureTransport`, and `serve_inner_with`
reads `ext_server_name()` from it.

The request's own authority depends on the wire form:

| Request form | Where the authority is |
| --- | --- |
| h1 origin-form (`GET /path HTTP/1.1`) | the `Host:` header |
| h1 absolute-form (`GET http://host/path`) | the URI authority |
| h2 | the `:authority` pseudo-header, parsed into the URI authority |

Both values are canonicalised with `normalize_domain_name` before anything is
compared: ASCII lowercased and one trailing `.` stripped. A `Host:` header
additionally loses its `:port` suffix. The request itself is never rewritten —
only the comparison uses the canonical form.

When both are present they must be equal. A disagreement is rejected with a
`444` and a WARN naming both values (`authority/host mismatch -> 444`,
`host/sni mismatch -> 444`): authority carried in two places at once is
malformed (RFC 7230 §5.4, RFC 9113) and divergent values are a request-smuggling
signal, not something to guess about. When only one is present it is used alone,
so an h1.0 request with no `Host` still routes by SNI and a request under the
catch-all certificate still routes by its authority.

The SNI/authority comparison runs **before** any `default`, `service` or
`reserve_default` route can apply. A wildcard certificate does not loosen it
either: equality is compared on the two exact request values, so
`a.example.com` and `b.example.com` are never interchangeable even though one
wildcard covers both.

## Destination

With the two values in agreement (or one absent), the host resolves to one of
five destinations, in this order. The precedence is spelled out in
`src/proxy.rs`: the reserved service domain wins over proxying, and
`reserve_default` shadows the catch-all.

| # | Destination | Serves | Certificate | Log |
| --- | --- | --- | --- | --- |
| 1 | `service.name` (exact) | `serve_reserved`: `/metrics`, `/health`, `/status`, a hello page at `/` | loaded for the service name like any domain, default TLS policy | INFO `serving reserved service response` |
| 2 | a configured `domains[].name` (exact) | that entry's `locations` | that entry's certificate and `tls` block | access line when proxied |
| 3 | a `*.` wildcard entry, longest suffix | the pattern's `locations` | the pattern's certificate | access line when proxied |
| 4 | `service.reserve_default` | `serve_reserved` | the `default` certificate | INFO `serving reserved service response` |
| 5 | the `default` catch-all | its own `locations` | the `default` certificate | access line when proxied |
| — | nothing | `444`, no bytes | — | WARN `domain not configured -> 444` |

The wildcard lookup is `crate::lookup_domain`, which is `tls::matched_pattern`:
an exact key first, otherwise the pattern with the longest suffix, so routing
resolves with the same precedence the certificate was chosen by. The table key
is the configured pattern (`*.example.com`) while the request's own host is what
the backend sees in `Host` and what the access log records; both come from one
resolution so they cannot disagree.

A request with neither SNI nor authority is refused with `444` and the WARN
`no SNI and no request authority -> 444`. A host that matches nothing is refused
with `domain not configured -> 444` unless a catch-all exists — which is the
fail-closed default, not an error state.

None of these rejections produce an access-log entry. They are WARN lines on the
error log, and the counters attribute them to `(unmatched)` rather than to a
hostname the client merely claimed.

## Location matching

A destination's `locations` are matched by `RouteConfig::select_location`, the
first entry whose `path` matches; the table is sorted longest-path-first at
config load (`sort_by_key(|l| std::cmp::Reverse(l.path.len()))` in `src/main.rs`),
so first match is longest match.

Matching is a segment-boundary prefix (`prefix_matches`): the prefix matches the
path exactly, or the path starts with the prefix followed by `/`. The root
prefix `/` matches everything.

| configured `path` | matches | does not match |
| --- | --- | --- |
| `/` | every path | — |
| `/api` | `/api`, `/api/`, `/api/users` | `/api-v2`, `/apix` |
| `/api/users` | `/api/users`, `/api/users/1` | `/api/user` |

`path` defaults to `/`. At load, `normalize_path_prefix` requires a leading `/`
and strips one trailing `/` on anything but the root, so `/api/` and `/api` are
the same location; two locations that normalise to the same path are rejected
(`duplicate location path "..." in <owner>: each location path must be unique
within a host`), because the sort would otherwise make one of them silently
unreachable.

Matching sees the path component only. The query string is never part of it, and
there is no regex, no named location, no path rewriting and no query-string
routing of any kind: whatever the client sent is what the backend receives. A
path that matches no location answers `404`, passed through the domain's
`error_page` table (see [docs/static-files.md](static-files.md)) — which is also
what every path of a domain with no `locations` at all gets.

## What runs inside a location

Three things happen between matching a location and using it, in this order:

1. **The location's `limit_req`.** It can only be checked once the location is
   known, because the bucket key is the block it belongs to plus the location's
   configured prefix. A rejection is the configured status — `429` by default,
   or `503` — with `Retry-After: 1` and an empty body. The process-wide
   `limits` are checked earlier still, before routing even starts; see
   [docs/rate-limiting.md](rate-limiting.md).
2. **Access control**, via `AccessControl::evaluate`: `allow`/`deny`, then
   `basic_auth`, then `max_body_bytes`. See
   [docs/access-control.md](access-control.md).
3. **The action**: `return`, `root` (`crate::files::serve`) or `proxy_pass` /
   `upstreams`. The first two are answered locally and produce no access line;
   only the proxy path does.

Access control runs before `strip_forwarded_headers`, and that ordering is a
requirement rather than a convenience: `access::real_client_ip` resolves the
client by walking the client-supplied `X-Forwarded-For` chain right-to-left
through `trusted_proxies`, so the chain has to still be there when `allow`/`deny`
decides. Stripping first would make every trusted-proxy rule match the peer
instead of the real client.

## Forwarding

The proxy action picks a member of the location's group (`UpstreamGroup::select`
— weight, strategy, parked members, already-tried members; details in
[docs/upstreams.md](upstreams.md)), then rewrites the request URI to that
member: the scheme comes from the member's URL (`http://` or `https://`) and the
authority is taken verbatim from it, while the path and query are carried
across unchanged (`upstream_uri`). The member is selected before that rewrite,
which in turn has to precede the version adaptation below: that adaptor needs an
authority in the URI, and an h2 request carries none.

The `Host:` header is then overwritten with the request's own host, so the
backend sees the public domain name rather than the loopback address.

The request is normalised down to HTTP/1.1 with rama's
`adapt_request_version`, whatever the client negotiated. ALPN advertises `h2`
first by default, so an un-normalised h2 request would send the client connector
after an h2c prior-knowledge connection that a plain HTTP/1.1 backend cannot
speak; the adaptor also merges multiple `Cookie` headers and strips
connection-specific ones, so what leaves here is always a valid HTTP/1.1
request.

Before the forwarded headers are set, `strip_forwarded_headers` removes every
`X-Forwarded*` and `X-Real-IP` header the client sent — all of them, not just
the ones cauterp writes. Then:

| Header | Value |
| --- | --- |
| `X-Real-IP`, `X-Forwarded-For` | the connection's peer address, or the PROXY-protocol source when that listener mode is on |
| `X-Forwarded-Proto` | `https` |
| `X-Forwarded-Host` | the request's host, only when the domain sets `forward_host: true` |
| `X-Forwarded-Port` | `443`, only when the domain sets `forward_port: true` |

`forward_host` and `forward_port` are per-domain booleans, `false` by default.
The opt-in matters because the values were just stripped: a backend that does
not read them is better off without them, and one that does gets a value the
client cannot have spoofed.

So the client address a backend learns from these headers is the connection's
peer (or the PROXY-protocol source), never a chain the client supplied.
`trusted_proxies` changes which address `allow`/`deny` treats as the client; it
does not change what the backend is told. That asymmetry is deliberate: a proxy
that forwarded a client-claimed chain would hand the backend an address proven
by nobody.

On the way back, `strip_hop_by_hop_response_headers` removes `Connection`,
`Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`,
`Transfer-Encoding`, `Upgrade` and anything named in the backend's `Connection`
value, so a backend's own keepalive deadline cannot advertise itself as the
proxy's. `Trailer` is preserved, because rama's h1 encoder needs it to write the
trailer fields the chunked body carries. Upgrade responses are exempt — their
`Connection: upgrade` and `Upgrade` headers are the handshake.

## Upgrades and HTTP/2

`HttpUpgradeMatcher` routes a request to the tunnel instead of the ordinary
proxy path when either holds:

- h1: `Connection: upgrade` **and** a non-empty `Upgrade` token. The token is
  not restricted to `websocket` — `DERP` and `tailscale-control-protocol` are
  ordinary h1 upgrades and must tunnel the same way.
- h2: `CONNECT` with `:protocol: websocket` (RFC 8441), the only upgrade that
  form can express.

The handshake is forwarded by `UpgradeProxyResponder`, which calls
`serve_inner_with` directly and so keeps the same host checks, access control and
`X-Forwarded-*` handling as any other request — but through a non-pooled client,
because a `101` detaches the backend connection from the HTTP stack and the
shared pool would otherwise offer that dead connection to the next request. A
backend that answers `101` (h1) or `200 OK` (h2 extended-CONNECT) is accepted;
anything else is passed to the client as-is with no tunnel.

`UpgradeTunnel` then bridges the two upgraded streams with
`tokio::io::copy_bidirectional`. It is a raw byte tunnel — no frame parsing, no
subprotocol knowledge, no decompression — so every WebSocket extension and the
entire DERP/noise wire format pass through untouched. Being below the HTTP
layer, the tunnel is **not** subject to `body_idle_timeout`: a long-idle tunnel
is the normal case, and its lifetime belongs to the protocols at its ends.

An HTTP/2 client that receives a `444` has its whole connection closed, not the
one stream. There is no per-stream status to withhold, so the refusal is at the
connection level either way.

## The 444 close

A refused request gets zero HTTP bytes: no status line, no headers, no body.
That cannot be expressed as a response, because the HTTP server's service is
infallible and its output is a `Response`, and hyper flushes a buffered response
head before ending a connection. So `refuse` trips a connection-level write gate,
`SilentClose`, and `SilentCloseIo` — wrapped around the HTTP service *under* the
TLS acceptor, where the bytes are actually written — discards every write and
turns a flush into a transport shutdown. The client sees a TLS `close_notify`
where the transport can carry one, then EOF: `curl` reports exit 52 (empty
reply), not a 4xx.

This is the difference from every other refusal on this page. A `404`, `403`,
`429` or `502` is a real response the client can read, log and act on; a `444`
is indistinguishable from a server that hung up, which is the point — nothing
about the proxy, the host it was asked for or the reason reaches the wire. It
produces no access line either, only one WARN on the error log.

## Locally produced statuses

| Status | Produced by | When |
| --- | --- | --- |
| `401` | `access.rs` | `basic_auth` is configured and the header is missing or wrong; carries `WWW-Authenticate: Basic realm="<realm>"` |
| `403` | `access.rs` | the source address is denied by `allow`/`deny` |
| `413` | `access.rs` | a declared `Content-Length` exceeds `max_body_bytes` |
| `429` | `ratelimit.rs` | `limits.rate`, or a `limit_req` whose `status` is `429` (the default) |
| `503` | `ratelimit.rs` | `max_connections` or `connections_per_ip`, or a `limit_req` with `status: 503` |
| `404` | `src/proxy.rs`, `src/files.rs` | no location matched, or a `root` lookup missed |
| `502` | `src/proxy.rs` | a backend error, a transport failure with no attempt left, an upstream URI that will not parse, or an upstream TLS client that will not build |
| `504` | `src/proxy.rs` | no response headers within `--backend-timeout-secs` (30s default) |

The `429`/`503` rejections carry `Retry-After: 1` and an empty body, and a `503`
is the one that adds `Connection: close`. The `502` and `504` carry
`Connection: close` too, and an empty body — unless the domain's `error_page`
supplies one. A `return`, a static response, a `404` and a forwarded response
all get the location's `add_header` values applied, overwriting whatever the
backend sent; so does an access denial. A `limit_req` rejection is the one
answer that leaves a matched location without them.
