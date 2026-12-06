# cauterp

[![CI](https://github.com/aasb13/cauterp/actions/workflows/ci.yml/badge.svg)](https://github.com/aasb13/cauterp/actions/workflows/ci.yml)

An SNI-aware, **fail-closed** TLS-terminating reverse proxy built on the
[`rama`](https://ramaproxy.org/) framework (Rust, edition 2024). It replaces
nginx on a public IP: it owns :443 and :80, picks a certificate from the SNI,
and forwards the decrypted request to a backend.

Its defining property is that it never invents an identity. A connection with
no SNI, or with an SNI that matches no configured domain, has its handshake
**aborted with no certificate presented and no domain leaked back** — there is
no fallback certificate unless you explicitly opt into one with a `default`
section. Every ClientHello is also fingerprinted (JA3, JA4, PeetPrint) and
logged, including the ones that are rejected, so scanning traffic is visible;
accepted HTTP/2 requests additionally get an Akamai h2 fingerprint line.

Where it deliberately differs from nginx:

- **Fail-closed TLS.** No catch-all cert by default, and an SNI/`Host`
  disagreement answers `444` even on the catch-all. This is the invariant the
  rest of the design is built around, not a configuration default.
- **Fingerprints and per-request facts are first-class.** JA3/JA4/PeetPrint,
  request ids, upstream timings, retries and the negotiated TLS version are on
  the access line without a log-format plugin.
- **Reload is all-or-nothing.** `SIGHUP` parses the whole config and loads
  every certificate; if any of it fails, nothing is swapped and the old config
  and certs keep serving.

It is not a drop-in nginx replacement yet: there is no HTTP/3, response
caching, response compression or ACME. The full list is under
[What it does not do](#what-it-does-not-do).

## Run it in five commands

```sh
# 1. a backend to proxy to (terminal 1)
python3 -m http.server 8080

# 2. build
cargo build --release

# 3. self-signed certs for the two example domains in config.yaml
for d in example.local second.example.local; do
  mkdir -p "certs/$d"
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -subj "/CN=$d" -addext "subjectAltName=DNS:$d" \
    -keyout "certs/$d/privkey.pem" -out "certs/$d/fullchain.pem"
done

# 4. run on unprivileged ports (terminal 2; :443/:80 need root or CAP_NET_BIND_SERVICE)
CAUTERP_CONFIG=config.yaml CAUTERP_CERTS_DIR=certs \
CAUTERP_HTTPS_ADDR=127.0.0.1:8443 CAUTERP_HTTP_ADDR=127.0.0.1:8080 \
./target/release/cauterp

# 5. request it (terminal 3)
curl -k --resolve example.local:8443:127.0.0.1 https://example.local:8443/
```

Step 5 prints the directory listing from the backend. Replacing the SNI with an
unconfigured name makes the handshake fail instead — that is the fail-closed
behaviour working, and the failure is logged with its fingerprint.

## What it does

| Area | What you get |
| --- | --- |
| TLS termination | Per-domain certificates chosen by SNI; TLS 1.2/1.3; per-domain minimum version, ALPN and optional client-certificate auth. Fail-closed: no default certificate unless a `default` section opts in. |
| Host routing | Exact names and `*.suffix` wildcards (one label); exact wins, then the longest wildcard suffix. nginx-style `locations` matching on segment-boundary prefixes, longest wins. |
| Actions | Forward to a backend (`proxy_pass`), forward across a balanced group (`upstreams`), answer directly (`return`: status, redirect, or body), or serve files from disk (`root`). |
| Upstreams | Weighted `round_robin`, `least_conn`, `ip_hash`; up to 5 transport-level retries for idempotent requests; passive health with exponential parking, or opt-in active `health_check` probes; upstream TLS with extra CAs, SNI override and mTLS. |
| Static files | `index`, SPA fallback, autoindex, `ETag`/`Last-Modified`/`304`, single-range `206`/`416`, and per-domain `error_page` files. |
| Access control | nginx `allow`/`deny` CIDRs, HTTP basic auth, per-location body cap, response headers, and `trusted_proxies` for real-client-IP resolution. |
| Admission control | Process-wide and per-IP concurrency caps, a global per-IP token bucket, and per-location `limit_req`. |
| Observability | `/metrics` (Prometheus text), `/health`, `/status` (JSON) on a reserved `service` domain the proxy answers itself. |
| Access log | `text`, `json` or Apache `combined`; request ids echoed to client and backend; upstream status, header time, total time and retry count. |
| Fingerprints | JA3, JA4 and PeetPrint for every ClientHello including rejected ones; Akamai h2 fingerprint for accepted HTTP/2 requests. |
| Transport | HTTP/1.1 and HTTP/2 frontend; streaming request and response bodies; WebSocket/DERP/generic HTTP upgrades tunneled as raw bytes. |
| Operations | All-or-nothing `SIGHUP` reload, `--validate` pre-deploy report, `--dump-config`, PROXY protocol (`off`/`peek`/`enforce`), certificate-expiry monitoring, systemd unit and Docker image. |

### What it does not do

- **HTTP/3 / QUIC.** No UDP listener and no `Alt-Svc: h3`; clients fall back to
  HTTP/2 over TCP.
- **Response caching.** Static files answer conditional requests, but nothing
  is cached between requests.
- **gzip or brotli compression.** Response bodies are forwarded as produced.
- **ACME / Let's Encrypt issuance.** Certificates are provisioned and renewed
  outside cauterp; a renewal hook should send `SIGHUP`.
- **An admin API or dashboard.** The control socket speaks a one-line
  request/reply protocol and answers `ping`, `help`, `version` and `ports`,
  plus `OK` for an empty command line (the liveness probe), and the binary is
  its own client (`cauterp listen close 80`). `listen close` and `listen open`
  release a listening port to another process and take it back; nothing else
  changes daemon state — no reload trigger, no stats, no drain.
- **Metrics anywhere except the reserved domain**, and no per-path or
  per-client labels — cardinality is bounded by the config.
- **Health checks beyond a plain HTTP `GET`.** `health_check` probes a path on
  each member and judges the status; it does not check a response body, speak
  gRPC/`TCP`-only checks, or take a per-member override.
- **`proxy_pass` path rewriting, regex locations, or named locations.** The
  request path is forwarded unchanged.

### Caveats worth knowing

- **`444` means what it means in nginx: the connection closes with no answer.**
  A request refused this way — an SNI/`Host` disagreement, an unknown host with
  no catch-all — gets zero HTTP bytes: no status line, no headers, no body. The
  transport is shut down, so a client sees a TLS `close_notify` (where the
  transport can carry one) and then EOF, exactly as if it had connected to a
  server that hung up. Nothing about the proxy, the host it was asked for or the
  reason for the refusal reaches the wire. An HTTP/2 connection is closed the
  same way; there the refusal ends the connection instead of a stream, because
  there is no per-stream status to withhold.
- **`X-Forwarded-For` is single-hop.** It carries the connection's peer
  address (or PROXY-protocol source), and any client-supplied chain is
  stripped. `trusted_proxies` changes only which address `allow`/`deny` treats
  as the client — it walks a trusted chain right-to-left to the first untrusted
  hop — but the header sent to the backend, and the address rate limits count,
  stay the connection peer.
- **`proxy_pass` takes an authority only.** `http://host:port` or
  `https://host:port`, no path, no query. The request's own path and query are
  forwarded unchanged.
- **The access log covers proxied requests.** `444`s are WARN lines on the
  error log; `return`, static-file and reserved-domain responses produce no
  access line.
- **Counters reset** on restart and, for rate limits, on every reload.

## Documentation

[docs/](docs/README.md) is the detail behind this page: one page per area,
written against the code, each stating the rules, defaults and error text of
that area. Start at the index if you are not sure which one you want.

- [docs/architecture.md](docs/architecture.md) — the listener stack, the module
  map, and the request path end to end.
- [docs/routing.md](docs/routing.md) — SNI versus authority, destination
  precedence, location matching, forwarding and the `444`.
- [docs/operations.md](docs/operations.md) — flags and environment, signals,
  the control socket, log files and a troubleshooting table.
- [docs/deployment.md](docs/deployment.md) — the systemd installer and its unit,
  Docker and compose, certificates, upgrades and the verification gates.
- [docs/fingerprints.md](docs/fingerprints.md) — what JA3, JA4, PeetPrint and
  the Akamai h2 fingerprint are made of and what they are worth.

## Configuration

The config is YAML with an nginx-shaped `locations` schema. `config.yaml` in
this repository is a runnable annotated example; the sections below are the
reference. The schema is closed: an unknown key is a startup error that names
the field, its line and accepted alternatives. See
[docs/config.md](docs/config.md) for validation rules, `--dump-config` and
reload diagnostics.

```yaml
trusted_proxies: ["127.0.0.1/32"]        # optional
limits: { max_connections: 5000, connections_per_ip: 200 }
domains:
  - name: app.example.com
    cert_path: /etc/letsencrypt/live/app/fullchain.pem
    key_path: /etc/letsencrypt/live/app/privkey.pem
    forward_host: true
    forward_port: true
    error_page: { "404": /srv/www/404.html }
    tls: { min_version: "1.2", alpn: ["h2", "http/1.1"], client_auth: none }
    locations:
      - path: /api
        proxy_pass: "http://127.0.0.1:5000"
      - path: /v2
        upstreams:                        # or `proxy_pass` for a single backend
          - proxy_pass: "http://10.0.0.1:8080"
          - proxy_pass: "http://10.0.0.2:8080"
        health_check: { path: /healthz, interval: 5, timeout: 2, unhealthy_after: 3 }
      - path: /
        root: /srv/www/site
default:                                  # optional catch-all host
  locations: [ { proxy_pass: "http://127.0.0.1:9999" } ]
service:                                  # optional reserved domain
  name: status.example.com
  metrics: true
```

### Hosts and the top level

| Key | Default | Meaning |
| --- | --- | --- |
| `domains` | `[]` | List of served hosts. A domain with no `locations` answers `404` for every path. |
| `domains[].name` | required | The SNI and HTTP `Host` this entry serves. Exact (`app.example.com`) or a wildcard `*.example.com`; `*` matches exactly one label. |
| `domains[].cert_path`, `key_path` | `<certs_dir>/<name>/{fullchain,privkey}.pem` | Explicit certificate and key paths. Set both or neither. |
| `domains[].forward_host`, `forward_port` | `false` | Send `X-Forwarded-Host` (the public name) and/or `X-Forwarded-Port: 443`. Both headers are stripped when false. |
| `domains[].error_page` | `{}` | Status string → absolute file path. Covers local `404`s and upstream `500`/`502`/`503`/`504`; a backend's own `4xx` is never replaced. |
| `default` | absent | Opt-in catch-all host for unmatched or missing SNI. Takes `locations`, `cert_path`, `key_path`, `forward_host`, `forward_port` and `error_page`; the cert defaults to `<certs_dir>/default/`. Its `error_page` table is accepted but not applied today — set it on the `domains` entry. |
| `service` | absent | Reserved host the proxy answers itself. Takes `name`, `reserve_default`, `cert_path`, `key_path`; see [Observability](#observability). |

Names are lowercased and stripped of one trailing dot at load time; duplicates
after normalisation are rejected. Among wildcard patterns the longest suffix
wins, and an exact name always beats a pattern. `default.forward_host` sends the
*requested* name, since the catch-all has none of its own.

`reserve_default: true` also reserves the no-domain route: requests whose
`Host` matches no configured domain are answered by the service handlers instead
of the catch-all. A handshake with no SNI at all still needs a `default`
certificate before any HTTP request exists to route.

### Routing and actions

| Location key | Default | Meaning |
| --- | --- | --- |
| `path` | `/` | Segment-boundary prefix. `/api` matches `/api` and `/api/...`, not `/api-v2`; the longest match wins. Trailing `/` is stripped; non-`/`-prefixed paths are errors. |
| `proxy_pass` | — | One backend, `http://host:port` or `https://host:port`. The scheme selects plain HTTP or TLS; without a port the scheme's default applies. |
| `upstreams` | — | Alternative to `proxy_pass`: a list of members with `proxy_pass` and optional `weight`. |
| `return` | — | Answer directly: `404`, `{ status: 301, location: "https://..." }`, or `{ status: 200, body: "ok\n", content_type: "text/plain" }`. A body requires a 2xx–5xx status; `content_type` defaults to `text/plain; charset=utf-8`. |
| `root` | — | Serve files from this absolute directory (see [Static files](#static-files)). |

Exactly one action per location. Request paths are **not rewritten**: the path
and query a client sends are what the backend receives, and the original
`Host` header is preserved. A path matching no location answers `404`.

### Upstreams and balancing

| Key | Default | Meaning |
| --- | --- | --- |
| `upstreams[].proxy_pass` | required | Member address, same rules as `proxy_pass`. |
| `upstreams[].weight` | `1` | Share of the round-robin cycle. |
| `strategy` | `round_robin` | `round_robin`, `least_conn`, or `ip_hash` (FNV-1a over client IP and domain; one client sticks to one member). |
| `retries` | `0` | Extra attempts (0–5) on a different member, only for transport failures of idempotent requests whose body is complete. `POST` is never replayed. |
| `upstream_tls.verify` | `true` | Verify the `https://` member's chain and name. `false` is for lab backends and cannot be combined with `trusted_ca`. |
| `upstream_tls.trusted_ca` | — | Extra trust anchors, additive to the system roots. |
| `upstream_tls.server_name` | — | SNI/certificate name when it differs from the URL host. |
| `upstream_tls.client_cert`, `client_key` | — | Client certificate and key for mTLS; set together. |
| `health_check` | — | Probe the members yourself instead of waiting for requests to fail. Only valid beside `upstreams`: a single `proxy_pass` has no group to choose between. |
| `health_check.path` | `/` | Absolute path requested on each member. No query. |
| `health_check.interval` | `5` | Seconds between probe rounds, and the length of a park a failed probe writes. |
| `health_check.timeout` | `2` | Seconds one probe may take before it counts as a failure. |
| `health_check.unhealthy_after` | `3` | Consecutive failed probes before a member is parked. |

A stale pooled connection closed by an idle backend is replayed once on a fresh
connection regardless of `retries`. Three consecutive transport failures park a
member for 1s, doubling to 30s; a success resets it. All members parked still
means one is tried.

`health_check` replaces that guessing with one `GET` per member per `interval`,
sent to the member's own address through the group's client (so `https://`
members are probed with the group's `upstream_tls` settings). A probe passes on
2xx and 3xx; a transport error, a deadline, or any 4xx/5xx fails it, because a
404 at a health path is a misconfiguration rather than health. Failures count
toward the same per-member streak a real request does, and a pass clears it the
same way a successful request does, so the two never disagree. A probe-driven
park lasts one interval instead of the passive cooldown, so a dead member is
skipped between rounds and a recovered one returns at the next. The full
selection, retry and health rules are in [docs/upstreams.md](docs/upstreams.md).

### TLS

Certificate files are resolved per domain as above; every cert and key is read
and checked at startup, on `--validate`, and on every reload. The private key
must match the certificate, and the leaf's `subjectAltName` must cover the
configured name (a wildcard SAN can cover several exact rules).

| `tls` key | Default | Meaning |
| --- | --- | --- |
| `min_version` | `"1.2"` | `"1.2"` or `"1.3"`. |
| `alpn` | `["h2", "http/1.1"]` | Non-empty, no repeats; only `h2` and `http/1.1` are accepted. |
| `client_auth` | `none` | `none`, `request` (verify if presented, accept absence), or `require` (abort the handshake without a valid certificate). |
| `client_ca` | — | PEM roots for client certificates. Required exactly when `client_auth` is not `none`. |

The reserved `service` domain and the `default` catch-all have no `tls` block and
always use the process default. Fail-closed SNI resolution, wildcard
precedence and mTLS details are in [docs/tls.md](docs/tls.md).

### Access control

| Key | Default | Meaning |
| --- | --- | --- |
| `trusted_proxies` (top level) | `[]` | CIDRs whose `X-Forwarded-For` chain is believed. Without it the header is ignored and the peer is the client. |
| `allow` / `deny` | `[]` | CIDRs or `all`. Every `allow` entry is consulted before every `deny` entry; the first match wins and no match allows. `allow: [lan]` + `deny: ["all"]` is an allowlist. |
| `basic_auth.realm` | required | Realm for the `WWW-Authenticate` challenge. |
| `basic_auth.users_file` | required | `user:secret` lines; `secret` is a 64-digit hex SHA-256, or `{plain}password` for testing only. Blank lines and `#` comments are ignored. |
| `max_body_bytes` | unset | Per-location request-body cap; larger declared bodies get `413`, chunked uploads abort at the cap, `0` rejects any declared body. The CLI-level body limit remains an outer bound. |
| `add_header` | `{}` | Response headers inserted on every response from the location, overwriting backend values. `Connection`, `Content-Length` and `Transfer-Encoding` are rejected. |

Checks run in order: `allow`/`deny`, then `basic_auth`, then `max_body_bytes`.
Rejections are `403`, `401` (with the challenge) or `413`, with an empty body and
one WARN line. Users files are re-read on reload. See
[docs/access-control.md](docs/access-control.md).

### Rate limiting and connection limits

| Key | Default | Meaning |
| --- | --- | --- |
| `limits.max_connections` | unset | Concurrent in-flight requests, process-wide. |
| `limits.connections_per_ip` | unset | Concurrent in-flight requests per client IP. |
| `limits.rate.rps`, `burst` | unset | Global token bucket per client IP, applied before routing. |
| `limit_req.rps`, `burst` | unset | Per-location token bucket, applied after the location matches. |
| `limit_req.key` | `ip` | `ip` (per client), `domain` (per requested host), or `location` (one bucket for everyone). |
| `limit_req.status` | `429` | `429` or `503`; both send `Retry-After: 1`. |

Concurrency caps are non-blocking: an over-limit request is rejected
immediately with `503`, not queued. Limits count requests, not TCP connections,
and are keyed on the connection's client address (the TCP peer, or the
PROXY-protocol source when that mode is on). Buckets live in bounded shards that
evict least-recently-used entries. A reload rebuilds every limiter from zero.
See [docs/rate-limiting.md](docs/rate-limiting.md).

### Static files

`root` serves a directory from disk. `index`, `spa` and `autoindex` are only
valid with `root`.

| Key | Default | Meaning |
| --- | --- | --- |
| `root` | — | Absolute directory. Paths are percent-decoded once; any `..` segment is a `404`, and the resolved file must stay inside the canonicalised root. |
| `index` | `["index.html"]` | File names tried in order for a directory; plain file names only, non-empty list. |
| `spa` | `false` | Serve the first index file with `200` for unmatched paths (history-API fallback). Traversal rejections never fall back. |
| `autoindex` | `false` | Render an HTML listing when a directory has no index. |

Static responses carry `Content-Type` from the extension, `ETag` and
`Last-Modified`, answer `304` for `If-None-Match`/`If-Modified-Since`, `206` for
a single `Range`, and `405` for methods other than `GET`/`HEAD`. A directory URL
without its trailing slash redirects `301`. See
[docs/static-files.md](docs/static-files.md).

### Observability

The `service` section reserves a domain the proxy serves itself — never a
backend:

| Key | Default | Meaning |
| --- | --- | --- |
| `name` | required | The reserved hostname the handlers are served on; needs a certificate like any domain and must not also appear under `domains`. |
| `reserve_default` | `false` | Also answer no-domain requests with the service handlers; a `name` is still required. |
| `metrics` | `true` | Serve `/metrics` and `/status`. `/health` is always served. |
| `metrics_path` | `/metrics` | Scrape path; must start with `/`, may not be `/` or `/status`. |
| `health_path` | `/health` | Liveness path; same restrictions and must differ from `metrics_path`. |

Endpoints on the reserved domain: `/health` → `200 ok`, `/metrics` → Prometheus
text, `/status` → JSON (`version`, `uptime_seconds`, `started_at`,
`requests_total`, `errors_total`, per-domain counts), `/` → a hello page,
anything else → `404`, and a non-`GET` on a configured endpoint → `405`.

Metrics: `cauterp_build_info`, `cauterp_uptime_seconds`,
`cauterp_active_requests`, `cauterp_requests_total{domain,method,status}`,
`cauterp_responses_total{domain,class}`, `cauterp_response_bytes_total{domain}`,
`cauterp_request_duration_seconds{domain}` (histogram, time to response
headers), `cauterp_upstream_errors_total{domain,kind}` (`connect`, `timeout`,
`stale_retry`, `status_5xx`), `cauterp_rejected_total{reason}` (`sni_host_mismatch`,
`unknown_domain`, `no_sni`; the `rate_limit`, `denied` and `auth` series are
exported at zero until those rejections are wired to the registry), and
`cauterp_config_reloads_total{result}`. No path or raw host is ever a label.
See [docs/observability.md](docs/observability.md).

### Logging

Two files in `--log-dir`: `access.log.YYYY-MM-DD` (one line per proxied request,
written when the body finishes) and `error.log.YYYY-MM-DD` (WARN and above).
Both are gzipped after the day rolls over; archives older than
`--log-retain-days` are deleted. Access lines also go to journald under target
`cauterp::access`.

`--log-format text|json|combined` selects `key=value`, one JSON object, or an
Apache combined line with three trailing fields (`request_ms`, `upstream_ms`,
`request_id`). Every line carries the request id: an incoming `X-Request-ID`
that is 8–64 characters of `[A-Za-z0-9._-]` is kept, otherwise a new one is
minted; the id is echoed to the client and sent to the backend. Upstream
status, header time, total time, retry count, TLS version and JA3/JA4 are on
the line. See [docs/access-log.md](docs/access-log.md).

### CLI and environment

Every flag has an environment variable; the flag wins, then the environment,
then the default.

| Flag | Environment | Default |
| --- | --- | --- |
| `--config`, `-c` | `CAUTERP_CONFIG` | `/etc/cauterp/config.yaml` |
| `--log-dir`, `-l` | `CAUTERP_LOG_DIR` | `/var/log/cauterp` |
| `--log-format` | `LOG_FORMAT` | `text` (`text`, `json`, `combined`) |
| `--log-retain-days` | `CAUTERP_LOG_RETAIN_DAYS` | `14` (`0` keeps archives forever) |
| `--certs-dir` | `CAUTERP_CERTS_DIR` | `/etc/cauterp/certs` |
| `--https-addr` | `CAUTERP_HTTPS_ADDR` | `0.0.0.0:443` |
| `--http-addr` | `CAUTERP_HTTP_ADDR` | `0.0.0.0:80` |
| `--control-socket` | `CAUTERP_CONTROL_SOCKET` | `/run/cauterp/control.sock` (empty disables) |
| `--proxy-protocol` | `CAUTERP_PROXY_PROTOCOL` | `off` (`off`, `peek`, `enforce`) |
| `--backend-timeout-secs` | `CAUTERP_BACKEND_TIMEOUT_SECS` | `30` (whole retry sequence) |
| `--max-request-body-bytes` | `CAUTERP_MAX_REQUEST_BODY_BYTES` | `10485760` |
| `--body-idle-timeout-secs` | `CAUTERP_BODY_IDLE_TIMEOUT_SECS` | `60` (`0` disables) |
| `--shutdown-grace-secs` | `CAUTERP_SHUTDOWN_GRACE_SECS` | `5` (keep small) |
| `--validate` | — | off |
| `--dump-config` | — | off |
| `<COMMAND>` | — | none (starts the daemon) |
| `RUST_LOG` | — | `info` |

`cauterp <COMMAND>` is the control-socket client: the words are joined into one
line and sent to `--control-socket`, and the reply is printed. `cauterp ports`
lists every listener with its state, `cauterp listen close 80` frees :80 for
another process and `cauterp listen open 80` takes it back — with no config
file, certificate or log directory needed. Exit status is 0 for `OK` and 1 for
`ERR`.

`--validate` loads the config and every certificate without binding, prints a
report (config path, domain and location counts, each domain's cert path and
expiry, resolved actions) and exits non-zero on any problem. `--dump-config`
prints the normalised effective config as re-parseable YAML. Neither creates a
missing config file. If no config exists at a normal start, one is written from
the built-in default and then loaded.

CLI settings — listen addresses, log dir, certs dir, control socket,
PROXY-protocol mode, log format, log retention, timeouts and shutdown grace —
are bound at startup and are **not** reloadable. Everything in `config.yaml`,
plus the certificates and users files, is.

## Certificates

```
certs/
  example.local/
    fullchain.pem
    privkey.pem
```

Generate a self-signed pair for local testing:

```sh
mkdir -p certs/example.local
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -subj "/CN=example.local" -addext "subjectAltName=DNS:example.local" \
  -keyout certs/example.local/privkey.pem -out certs/example.local/fullchain.pem
```

`cauterp` checks every certificate at startup and every 24 hours thereafter.
It logs INFO for a healthy cert, WARN within 30 days of expiry, ERROR when the
*served* cert has expired, and WARN when the file on disk differs from the cert
in memory (a renewal happened but nobody reloaded). Filter with
`journalctl -u cauterp -g certificate`.

## Hot reload

```sh
sudo systemctl reload cauterp     # ExecReload sends SIGHUP
sudo kill -HUP "$(pidof cauterp)"
```

The reload re-reads `config.yaml`, every certificate and key, and the basic-auth
users files, then atomically swaps routing, TLS policies and limits. A parse or
certificate failure swaps **nothing**; the old snapshot keeps serving, the
failure names its stage (`config parse`, `routing build`, `cert load`) and path,
and `cauterp_config_reloads_total{result="failed"}` increments.

A restart is only needed for CLI settings. It costs a connection refusal for the
length of the drain (`--shutdown-grace-secs`, default 5s); a long download in
flight holds a connection to the deadline, so keep the grace small. A reload
costs no interruption but resets rate-limit counters and balancing state.

## PROXY protocol

When a TCP load balancer sits in front, the peer address is the balancer. Set
`--proxy-protocol`:

- `off` (default): no parsing; the TCP peer is the client.
- `peek`: parse a PROXY v1/v2 header when present, fall back to the peer when
  not. Works with or without an LB.
- `enforce`: require a header on every connection; a connection without one is
  dropped before the TLS handshake.

Applies to the HTTPS listener only. The resolved address is what `X-Real-IP`,
`X-Forwarded-For`, the access log and the fingerprints use.

## Deployment

**systemd.** `sudo ./scripts/install-systemd.sh` builds the release binary from
the checkout it lives in (`cargo build --release --locked`), installs it, creates
the `cauterp` user, seeds `/etc/cauterp/`, and installs the unit. It does not
enable or start the service unless you pass `--start`; `--enable` only enables it
at boot. The candidate binary is validated *before* it replaces the installed
one: `--dump-config` against the installed config, plus the full `--validate`
**as the cauterp user** when the certs directory has domains, which is the only
way to catch the usual deployment mistake of a certificate that user cannot read.
A config or certificate that fails therefore leaves the installed binary and unit
untouched. The swap itself is an atomic rename, so re-running the installer works
while the service is up — the running process keeps the old binary until it is
restarted — and with `--start` a service that is not active within 15s is rolled
back to the previous binary, with the unit's last journal lines printed.
`--dry-run` prints every action and its paths without changing anything or
needing root; `--no-build` installs an existing binary, `--no-validate` skips the
preflight, and `--uninstall [--purge]` removes the service again.

For local or staging certificates, `./scripts/gen-certs.sh app.local` writes
`certs/app.local/{fullchain,privkey}.pem` in the layout the daemon loads (see
[Certificates](#certificates)).

Non-default paths (`CAUTERP_BIN_DST`, `CAUTERP_CONFIG_DIR`, `CAUTERP_CERTS_DIR`,
`CAUTERP_LOG_DIR`) are written into a `cauterp.service.d` drop-in, so the unit
actually reads them; the shipped `cauterp.service` is never edited.

The unit runs unprivileged with `AmbientCapabilities=CAP_NET_BIND_SERVICE`,
`ProtectSystem=strict`, a `RuntimeDirectory` for the control socket, and
`LimitNOFILE=65536`. The service user needs read access to the cert and key
files; for Certbot's `live/` and `archive/` directories use an ACL:
`setfacl -R -m u:cauterp:rX /etc/letsencrypt/live /etc/letsencrypt/archive`.

**Docker.** `./scripts/install-docker.sh` builds the image, validates
`./config.yaml` and `./certs` inside it with the same read-only mounts the
service gets, and starts the container; `--down` stops and removes it, `--logs`
follows the log. It needs a non-empty `./certs`, which `gen-certs.sh` fills. The
multi-stage `Dockerfile` builds a release binary and runs it as a non-root user
on `debian:bookworm-slim`. Inside the container it listens on 8443/8080;
`docker-compose.yml` maps 443→8443 and 80→8080 and mounts config and certs
read-only. `docker compose kill -s SIGHUP` reloads. Point `proxy_pass` at
`host.docker.internal:<port>` (or another compose service), not `127.0.0.1`,
which inside the container is the container itself.

## Development

Modules:

| File | Responsibility |
| --- | --- |
| `src/main.rs` | Config structs, parse/validate/normalise, CLI, listeners, graceful shutdown, SIGHUP reload, cert-expiry monitor, `DEFAULT_CONFIG`. |
| `src/tls.rs` | Cert loading and validation, SNI resolution, per-domain TLS policy, fail-closed handshake. |
| `src/proxy.rs` | Host/SNI enforcement, location matching, request forwarding, `return`, 444/502/504, X-Forwarded handling, upgrades. |
| `src/upstream.rs` | Upstream groups, balancing, retries, passive health, the optional `health_check` probe loop, upstream TLS. |
| `src/access.rs` | Real client IP, `allow`/`deny`, basic auth, body cap, response headers. |
| `src/ratelimit.rs` | Concurrency caps and token buckets (`limits`, `limit_req`). |
| `src/files.rs` | `root` locations, conditional and range requests, `error_page` files. |
| `src/metrics.rs` | Metric registry, Prometheus exposition, `/status`. |
| `src/control.rs` | Unix control socket: one-line request/reply framing, `ping`/`help`/`version`/`ports`, `listen close`/`listen open`. |
| `src/ports.rs` | Listener supervisors: release a bound port and bind it again without a restart. |
| `src/fingerprint.rs` | JA3/JA4/PeetPrint extraction and per-connection logging. |
| `src/logging.rs` | Access/error logs, formats, rotation, gzip archival and retention. |

The schema is reflected in four places and must change together: the config
structs (in `src/main.rs` and the feature modules), `DEFAULT_CONFIG` in
`src/main.rs`, the committed `config.yaml`, and this README.

The `Makefile` is the single entry point; everything passes `--locked`, so a
build never rewrites `Cargo.lock`.

| Target | What it does |
| --- | --- |
| `make check` | `cargo fmt --check`, clippy with warnings denied, unit tests, and the `--dump-config` round trip. This is exactly what CI's `check` job runs. |
| `make release` | The release profile (LTO, one codegen unit, stripped) — the artifact the installer and the image ship. |
| `make smoke` | Builds the release binary and runs `scripts/smoke-test.sh`: real TLS, real backends, a real SIGHUP reload. |
| `make validate` | The pre-deploy gate: `cargo run --release -- --validate --config config.yaml --certs-dir certs`. Needs generated certificates. |
| `make install` | Runs `scripts/install-systemd.sh` (needs root). |
| `make docker` | Builds the container image. |

CI (`.github/workflows/ci.yml`) runs `make check` on every push and pull
request, and `make smoke` as a second job, so the release profile is compiled
and the end-to-end path is exercised before a merge. In a shared development
checkout, build in the main checkout rather than a worktree: cargo keys its
artifact cache by package path, and a second `target/` is both large and a way
to measure the wrong tree.

## Trying the security properties

Against the running example above:

```sh
# works: SNI == Host == configured domain
curl -k --resolve example.local:8443:127.0.0.1 https://example.local:8443/

# 444: Host differs from SNI — the connection closes with no response at all,
# so curl reports exit 52 (empty reply) rather than a status
curl -k --resolve example.local:8443:127.0.0.1 https://example.local:8443/ \
     -H "Host: other.example.local"

# handshake fails (no cert): SNI not configured
curl -k --resolve nope.local:8443:127.0.0.1 https://nope.local:8443/

# handshake fails (no cert): no SNI at all
curl -k https://127.0.0.1:8443/

# :80 answers 301 to https
curl -v --resolve example.local:8080:127.0.0.1 http://example.local:8080/
```

Each TLS connection produces one `tls clienthello fingerprint` line with
source IP, SNI, resolved domain, JA3/JA4 and PeetPrint — including the failed
handshakes.

Contributions are welcome; [CONTRIBUTING.md](CONTRIBUTING.md) covers the toolchain,
the checks a change has to pass, and the invariants it must not break.
