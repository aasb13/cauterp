# cauterp

An SNI-aware, **fail-closed** TLS-terminating reverse proxy built on the
[`rama`](https://ramaproxy.org/) framework, intended to eventually replace
nginx for a specific deployment.

The defining property: a bot that connects to our IP on port 443 — without
SNI, or with an SNI we don't serve — gets **no certificate and no domain
name** back, ever. By default there is no default/fallback certificate. (This
is the default, fail-closed security model; you can opt into a catch-all host
with a `default` section in `config.yaml` — see below.) It also computes and
logs JA3/JA4 TLS fingerprints for every connection, including the rejected
ones, so probing traffic is visible.

## What this first pass implements

### Security properties — DONE

| # | Property | Status | Where |
|---|----------|--------|-------|
| 1 | Listens on `0.0.0.0:443` (TLS) and `0.0.0.0:80` (HTTP→https redirect) | ✅ done | `src/main.rs` |
| 2 | TLS terminated with rama's rustls integration; per-domain certs from `certs/<domain>/{fullchain,privkey}.pem` | ✅ done | `src/tls.rs` (`CertStore::load`) |
| 3 | **Fail-closed SNI**: no SNI, or SNI with no matching cert on disk, ⇒ handshake aborts (no cert presented, no default). *Opt-in catch-all: a `default` config section instead serves a default cert + backend for unmatched SNI.* | ✅ done | `src/tls.rs` (`CertStore::get_config`) |
| 4 | Reverse-proxies decrypted HTTP to the per-domain location's backend from `config.yaml` | ✅ done | `src/proxy.rs` (`ProxyService`) |
| 6 | JA3 + JA4 computed and logged (`tracing`) for every TLS ClientHello — **including rejected ones** — with resolved domain + source IP | ✅ done | `src/fingerprint.rs`, wired in `src/main.rs` |

### Security properties — APPROXIMATED / TODO

| # | Property | Status | Detail |
|---|----------|--------|--------|
| 5 | Host/SNI mismatch (or unknown Host) ⇒ close with no body, no error page (nginx `return 444`) | ⚠️ approximated | We respond with HTTP status `444`, `Connection: close`, and an **empty body** (no error page, nothing identifying). This is an *HTTP-layer* approximation: nginx's 444 writes nothing at all — not even a status line — and tears the TCP connection down. A scanner hitting our 444 sees a `444` status line (a non-standard, uninformative code) followed by an empty body and a close, whereas nginx's sends literally zero bytes. To make it byte-identical to nginx you'd need to abort the transport stream mid-response from below the HTTP layer (rama's `HttpServer` builds and flushes a response before returning); this is left as a follow-up. See `close_444()` in `src/proxy.rs`. |

### Other notes / limitations (per the stated non-goals)

- **No HTTP/3 / QUIC.**
- **No rate limiting, metrics/Prometheus, caching.**
- **No hot-reload for CLI-arg settings** — listen addresses, log dir, certs
  dir, proxy-protocol mode, and log format are bound at startup and require a
  restart (`sudo systemctl restart cauterp`). Everything in config.yaml
  (domains, backends, routes, forward_* flags, cert paths) AND the
  certificates themselves CAN be hot-reloaded without downtime via SIGHUP
  (`sudo systemctl reload cauterp`); see "Hot-reload" below.
- **No admin API / dashboard.**
- **No load balancing** — each location's `proxy_pass` names exactly one
  backend address; there is no round-robin / least-connections selection.
- **HTTP streaming.** Response and request bodies are forwarded incrementally,
  not buffered: a chunked / SSE / large-download response is flushed to the
  client frame-by-frame as the backend produces it, and an upload is streamed
  to the backend the same way (no whole-body buffering in memory). The access
  log is streaming-aware as a result — see "Logs" below for how `bytes` and
  `duration_ms` are computed for streams.
- **Protocol upgrades (WebSocket, DERP, tailscale-control-protocol).** HTTP
  protocol upgrades are transparently tunneled to the backend, not terminated.
  Any genuine HTTP/1.1 upgrade — `Connection: upgrade` plus an `Upgrade:` token
  — is forwarded to the backend with the same Host/SNI enforcement and
  `X-Forwarded-*` spoofing protection as a normal request, and once the backend
  answers `101 Switching Protocols`, the two connections are bridged as a **raw
  byte tunnel** with `tokio::io::copy_bidirectional`. The HTTP/2
  extended-CONNECT with `:protocol: websocket` (RFC 8441) is recognized too, and
  its `200 OK` is handled. The token is not limited to `websocket`: this is what
  makes a self-hosted [headscale](https://headscale.net/) work behind cauterp,
  because Tailscale's control transport (`POST /ts2021` with `Upgrade:
  tailscale-control-protocol`) and DERP relay (`GET /derp` with `Upgrade: DERP`)
  are generic HTTP endpoints, not WebSocket-only ones. No frames are parsed by
  cauterp, so every subprotocol, extension (e.g. `permessage-deflate`), and the
  full wire format pass through untouched. The tunnel is symmetric and ends
  when either side closes. A backend that refuses the upgrade (non-101/200
  response) has its response passed through to the client and no tunnel is set
  up. The tunnel itself is below the HTTP layer and is not subject to
  `--body-idle-timeout-secs` (a long-lived idle tunnel is expected; the
  backend's own idle/close timeouts govern it).
- **Source IP.** The client IP used for `X-Real-IP` / `X-Forwarded-For` /
  the fingerprint and access logs is resolved per connection: it prefers the
  PROXY-protocol address (when enabled — see "PROXY protocol" below) and falls
  back to the TCP peer (`SocketInfo::peer_addr`). Without PROXY protocol and
  deployed directly (no LB), this is the real client IP.
- **Fingerprints.** Three TLS-layer fingerprints are computed from rama's parsed
  `ClientHello` at the peek stage and logged on the `tls clienthello fingerprint`
  line for **every** connection (including rejected handshakes): **JA3**, **JA4**,
  and **PeetPrint** (a TrackMe-inspired ClientHello fingerprint). If a ClientHello
  is truncated within the peek timeout (the peer opens a TLS-looking connection but
  never sends a complete hello), the fingerprint fields are logged as `n/a` and the
  connection is logged anyway.
- **Akamai HTTP/2 fingerprint.** A fourth fingerprint, the Akamai h2 fingerprint
  (client SETTINGS frame, WINDOW_UPDATE, PRIORITY frames, and pseudo-header
  order), is logged on a **separate** `h2 fingerprint` line — but only for
  accepted HTTP/2 requests, because HTTP/1.1 has no SETTINGS frame and rejected
  connections fail the handshake before any HTTP/2 data arrives. This is inherent
  to an h2 fingerprint, not a bug. At the default `RUST_LOG=info`, http/1.1 requests
  produce no h2-fingerprint output; at `cauterp=debug` a `not available` line is
  emitted for them.
- **Backend protocol.** A `proxy_pass: "http://..."` location speaks plain
  HTTP to the backend; `proxy_pass: "https://..."` speaks HTTP/1.1 over TLS
  (verification on, system roots, no mTLS, no SNI override). The `Host` header
  sent to the backend is the original public domain (preserved), not the
  backend address.
- **`X-Forwarded-*` headers.** On every proxied request we set (overwriting
  any client-supplied values of the same name):
  - `X-Real-IP` — the actual TCP peer address's IP, from `SocketInfo`
    (the same source used for fingerprint logging; rama's HTTP server
    propagates it onto the request extensions).
  - `X-Forwarded-For` — the same peer IP.
  - `X-Forwarded-Proto` — `https`, since we only ever proxy after TLS
    termination.
  - `Host` — the public domain (unchanged from before).
  We overwrite rather than append because we do not trust client-supplied values for
  these: an attacker could otherwise spoof their own IP or claim a different
  protocol. **Tradeoff:** `X-Forwarded-For` is single-hop — it carries
  only *our* peer's IP, not any pre-existing client chain the client may have
  sent. If cauterp ever sits behind another trusted proxy that already maintains a
  chain, continuing that chain (appending our peer IP to the existing value
  rather than replacing it) would be the right move, but that requires a
  notion of trusted upstreams we don't have yet, so for now we replace
  unconditionally.
- **`X-Forwarded-Host` / `X-Forwarded-Port` (opt-in, per domain).** Both are
  *stripped* on every proxied request (so a client cannot spoof them) and, by
  default, not re-added — minimal surface. A domain may opt in via
  `forward_host: true` (sends `X-Forwarded-Host` = the public domain) and/or
  `forward_port: true` (sends `X-Forwarded-Port` = `443`, the public TLS
  port). Enable only if your backend reads these headers. See
  [Configuration](#configuration).

## File layout

```
Cargo.toml          # rama (rustls + aws-lc + http-full), tokio, tracing(+subscriber), serde, serde_norway
config.yaml          # example: domains[].name -> domains[].locations[].proxy_pass
src/main.rs          # wiring: config load, cert load, :443 + :80 listeners, graceful shutdown
src/tls.rs           # SNI cert resolver + fail-closed handshake (DynamicConfigProvider)
src/fingerprint.rs   # JA3/JA4 extraction + per-connection logging
src/proxy.rs         # Host/SNI check + nginx-style location matching + request forwarding
README.md            # this file
```

## Configuration

`config.yaml` maps each domain (the TLS SNI hostname **and** the HTTP
`Host`) to one or more nginx-style `location` blocks. A domain with a single
location that proxies to a backend is the minimal case:

```yaml
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"

  - name: second.example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8081"
```

Each entry in `domains` may also specify explicit cert/key paths, overriding
the `certs/<domain>/` convention. This is useful when your certs already
live elsewhere (e.g. Certbot's `/etc/letsencrypt/live/<domain>/`) and you
don't want to symlink around that layout:

```yaml
domains:
  - name: littlest.strangled.net
    cert_path: /etc/letsencrypt/live/littlest.strangled.net/fullchain.pem
    key_path: /etc/letsencrypt/live/littlest.strangled.net/privkey.pem
    locations:
      - proxy_pass: "http://127.0.0.1:4000"

  - name: example.local
    # no cert_path/key_path -> falls back to certs/example.local/{fullchain,privkey}.pem
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
```

`cert_path` and `key_path` are independent; in practice you set both or
neither. If one resolves and the other doesn't, startup fails at cert-load
time with a clear per-domain error (see `CertStore::load` in `src/tls.rs`).

### Location blocks (nginx-style)

A `locations` entry matches a URL path prefix and either proxies
the request to a backend or answers it directly (nginx's `return`). Exactly
one action per location:

  - `proxy_pass: "http://127.0.0.1:8080"` (or `"https://host:port"` for a
    TLS backend) forwards the request. The URL **scheme** selects plain HTTP
    vs TLS, and the **port is part of the URL**. The request path and query
    are forwarded unchanged, and the original `Host` header (the public
    domain) is preserved.
  - `return: 404` answers the request directly with that HTTP status and an
    empty body — nginx's `return 404;`.
  - `return: { status: 301, location: "https://elsewhere/" }` answers with
    a redirect — nginx's `return 301 https://elsewhere/;`.

`path` defaults to `/` (matches everything) when omitted. Matching is a
**path-segment boundary** prefix match (longest wins): `/api` matches `/api`
and `/api/...` but **not** `/api-v2` (which falls through to the next longest
match, or 404 if none). The path is forwarded to the backend **unmodified**
— no rewrite, no regex, no query-string routing.

```yaml
domains:
  - name: littlest.strangled.net
    locations:
      - proxy_pass: "http://127.0.0.1:4000"   # path: / (default) -> matches everything
      - path: /api
        proxy_pass: "http://127.0.0.1:5000"
      - path: /admin
        return: 403
```

A trailing slash on a prefix is stripped at load time (`/api/` ≡ `/api`); the
root `/` matches every path. A prefix that does not start with `/` is a config
error (startup fails with a clear per-domain message). A domain with no
`locations` at all answers 404 for every path (like nginx with no
`location` block).

### `X-Forwarded-Host` / `X-Forwarded-Port` (opt-in, per domain)

By default both headers are stripped on every proxied request (clients cannot
spoof them) and **not** re-added. A domain may opt in:

```yaml
domains:
  - name: app.example.com
    forward_host: true   # send X-Forwarded-Host: app.example.com
    forward_port: true   # send X-Forwarded-Port: 443
    locations:
      - proxy_pass: "http://127.0.0.1:8080"
```

`X-Forwarded-Port` is set to `443` (the public TLS port we terminate), matching
the always-on `X-Forwarded-Proto: https`. Enable only if your backend actually
reads these headers.

A domain listed here but missing its cert files on disk is a startup error (the
process refuses to run, rather than silently failing closed at handshake time).

> **Note: automatic issuance (ACME/Let's Encrypt) is a future TODO.** This
> pass only makes it easier to *point at* manually-provisioned or
> externally-renewed certificates. There is no HTTP-01 challenge handling,
> renewal scheduling, or rate limiting here yet — if you reach for an ACME
> crate, that belongs in a separate, larger feature.

### Catch-all host (optional)

By default cauterp is **fail-closed**: a TLS ClientHello whose SNI is not
listed under `domains` (or that carries no SNI) is rejected at the
handshake with **no certificate presented** and no domain leaked back to the
scanner. This is the security model the proxy is designed around.

A `default` section **opts in** to a catch-all host instead: connections
whose SNI matches no configured domain (or that have no SNI) are terminated
with the default certificate and their HTTP requests are served by the
default location blocks, so the proxy serves *everything* that reaches it rather than
failing closed. The default host behaves like an entry in `domains` except that
it has no `name` (any unmatched hostname maps to it):

```yaml
default:
  locations:
    - proxy_pass: "http://127.0.0.1:9999"
  # cert_path: /etc/certs/default/fullchain.pem   # default: <certs_dir>/default/
  # key_path: /etc/certs/default/privkey.pem
  # locations:
  #   - path: /api
  #     proxy_pass: "http://127.0.0.1:5000"
```

- Its certificate files resolve to `<certs_dir>/default/{fullchain,privkey}.pem`
  unless `cert_path`/`key_path` are set; a missing/unreadable default cert is a
  startup (and reload) error, just like a domain cert.
- It supports the same location blocks (under `default.locations`, longest
  match wins, falls through to 404 if none match), `forward_host`/`forward_port`,
  and `https://` `proxy_pass` options as a domain.
- **The anti-smuggling invariant is unchanged**: when both the SNI and the
  HTTP `Host`/authority are present and they *disagree*, the request is still
  rejected (`444`) — the catch-all never silently routes a mismatched pair.
  A config with no `domains` but a `default` is valid (a pure catch-all).
- The default cert + backend are hot-reloaded on `SIGHUP` like everything else.

### Reserved service domain (optional)

A `service` section reserves a domain that the proxy answers **itself** —
built-in routes (a future dashboard, `/health`) that are forwarded to **no
backend**. Today every request to the reserved domain returns a small
hello-world page as a placeholder.

```yaml
service:
  name: service.local       # reserved hostname, served by the proxy
  reserve_default: false    # also reserve the no-domain default route
```

- `name` needs a certificate like any server, loaded from
  `<certs_dir>/<name>/{fullchain,privkey}.pem` (or explicit
  `cert_path`/`key_path`). It must **not** also be listed under `domains` —
  a domain is either proxied or reserved, never both (rejected at config load).
- `reserve_default: true` also reserves the **no-domain default route**: any
  request whose host matches no configured domain (the `default` catch-all, or
  fail-closed when there is no `default`) is answered by the service page
  instead of a backend. When true, a configured `default` backend is shadowed
  for the "no domain" path.
- The service domain participates in cert hot-reload + expiry monitoring like a
  normal domain, and its SNI is reported as `resolved` in the fingerprint log.
- The anti-smuggling invariant still applies: a mismatch between SNI and
  `Host` is rejected (`444`) even for the service domain.

### Upstream TLS (https:// backends)

A backend may be spoken to over TLS instead of plain HTTP. Use an `https://`
URL in a location's `proxy_pass`:

```yaml
domains:
  - name: app.example.com
    locations:
      - proxy_pass: "https://10.0.0.5:8443"
```

The scheme is the only knob: `https://` opens a TLS connection to the backend,
`http://` opens a plain-HTTP one. This is independent of the **frontend** TLS
termination, which always uses the per-domain cert under `certs/<domain>/`.

The backend is spoken to as **HTTP/1.1 over TLS** (the request is normalized to
HTTP/1.1 before forwarding, as for plain-HTTP backends). Verification is on
against the system root store (no custom CA, no mTLS, no SNI override). If you
need any of those knobs, the place to add them is `build_backend_client` in
`src/proxy.rs` — they are a future enhancement, not currently configurable.
Protocol upgrades (WebSocket, DERP, `tailscale-control-protocol`) to an
`https://` backend are tunneled the same way as for plain HTTP. HTTP/2 to the
backend (h2 over TLS) is a future enhancement.

## Certificate directory

```
certs/
  example.local/
    fullchain.pem
    privkey.pem
  second.example.local/
    fullchain.pem
    privkey.pem
```

## Generating self-signed certs for local testing

```sh
mkdir -p certs/example.local certs/second.example.local

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout certs/example.local/privkey.pem \
  -out    certs/example.local/fullchain.pem \
  -days 365 -subj "/CN=example.local" \
  -addext "subjectAltName=DNS:example.local"

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout certs/second.example.local/privkey.pem \
  -out    certs/second.example.local/fullchain.pem \
  -days 365 -subj "/CN=second.example.local" \
  -addext "subjectAltName=DNS:second.example.local"
```

## Running

Binding `:443` and `:80` needs root or the `CAP_NET_BIND_SERVICE`
capability. For local testing you can either grant the capability or use
non-privileged ports via env vars (defaults are the production ports):

```sh
# Option A: grant the capability to the release binary (once, after build)
cargo build --release
sudo setcap 'cap_net_bind_service=+ep' target/release/cauterp
./target/release/cauterp

# Option B: run as root
sudo ./target/release/cauterp

# Option C: non-privileged ports for local testing
CAUTERP_CONFIG=config.yaml \
CAUTERP_CERTS_DIR=certs \
CAUTERP_HTTPS_ADDR=127.0.0.1:8443 \
CAUTERP_HTTP_ADDR=127.0.0.1:8080 \
cargo run --release
```

Environment variables (all optional; a CLI flag overrides the env var, which
overrides the default):

| Variable | Default | Purpose |
|----------|---------|---------|
| `CAUTERP_CONFIG` | `/etc/cauterp/config.yaml` | path to the config file |
| `CAUTERP_CERTS_DIR` | `/etc/cauterp/certs` | directory containing `<domain>/` cert dirs |
| `CAUTERP_LOG_DIR` | `/var/log/cauterp` | directory for `access.log` / `error.log` |
| `CAUTERP_HTTPS_ADDR` | `0.0.0.0:443` | TLS listener bind address |
| `CAUTERP_HTTP_ADDR` | `0.0.0.0:80` | plain-HTTP redirect listener bind address |
| `RUST_LOG` | `info` | tracing filter (e.g. `warn`, `cauterp=debug`) |
| `LOG_FORMAT` | *(human-readable)* | set to `json` for structured JSON logs |
| `CAUTERP_SHUTDOWN_GRACE_SECS` | `5` | how long a restart/reload waits for in-flight requests; keep small — see "Restart window" |

## Running under systemd

For a production deployment, an installer script and a unit file are included
(`scripts/install-systemd.sh` and `cauterp.service`).

```sh
sudo ./scripts/install-systemd.sh
```

The installer (idempotent — safe to re-run after a rebuild):

- builds `target/release/cauterp` if it's not already built;
- creates a dedicated non-root system user `cauterp` (`/usr/sbin/nologin`, no
  home);
- installs the binary to `/usr/local/bin/cauterp`;
- creates `/etc/cauterp/` (config), `/etc/cauterp/certs/`, and
  `/var/log/cauterp/` (owned by `cauterp`);
- seeds `/etc/cauterp/config.yaml` from the repo example if none exists (it
  never overwrites an existing config);
- installs the unit to `/etc/systemd/system/cauterp.service` and runs
  `daemon-reload`.

It does **not** enable or start the service — do that after placing certs.

The unit runs as `User=cauterp` (not root) and binds 80/443 via
`AmbientCapabilities=CAP_NET_BIND_SERVICE` (granted at exec time, so there is
no `setcap` on the binary — rebuilds don't lose the capability and `systemctl`
ownership stays clean). Hardening: `NoNewPrivileges=true`,
`ProtectSystem=strict`, `ProtectHome=true`,
`ReadOnlyPaths=/etc/cauterp /usr/local/bin/cauterp`,
`ReadWritePaths=/var/log/cauterp`, and `RuntimeDirectory=cauterp` (which is
what makes `/run/cauterp/control.sock` bindable — `ProtectSystem=strict`
leaves `/run` read-only, so without this the daemon runs with no control
socket). `Restart=on-failure` with `RestartSec=5`.
`LimitNOFILE=65536` raises the FD ceiling (a proxy under load can exhaust the
default 1024, since each connection uses two FDs).

### Certificate permissions

The `cauterp` service user must be able to read the cert/key files.

- **Default layout** (`<certs_dir>/<domain>/{fullchain,privkey}.pem`):
  ```sh
  chown root:cauterp /etc/cauterp/certs/<domain>/*.pem
  chmod 0640 /etc/cauterp/certs/<domain>/*.pem
  ```
- **Certbot layout** (`cert_path`/`key_path` pointing at
  `/etc/letsencrypt/live/<domain>/`): the `live/` symlinks and `archive/`
  files are `root:root 0600` by default, so grant the `cauterp` user read
  access via an ACL (persists across renewals):
  ```sh
  setfacl -R -m u:cauterp:rX /etc/letsencrypt/live /etc/letsencrypt/archive
  ```

### Validating config before deploy

`cauterp --validate` loads the config and certificates and exits without
binding or serving. Exit 0 = config + certs are good; non-zero = the error
that would have crashed a real start. Use it in CI (or before `systemctl
restart`) to catch a bad config before it reaches the box:

```sh
cauterp --validate --config /etc/cauterp/config.yaml --certs-dir /etc/cauterp/certs
```

What `--validate` checks:
- config parses and normalizes (domain names, path prefixes)
- no duplicate domain names, no duplicate path-prefixes within a domain
- every domain's cert + key files exist and parse
- cert-expiry status is logged (INFO/WARN/ERROR — but does NOT fail `--validate`)

What it does **not** check: port availability (that's runtime state, not config
correctness) and it does **not** auto-create a missing config (unlike a normal
start, which writes a default config on a fresh system — validating a
just-written default would be meaningless).

### Status, logs, and reload

```sh
systemctl status cauterp          # is it running?
journalctl -u cauterp -f          # live follow
journalctl -u cauterp --since today
```

After **any** config.yaml change (adding/removing a domain, changing a
backend, adding a route) **or** a certificate renewal, **reload** the
service (zero downtime — in-flight connections keep their old config/cert,
new requests/handshakes get the new one):

```sh
sudo systemctl reload cauterp
```

This is the nginx-equivalent: `systemctl reload cauterp` re-reads the full
config.yaml + every cert+key from disk and atomically swaps the in-memory
routing table, domain set, and cert maps. A Certbot renewal hook should run
`systemctl reload cauterp`.

A **restart** is only needed for CLI-arg settings that are bound at startup
(listen addresses, log dir, certs dir, proxy-protocol mode, log format):

```sh
sudo systemctl restart cauterp
```

#### Restart window (`--shutdown-grace-secs`)

Unlike a reload, a restart *is* a brief interruption: the daemon stops
accepting, drains in-flight requests, then exits and the new process binds. So
the restart window equals **how long the drain takes**, capped by
`--shutdown-grace-secs` (default 5s).

Keep that value small. A response body being streamed to a client — a large
file or video download — holds its connection for the whole transfer, so a
single download in flight at restart time makes the drain wait out the entire
grace period, refusing new connections the whole time. Real traffic on this
box has shown `/video/*.mp4` responses lasting **67 seconds**, which against
the previous hardcoded 30s drained the full 30s on every restart. Downloads
cut off at the deadline are not lost: clients resume them with a range
request. Set `CAUTERP_SHUTDOWN_GRACE_SECS=0` to exit immediately.

With no long downloads in flight the drain finishes in milliseconds, so most
restarts are effectively instant. For anything routine (config, certs) prefer
`systemctl reload`, which is genuinely zero-downtime.

### Hot-reload

Sending SIGHUP to cauterp (or `systemctl reload cauterp`, which does the same
via `ExecReload`) re-reads config.yaml + every cert+key from disk and
atomically swaps the in-memory routing table, domain set, and cert maps.
New requests and TLS handshakes immediately see the updated config and
certs; in-flight connections keep their old snapshot — zero downtime.

```sh
sudo systemctl reload cauterp     # via systemd's ExecReload
# or directly:
sudo kill -HUP $(pidof cauterp)
```

On success, cauterp logs:

```
INFO cauterp: SIGHUP received; reloading config and certificates
INFO cauterp: config and certificates hot-reloaded successfully domains=2
```

followed by an immediate cert-expiry check of the newly loaded certs (same as
the startup check). The reload is **all-or-nothing**: if config parse OR any
cert load fails, NOTHING is swapped — cauterp logs an ERROR and keeps serving
the previous config and certs:

```
ERROR cauterp: config reload failed; continuing with previous config and certificates
ERROR cauterp: cert reload failed; continuing with previous config and certificates
```

**What SIGHUP reloads** (no restart needed): config.yaml contents (domain
list, per-domain locations/forward_* flags, cert_path/key_path) and
the certificate+key files on disk.

**What requires a restart**: CLI-arg settings — listen addresses
(`--https-addr`/`--http-addr`), log dir (`--log-dir`), certs dir
(`--certs-dir`), proxy-protocol mode (`--proxy-protocol`), log format
(`LOG_FORMAT`), and the shutdown grace (`--shutdown-grace-secs`).

### Certificate expiry monitoring

cauterp checks every domain's certificate expiry at **startup** and every **24h**
thereafter, logging the result:

- **INFO** `certificate is valid` — cert is healthy (>30 days to expiry).
  Logged once at startup; suppressed in periodic checks (to avoid noise).
- **WARN** `served certificate expires soon` — cert is within **30 days** of
  expiry. Renew it before it's too late.
- **ERROR** `served certificate is EXPIRED` — the *served* cert (the one loaded
  in memory, not necessarily the one on disk) has expired. Clients are
  rejecting it right now.
- **WARN** `certificate renewed on disk; reload or restart required` — the
  cert file on disk differs from the one loaded in memory (a renewal happened
  but cauterp wasn't reloaded). Run `sudo systemctl reload cauterp` to pick up
  the new cert without downtime.

The monitor checks the **served** cert's expiry (the one loaded in memory),
not the disk cert's — this is what catches the "operator renewed on disk but
forgot to reload" case: the disk cert is fresh but cauterp is still serving
the old one, and the WARN/ERROR will persist until a reload (or restart) picks
up the new cert.

Filter journalctl for cert-expiry lines:
```sh
journalctl -u cauterp -g "certificate"
# Just warnings and errors:
journalctl -u cauterp -g "EXPIRED|expires soon|reload or restart required"
```

## Running in Docker

A multi-stage `Dockerfile` and a `docker-compose.yml` are included for
container deployment. The image builds the release binary (LTO + stripped) on
`rust:1-bookworm` (the `aws-lc-rs` crypto provider vendors and compiles the
aws-lc C library, so the builder stage installs `cmake`/`perl`/`pkg-config`)
and runs on a minimal `debian:bookworm-slim` as a **non-root** `cauterp` user.

The daemon terminates TLS with its own loaded certs and forwards *plain* HTTP
to backends, so it needs no system CA bundle at runtime. It is PID 1 in the
container and handles signals directly: `docker stop` sends SIGTERM for a
graceful drain, and `docker compose kill -s SIGHUP` hot-reloads config + certs
with zero downtime (the nginx-equivalent of `systemctl reload cauterp`).

By default the container listens on **8443** (TLS) and **8080** (http→https
redirect) internally — unprivileged ports, so it runs without
`CAP_NET_BIND_SERVICE` — and the compose file maps the host's `443→8443` and
`80→8080`. Config and certs are mounted read-only from the host; logs go to a
named volume.

```sh
# 1. Generate certs (see "Generating self-signed certs for local testing" above)
#    into ./certs/<domain>/{fullchain,privkey}.pem, or mount your real certs.

# 2. Edit config.yaml so its `proxy_pass` URLs point at real services. The
#    committed config.yaml is an EXAMPLE with 127.0.0.1:8080/8081, which inside
#    a container points at the container itself — change them to
#    host.docker.internal:<port> (Docker Desktop) or another compose service.

# 3. Build and run:
docker compose up -d
docker compose logs -f

# Hot-reload config + certs (zero downtime):
docker compose kill -s SIGHUP

# Graceful stop (drains in-flight connections within stop_grace_period):
docker compose down
```

To bind `443`/`80` **directly inside** the container (host maps `443:443` /
`80:80`, and `X-Forwarded-Port` reflects the real public port), set
`CAUTERP_HTTPS_ADDR=0.0.0.0:443` / `CAUTERP_HTTP_ADDR=0.0.0.0:80` in the
compose `environment:` block and add `cap_add: [NET_BIND_SERVICE]` — see the
commented `x-bind-443` alternative in `docker-compose.yml`.

The same tunables documented in the env-var table above apply (set them in the
compose `environment:` block); a CLI flag passed via `command:` overrides the
env var, which overrides the default.
## PROXY protocol

When cauterp sits behind a TCP load balancer (AWS NLB, GCP TCP LB, Cloudflare
Spectrum, HAProxy, nginx stream, etc.), every connection's TCP peer is the LB,
not the client — so `X-Real-IP`, `X-Forwarded-For`, the fingerprint `source_ip`,
and the access log `remote_addr` would all show the LB's IP. PROXY protocol
fixes this: the LB prepends a header to the TCP stream carrying the real
client IP (+ port), which cauterp reads and uses instead.

Set `--proxy-protocol` (or `CAUTERP_PROXY_PROTOCOL`) to one of:

- **`off`** (default): no PROXY-protocol parsing. Client IP = TCP peer. Use
  this when cauterp is deployed directly (no LB) — today's behaviour.
- **`peek`**: auto-detect a PROXY header per connection. Works with OR without
  a load balancer: a connection with no PROXY header falls back to the TCP
  peer. Best for "available but not always behind an LB" (e.g. local dev and
  prod share one config). Supports both PROXY v1 and v2.
- **`enforce`**: require a PROXY header on every connection. Safest when
  always behind an LB: if the LB stops sending the header (misconfig,
  downgrade), the connection is rejected rather than silently falling back to
  the LB's IP. A connection with no header is dropped (the PROXY parser errors
  before the TLS handshake).

Applies to the **HTTPS listener only** (the :80 redirect listener does not
parse PROXY protocol). When enabled, the real client IP flows through to:
`X-Real-IP`, `X-Forwarded-For`, the TLS-fingerprint `source_ip`, the Akamai-h2
`source_ip`, and the access-log `remote_addr`.

The single-hop `X-Forwarded-For` (just the client IP, no chain) is unaffected —
cauterp still strips any client-supplied forwarding headers and writes its own
trusted value (now the PROXY-provided IP when present).

Under systemd, set this via the unit's `Environment=` (see `cauterp.service`):
```ini
Environment=CAUTERP_PROXY_PROTOCOL=peek   # or enforce
```

## Logs

cauterp writes three log streams:

- **`access.log.YYYY-MM-DD`** (in `log_dir`): one structured line per *proxied*
  request (requests that reached a backend, including 502s). Rejected requests
  (444) are not logged here. Fields: `remote_addr`, `method`, `path`, `domain`,
  `backend`, `status`, `bytes`, `duration_ms`, `referer`, `user_agent`. Clean
  format (no level/target prefix) for easy parsing.

  The line is written once the response body has *finished* streaming to the
  client (not when the headers arrive), so for a long-lived stream (SSE, a
  chunked download) it appears when the stream closes. `bytes` is the count of
  body bytes actually sent — tallied off the streamed DATA frames, so it is
  correct for `Transfer-Encoding: chunked` responses (which have no
  `Content-Length`); a 502/504 with an empty body logs `0`. `duration_ms` is the
  total request time (headers + body), matching nginx's `$request_time`, not
  time-to-first-byte. If a client disconnects mid-stream the line is still
  written, with the bytes sent before the disconnect.
- **`error.log.YYYY-MM-DD`** (in `log_dir`): warnings and errors only (WARN+),
  excluding access lines.
- **stderr / journald**: INFO+ from everything, *including* access lines (so
  access reaches journald under the default `RUST_LOG=info`). Carries
  level+target for filtering.

Old log files are gzipped in place by a background task (today's file stays
uncompressed).

### Log levels

- **WARN** — connection-level rejects: bad/missing SNI, unknown domain,
  Host/SNI mismatch. These are expected adversarial traffic, not faults.
- **ERROR** — cauterp itself is broken: backend unreachable, bad upstream
  URI, config-load failure, bind failure.

### Filtering journald

```sh
# Just the TLS fingerprint lines (per connection, including rejected handshakes):
journalctl -u cauterp -g "tls clienthello fingerprint"

# Just the Akamai HTTP/2 fingerprint lines (accepted h2 requests only):
journalctl -u cauterp -g "h2 fingerprint"

# Just the access-log lines (per proxied request):
journalctl -u cauterp -g "cauterp::access"

# Just warnings and errors:
journalctl -u cauterp -g "WARN|ERROR"
```

With `LOG_FORMAT=json`, the same filters become:
```sh
journalctl -u cauterp -g '"target":"cauterp::access"'
journalctl -u cauterp -g '"level":"(WARN|ERROR)"'
```

## Trying it out

In one terminal, run a tiny backend:

```sh
python3 -m http.server 8080
```

In another, run cauterp (Option C above), then:

```sh
# works: SNI == Host == configured domain
curl -k --resolve example.local:8443:127.0.0.1 https://example.local:8443/

# 444: Host differs from SNI
curl -k --resolve example.local:8443:127.0.0.1 https://example.local:8443/ \
     -H "Host: other.example.local"

# handshake fails (no usable cert): SNI not configured
curl -k --resolve nope.local:8443:127.0.0.1 https://nope.local:8443/

# handshake fails (no usable cert): no SNI at all
curl -k https://127.0.0.1:8443/

# :80 redirects to https
curl -v --resolve example.local:8080:127.0.0.1 http://example.local:8080/
```

In the cauterp logs you'll see one `tls clienthello fingerprint` line per TLS
connection (ja3/ja4 hash + raw string, source ip, sni, resolved domain)
— including the failed-handshake attempts above.


