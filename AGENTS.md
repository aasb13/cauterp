# AGENTS.md

Guide for agents working in the **cauterp** repository — an SNI-aware,
fail-closed TLS-terminating reverse proxy built on the
[`rama`](https://ramaproxy.org/) framework (Rust, edition 2024).

## Config schema (nginx-style `locations`)

The config schema was rewritten in commit `1b6f981` ("Remove deepseek slop")
from a `backend`/`[[domains.routes]]`/`[domains.backend_tls]` schema to an
**nginx-style `locations` schema**; the file format is YAML (`config.yaml`,
parsed with `serde_norway`). The README, `config.yaml`, and
`DEFAULT_CONFIG` constant now all reflect the current schema. If you change the
schema, update **all four**: the `DomainConfig`/`DefaultConfig`/`ServiceConfig`
structs in `src/main.rs`, the `DEFAULT_CONFIG` constant, the committed
`config.yaml`, **and** the README.

```yaml
domains:
  - name: example.local
    locations:
      - proxy_pass: "http://127.0.0.1:8080"   # or "https://host:port" for TLS
        # path defaults to "/" when omitted
      # OR a direct answer:
      #   return: 404                                    # bare status, empty body
      #   return: { status: 301, location: "https://elsewhere/" }   # redirect

  - name: app.example.com
    forward_host: true                        # opt-in X-Forwarded-Host
    forward_port: true                        # opt-in X-Forwarded-Port (=443)
    locations:
      - path: /api                            # segment-boundary prefix match
        proxy_pass: "https://10.0.0.5:8443"
      - path: /admin
        return: 403

default:                                      # optional catch-all host
  locations:
    - proxy_pass: "http://127.0.0.1:9999"

service:                                      # optional reserved domain (proxy answers itself)
  name: service.local
  reserve_default: false
```

Key points about the current schema:

- **No `backend` field.** A domain with no `locations` is valid but
  answers `404` for every path (like nginx with no `location` block).
- **No `routes` / `path_prefix`.** Use an entry under `locations` with
  `path` (defaults to `/`).
- **No upstream-TLS sub-table.** Upstream TLS is selected purely by
  the `proxy_pass` URL scheme (`https://`). The old `verify`/`trusted_ca`/
  `server_name`/`client_cert`/`client_key` knobs were **removed entirely** — all
  `https://` backends now use `TlsClientConfig::default_http()` (system roots,
  verification on, no mTLS, no SNI override). If you need to re-add any of those
  knobs, the place is `build_backend_client` in `src/proxy.rs:485`.
- **No `#[serde(deny_unknown_fields)]`** on config structs. This means typos in
  config keys are silently ignored — be aware when debugging "my config has no
  effect" reports.

## Build / test / run

```sh
cargo build                              # debug build
cargo build --release                    # release (LTO, single codegen unit, stripped)
cargo test                               # all unit tests (in src/main.rs and src/proxy.rs)
cargo test -- --test-threads=1           # if any test has ordering sensitivity
cargo fmt --all -- --check               # formatting check (edition pinned in .rustfmt.toml)
cargo clippy --all-targets               # lints (no CI config present, but keep it clean)

cargo run --release                      # run with defaults (needs root/CAP_NET_BIND_SERVICE for :443/:80)
cargo run --release -- --validate        # validate config + certs, then exit (exit 0 = ok)
```

There is **no CI config** in the repo (no `.github/`, no Makefile). `--validate`
is the intended pre-deploy gate.

### Local run without root

```sh
CAUTERP_HTTPS_ADDR=127.0.0.1:8443 \
CAUTERP_HTTP_ADDR=127.0.0.1:8080 \
CAUTERP_CONFIG=config.yaml \
CAUTERP_CERTS_DIR=certs \
cargo run --release
```

You must generate certs first (`certs/<domain>/{fullchain,privkey}.pem`) — see
README "Generating self-signed certs". The `certs/` dir is gitignored.

## Module layout

```
src/main.rs         Config structs + parse/validate/normalize, CLI (clap),
                    listeners (:443 TLS, :80 redirect), graceful shutdown,
                    SIGHUP hot-reload, cert-expiry monitor, FingerprintService
                    wiring. Most tests live here (config parsing/validation).
src/tls.rs          CertStore: load per-domain certs, SNI resolution,
                    fail-closed handshake (DynamicConfigProvider), cert-expiry
                    checking. ArcSwap-backed for hot-reload.
src/proxy.rs        ProxyService: Host/SNI enforcement, request forwarding,
                    nginx-style location matching, X-Forwarded-* handling,
                    HTTP-upgrade tunneling, access-log context, 444/502/504
                    responses. Location/RouteConfig/Action types + their tests.
src/fingerprint.rs  JA3/JA4/PeetPrint extraction from ClientHello + logging.
                    Single public function: log_fingerprint.
src/logging.rs      tracing subscriber init, daily-rotating access.log +
                    error.log, gzip archival of old logs.
```

## Architecture and control flow

The port-443 service stack (documented in the `src/main.rs` module doc):

```
TcpListener(:443)
  -> PeekTlsClientHelloService     // parse ClientHello for every connection
       -> FingerprintService       // log JA3/JA4/PeetPrint + SNI + source IP
            -> [HaProxyLayer]      // PROXY-protocol parsing (opt-in)
                 -> TlsAcceptorLayer   // terminate TLS; fail-closed on bad SNI
                      -> HttpServer
                           -> BodyLimitLayer + TimeoutBody
                                -> UpgradeLayer (HttpUpgradeMatcher)
                                     -> ProxyService   // Host/SNI check + forward
```

Port 80 is a plain-HTTP 301 redirect to `https://` (same host, path, query).

### Request routing (`ProxyService::serve_inner`, `src/proxy.rs:893`)

1. Resolve the request host (authority) → canonical lowercase, strip trailing
   `.` via `normalize_domain_name`.
2. Look up the host in the `backends` map (`HashMap<domain, RouteConfig>`). If
   not found, consult the `default` catch-all route, then the `service`
   reserved-domain / `reserve_default` path. No match ⇒ `444` (close, empty
   body).
3. Anti-smuggling invariant: if SNI and HTTP `Host`/authority are both present
   and **disagree**, respond `444` — even for the catch-all and service domains.
4. `RouteConfig::select_location` picks the **longest matching** `path` prefix
   (segment-boundary match: `/api` matches `/api` and `/api/...` but **not**
   `/api-v2`). No match ⇒ `404`.
5. The matched location's `Action` is either `Proxy` (forward to backend) or
   `Return` (respond directly with a status + optional redirect `Location`).

### Fail-closed TLS (`src/tls.rs`, `CertStore::get_config`)

A TLS ClientHello with no SNI, or an SNI with no matching cert on disk, aborts
the handshake — **no certificate is presented**, no default cert is sent. This
is the core security property. The `default` config section opts *into* a
catch-all cert instead. JA3/JA4/PeetPrint are logged for **every** connection,
including rejected handshakes.

### Hot-reload (SIGHUP)

`SIGHUP` (or `systemctl reload cauterp`) re-reads `config.yaml` + every cert/key
from disk and atomically swaps the in-memory maps via `ArcSwap`. The reload is
**all-or-nothing**: if config parse OR any cert load fails, nothing is swapped
and the old config/certs keep serving. This logic is in the SIGHUP handler in
`src/main.rs` (around the `signal` block after the server spawn). CLI-arg
settings (listen addresses, log dir, certs dir, proxy-protocol mode, log format,
shutdown grace) are **not** hot-reloadable — they require a restart.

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
  on the authority is stripped; anything after it is a config error.
- **Comments are doc-comments explaining *why*** (security rationale, rama
  quirks, nginx-equivalence notes). Match this style: prefer `///` prose over
  inline `//` what-comments. The codebase has a strong "document the reasoning,
  not the mechanics" convention.
- **Backend HTTP client is shared and pooled.** `build_backend_client`
  (`src/proxy.rs:485`) builds one `EasyHttpWebClient` with
  `try_with_default_connection_pool()` for the whole process; it is `Clone`
  (cheap, `Arc`-shared) and reused for the lifetime of the listener. This is the
  single most important throughput property — do not replace it with a
  per-request client.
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
  of `src/main.rs` (config parse/validate/normalize) and `src/proxy.rs` (location
  matching, header stripping, `CountingBody` byte counting). There is no
  `tests/` integration directory and no test harness beyond `cargo test`.
- Config tests use `Config::from_str(r#"..."#)` with inline YAML — this is the
  pattern for any new config-validation test. Cover both the happy path and the
  rejection (assert `.is_err()` or `.unwrap_err()`).
- Tests are otherwise **synchronous unit tests** — parsing, normalization,
  routing selection, header manipulation — with one exception: the
  upgrade-tunnel test in `src/proxy.rs` runs an `HttpServer` on an ephemeral
  loopback port. The pooled-connection regression it guards (an upgraded
  backend connection being handed to the next request) cannot be observed
  synchronously. If you add a feature with runtime behavior, consider whether a
  synchronous unit test of the decision function is sufficient (the existing
  code favors extracting pure logic into testable functions like
  `resolve_location`, `select_location`, `prefix_matches`).

## Deployment notes

- **systemd**: `scripts/install-systemd.sh` (idempotent, run as root from repo
  root) builds, installs the binary to `/usr/local/bin/cauterp`, creates a
  `cauterp` system user, seeds `/etc/cauterp/`, and installs the unit. It does
  **not** enable/start the service. The unit uses
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` (no `setcap` on the binary), runs
  as `User=cauterp`, and hardens with `ProtectSystem=strict` etc. It sets
  `RuntimeDirectory=cauterp` so `/run/cauterp/control.sock` is bindable —
  `ProtectSystem=strict` would otherwise leave `/run` read-only and the daemon
  silently starts without its control socket.
- **Docker**: multi-stage `Dockerfile` (builder on `rust:1-bookworm`, runtime on
  `debian:bookworm-slim`, non-root `cauterp` user). Default internal ports
  8443/8080; `docker-compose.yml` maps host 443→8443, 80→8080.
  `docker compose kill -s SIGHUP` hot-reloads.
- **Logging**: `access.log.YYYY-MM-DD` (one structured line per *proxied*
  request, including 502s; 444s are not logged here) and `error.log.YYYY-MM-DD`
  (WARN+). Both in `CAUTERP_LOG_DIR`. Old files gzipped by a background task.
  `LOG_FORMAT=json` switches to structured JSON. Access lines also go to
  stderr/journald under target `cauterp::access` (`logging.rs:33`).
