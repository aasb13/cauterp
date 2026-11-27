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
- **Logging**: `access.log.YYYY-MM-DD` (one structured line per *proxied*
  request, including 502s; 444s are not logged here) and `error.log.YYYY-MM-DD`
  (WARN+). Both in `CAUTERP_LOG_DIR`. Old files gzipped by a background task.
  `LOG_FORMAT=json` switches to structured JSON. Access lines also go to
  stderr/journald under target `cauterp::access` (`logging.rs:33`).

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
