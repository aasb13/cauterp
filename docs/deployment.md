# Deployment

How cauterp is installed and run in production: the systemd installer and the
unit it installs, the Docker image and its compose file, the certificate layout
both paths share, and the gates to run before a deploy. Signals and log
handling are covered in [docs/operations.md](operations.md).

## Prerequisites

The build pulls in `aws-lc`, which vendors and compiles C, so it needs a C
compiler, `cmake`, `perl` and `pkg-config` beside `cargo`. The crate requires
Rust 1.96 (`rust-version` in `Cargo.toml`), and every build passes `--locked`
so a build never resolves a crate newer than `Cargo.lock` pins.

`scripts/install-systemd.sh` needs root, a running systemd
(`/run/systemd/system` must exist) and those build tools on the *invoking*
user's `PATH`, because the build runs as that user, not as root.
`scripts/install-docker.sh` needs `docker` and the `docker compose` plugin.

## The systemd installer

`sudo ./scripts/install-systemd.sh` runs one sequence, and the order is the
design: the candidate binary is proven against the installed config and
certificates *before* it replaces anything, so a config the daemon cannot load
leaves the box exactly as it was.

1. Preflight: root, a live systemd, the unit file in the checkout, absolute
   install paths, and `--purge` only beside `--uninstall`.
2. Check `cargo`, `cc`, `cmake`, `perl` and `pkg-config` as the invoking user
   (`SUDO_USER`), naming the Debian/Ubuntu package that provides each missing
   one.
3. `cargo build --release --locked` in the checkout the script lives in, run
   through `su -l "$SUDO_USER"` so the developer's `target/` stays theirs.
4. `--version` on the result must print a version starting with `cauterp`, so a
   wrong-architecture or unrelated binary never gets installed.
5. Create the `cauterp` system user if absent (`useradd --system
   --no-create-home --shell /usr/sbin/nologin`), then `/etc/cauterp` and
   `/etc/cauterp/certs` (`root:root` 0755) and `/var/log/cauterp`
   (`cauterp:cauterp` 0750). The user comes first because the certificate
   preflight runs as it.
6. Seed `/etc/cauterp/config.yaml` from the repository's annotated example,
   mode 0644, only when no config exists there yet; an existing config is never
   overwritten.
7. Stage the candidate as `/usr/local/bin/cauterp.tmp.<pid>`, mode 0755, in the
   destination directory: the service user cannot necessarily reach a
   developer's home, and the preflight has to prove *that user* can execute the
   binary the unit will run.
8. Validate the candidate against the installed config with `--dump-config`,
   then — when the certs directory holds at least one domain directory — run
   the full `--validate --config … --certs-dir …` as `cauterp` (`runuser`, or
   `su` where `runuser` is absent). Running it as the service user is the only
   way to catch a certificate that user cannot read, which root can always read.
9. Copy the previous binary to `cauterp.bak.<pid>`, `mv` the staged binary into
   place, install `cauterp.service` (0644) and write a drop-in when any path
   differs from the unit's default.
10. `systemctl daemon-reload`, then optionally enable and start.

An exit trap removes the staged binary, the backup and a config seeded by a run
that failed, so a refused install leaves nothing half-written behind.

| Flag | Effect |
| --- | --- |
| `--start` | Enable at boot and start (or restart) the service; a service not active within 15s is rolled back to the previous binary, with the unit's last 30 journal lines printed. |
| `--enable` | Enable at boot without starting. |
| `--no-build` | Install `CAUTERP_BIN_SRC` as it is; without it a stale `target/release/cauterp` is never silently installed. |
| `--no-validate` | Skip the config and certificate preflight. The daemon still parses at start. |
| `--dry-run` | Print every action with its resolved paths and change nothing. Needs no root and no systemd. |
| `--uninstall` | Stop and disable the service, remove the unit, the managed drop-in and the binary. Config, certs and logs stay. |
| `--purge` | With `--uninstall`: also delete the config, certs and log directories and the `cauterp` user. Refuses a path that is a top-level system directory or not nested at all. |

The path overrides are environment variables, not flags: `CAUTERP_BIN_SRC`
(`target/release/cauterp` in this checkout), `CAUTERP_BIN_DST`
(`/usr/local/bin/cauterp`), `CAUTERP_CONFIG_DIR` (`/etc/cauterp`),
`CAUTERP_CERTS_DIR` (`/etc/cauterp/certs`) and `CAUTERP_LOG_DIR`
(`/var/log/cauterp`).

Re-running the installer is the upgrade procedure; see
[Upgrading and rolling back](#upgrading-and-rolling-back).

## Non-default paths and the drop-in

`cauterp.service` hardcodes the default paths. When any of the four path
overrides points elsewhere, the installer writes
`/etc/systemd/system/cauterp.service.d/50-cauterp-install-paths.conf` rather than
editing the unit, which the next install would overwrite anyway. The drop-in sets
`CAUTERP_CONFIG`, `CAUTERP_CERTS_DIR` and `CAUTERP_LOG_DIR`, clears `ExecStart=`
before setting a new one when the binary moved, and — because the unit runs under
`ProtectSystem=strict` — resets `ReadWritePaths=` to the new log directory alone.
That file is managed: it is replaced on every install and removed when all four
paths are back at their defaults, so operator overrides belong in a separate
`.conf` in the same directory.

## What the unit does to the process

| Directive | Consequence |
| --- | --- |
| `User=cauterp` / `Group=cauterp` | The daemon never runs as root. |
| `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` | Ports 80 and 443 bind without `setcap` on the binary, so a rebuild or reinstall needs no capability re-application. |
| `Type=exec` | systemd reports success once the process has exec'd, which is why the installer treats 15s of never being active as a failure. |
| `ExecStartPre` | Fails the start with an explicit message when `$CAUTERP_LOG_DIR` does not exist or is not writable by `cauterp`, instead of a panic loop with no logs. |
| `ExecReload=/bin/kill -HUP $MAINPID` | `systemctl reload cauterp` hot-reloads config and certificates. |
| `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true` | The whole filesystem is read-only except the named paths, and `/home` is invisible — certificates and the config belong under `/etc`, not a home directory. |
| `ReadOnlyPaths=/etc/cauterp /usr/local/bin/cauterp` | The config, certs and binary are readable and immutable to the daemon. |
| `ReadWritePaths=/var/log/cauterp` | The only directory the daemon may write, for the rotating log files. |
| `RuntimeDirectory=cauterp`, `RuntimeDirectoryMode=0750` | systemd creates `/run/cauterp` before `ExecStart`, which is what makes the default control socket `/run/cauterp/control.sock` bindable: `ProtectSystem=strict` makes `/run` read-only, and without this directory the daemon logs `failed to bind control socket; continuing without it` and runs without its admin channel. |
| `Restart=on-failure`, `RestartSec=5`, `StartLimitIntervalSec=300`, `StartLimitBurst=5` | A crash is retried after 5s; five restarts inside 300s stop the unit, so a config or permissions error does not loop. Clear it with `systemctl reset-failed cauterp`. |
| `LimitNOFILE=65536` | Each proxied connection costs two descriptors (client socket and backend socket), so the default 1024 is not enough under load. |
| `StandardOutput=journal`, `StandardError=journal`, `SyslogIdentifier=cauterp` | All output, including `eprintln!` fatal errors and panics, reaches `journalctl -u cauterp`. |

Configuration reaches the binary as environment variables
(`CAUTERP_CONFIG`, `CAUTERP_CERTS_DIR`, `CAUTERP_LOG_DIR`, `CAUTERP_HTTPS_ADDR`,
`CAUTERP_HTTP_ADDR`, `RUST_LOG`); a CLI flag takes precedence over the variable,
so a single value can be overridden on the `ExecStart=` line.

## Docker

The `Dockerfile` is a two-stage build. The `rust:1-bookworm` builder compiles
dependencies once against a placeholder `main.rs` using BuildKit cache mounts on
the cargo registry and `target/`, then compiles the real source and copies the
binary out of the cache-mounted directory into the layer. The runtime stage is
`debian:bookworm-slim` with `ca-certificates`, a non-root `cauterp` user
(uid/gid 911), and `/etc/cauterp`, `/etc/cauterp/certs`, `/var/log/cauterp` and
`/run/cauterp` created and owned by it. `cauterp --version` runs during the
build, so a glibc or dynamic-linker mismatch fails the image rather than the
first `docker run`.

The container's defaults are `CAUTERP_HTTPS_ADDR=0.0.0.0:8443`,
`CAUTERP_HTTP_ADDR=0.0.0.0:8080` and `RUST_LOG=info`, so it binds unprivileged
ports as a non-root user with no capability, and `ENTRYPOINT
["/usr/local/bin/cauterp"]` makes the daemon PID 1: `SIGTERM` and `SIGHUP` reach
it directly. Binding 443/80 inside the container instead requires
`0.0.0.0:443` / `0.0.0.0:80` plus `cap_add: [NET_BIND_SERVICE]`.

`docker-compose.yml` maps host 443 to container 8443 and host 80 to container
8080, mounts `./config.yaml` and `./certs` read-only, keeps the logs in the
named `cauterp-logs` volume at `/var/log/cauterp`, sets
`restart: unless-stopped` and `stop_grace_period: 30s`, and passes the
PROXY-protocol mode, the backend and body-idle timeouts and the request-body cap
as environment variables. Backends are reached from inside the container, so
`proxy_pass` points at `host.docker.internal:<port>` or another compose service —
`127.0.0.1` there is the container itself.

`./scripts/install-docker.sh` is the checked path to a running container:

- preflight: `docker` present, daemon reachable, `docker compose` available, and
  `./config.yaml` non-empty with `./certs` non-empty, since both are mounted
  read-only and a missing one is a container that exits immediately;
- `docker compose build` unless `--no-build`, in which case the existing image
  must already exist;
- `docker run --rm` with the same read-only mounts running `--validate`, so a
  bad config or unreadable cert fails here with the daemon's own diagnostics
  and nothing is started;
- `docker compose up -d` (or `--force-recreate`), then a check that the
  container is still running, repeated after two seconds because a container
  that comes up and dies reads as running for a moment;
- `--logs` follows the container log, `--down` stops and removes it.

Hot-reloading the container is the same `SIGHUP` the unit sends:
`docker compose kill -s SIGHUP`. `make docker` is only the image build.

## Certificates

Both install paths use one layout, relative to the certs directory (`--certs-dir`,
default `/etc/cauterp/certs`):

```
certs/<domain>/fullchain.pem
certs/<domain>/privkey.pem
```

`cert_path` and `key_path` on a domain override each half individually; the
`default` catch-all and the reserved `service` domain also take them, and fall
back to `<certs>/default/` and `<certs>/<service-name>/`. A domain listed in the
config with no certificate is a startup error, and the handshake for an unknown
name is aborted with no certificate presented at all.

`./scripts/gen-certs.sh <host> [<host> …]` writes that layout from a throwaway
self-signed pair: RSA-2048 with SHA-256, one certificate per host with
`subjectAltName` `DNS:<host>` (`IP:<host>` for an address literal), a private
key at 0600, a certificate at 0644 and a directory at 0755 so a service user can
read the pair. `--dir` chooses the directory (`./certs` by default), `--days` the
validity (`2` by default, since these are for staging), and `--force` regenerates
an existing pair; without it a pair is skipped and a half-written one (only one
of the two files) is an error. Its output ends with the `domains:` snippet and
the `CAUTERP_CERTS_DIR` value that make the directory findable.

Renewal is external — Certbot, acme.sh or a company CA writes the files. Nothing
in the process watches the filesystem, so a renewed certificate is served only
after a `SIGHUP`, which re-reads every certificate and key and swaps them
atomically. The built-in monitor checks every domain at startup and every 24
hours, and the first two rows below read the *served* certificate — what clients
actually see — so a renewal nobody reloaded keeps warning until one arrives:

| Condition | Level | Message |
| --- | --- | --- |
| Served certificate already expired | ERROR | `served certificate is EXPIRED; clients will reject it` |
| Served certificate under 30 days from expiry | WARN | `served certificate expires soon` |
| Disk certificate differs from the served one | WARN | `certificate renewed on disk; reload or restart required to serve the new cert` |
| Certificate fine, at startup only | INFO | `certificate is valid` |

The service user needs read access to the pair. The installer's summary suggests
`chown root:cauterp` with `chmod 0640` for the default layout, and
`setfacl -R -m u:cauterp:rX /etc/letsencrypt/live /etc/letsencrypt/archive` when
`cert_path`/`key_path` point at Certbot's directories.

## Upgrading and rolling back

A config, certificate or users-file change is a reload:
`systemctl reload cauterp` (or `docker compose kill -s SIGHUP`). It costs no
interruption, and a parse or certificate failure swaps nothing — the old
snapshot keeps serving. A reload does reset rate-limit buckets and upstream
balancing and health state, because both are rebuilt from the new config.

A new binary is a restart. Re-running `scripts/install-systemd.sh` with
`--start` builds, validates, swaps and restarts in one step; without `--start`
it still installs, and prints that the running service is on the previous binary
until `systemctl restart cauterp`. The swap itself is `install` to a temporary
name plus `mv`, an atomic rename onto a new inode, so a running service keeps its
already-mapped binary and never sees `ETXTBSY`; the old binary is kept as
`cauterp.bak.<pid>` until the service has been active for 15 seconds, and is
restored (with a restart) if it has not.

The restart's outage is the graceful drain, not the build: the listener is
closed for the whole drain, and the drain waits up to `--shutdown-grace-secs`
(default 5) for in-flight requests. A streamed download holds its connection
guard until it finishes or the deadline passes, so one large transfer in flight
makes a restart last the full grace period. Interrupted downloads resume with a
range request. A second `SIGTERM`/`SIGINT` exits at once instead of waiting the
drain out.

## Verification gates

| Gate | What it proves |
| --- | --- |
| `cauterp --dump-config --config <file>` | The file parses, validates and normalises. Prints the effective config as YAML — normalised names, sorted domains, longest-path-first locations, defaults filled in — which is also valid input for a second `--dump-config`. Reads no certificates. |
| `cauterp --validate --config <file> --certs-dir <dir>` | The same, plus that every certificate and key loads: per domain the resolved certificate path, its expiry or `NOT LOADED`, and every location's action. Exits non-zero and lists every problem, not the first. It requires the config to exist (it never creates a default) and does not check port availability. |
| `make check` | `cargo fmt --all -- --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`, and the `--dump-config` round trip. |
| `cargo run --release -- --validate --config config.yaml --certs-dir certs` (`make validate`) | The pre-deploy gate for the checkout's own config; needs a populated `certs/`. |
| `make lint-scripts` | `shellcheck -x scripts/*.sh`. Separate from `make check` because shellcheck is not a cargo tool. |
| `make smoke` | The end-to-end path, described below. |

`scripts/smoke-test.sh` never builds; it uses `CAUTERP_BIN`, else
`target/release/cauterp`, else `target/debug/cauterp`, and needs `curl` built
with HTTP/2 (the ALPN assertions would otherwise pass vacuously), `openssl` and
`python3`. It starts three throwaway hosts — `app.test`, `static.test`,
`service.test` — on `127.0.0.1:8443` (and `127.0.0.1:8080` for the redirect) in
front of two `python3 -m http.server` backends and one deliberately slow
backend, from a temporary config and certificates, then asserts:

- the plain-HTTP 301, proxying to two backends, `return` status and body, static
  files and a traversal rejection, basic auth, `deny all`, `limit_req` 429, and
  the reserved domain's `/health`, `/metrics` and `/status`;
- a Host/SNI disagreement closing with zero response bytes, fail-closed
  rejection of a ClientHello with no SNI and with an unknown SNI, the
  fingerprint log line each leaves behind, ALPN selecting `h2`, and an `h2`
  request being served;
- `error_page` for a local 404, `add_header` on proxied and denied responses,
  `max_body_bytes` 413, the admission 503 with `Retry-After: 1` and
  `Connection: close`, and `limits.rate` 429;
- two SIGHUPs: one that adds a location and must take, one with an unparsable
  `limits:` block that must be refused while the daemon keeps serving.

## CI

`.github/workflows/ci.yml` runs two jobs on `ubuntu-latest`: on every pull
request, on a push to `master`, and on manual dispatch.

- **`check`** (25-minute timeout): shellcheck and `make lint-scripts`, the C
  build dependencies, Rust stable with `clippy` and `rustfmt`, a
  `Swatinem/rust-cache` entry, then `make check`.
- **`smoke`** (60-minute timeout): the build dependencies, Rust stable without
  the clippy components, a separate cache key for the release artifacts, then
  `make smoke` — which depends on `make release`, so the profile that ships is
  compiled and the binary it produces is the one the end-to-end run exercises.

Neither job replaces the local gates above: CI checks out the tree it was given
and signs throwaway certificates, so `--validate` still has to be run on the host
against that host's own config and certificates.
