# scripts

| Script | What it does |
| --- | --- |
| `install-systemd.sh` | Builds and installs cauterp as a systemd service, with a preflight and an uninstall mode. Run as root from anywhere in the checkout. |
| `install-docker.sh` | Brings the compose setup up or down, validating the config and certificates inside the image first. |
| `gen-certs.sh` | Writes self-signed certificates in the layout cauterp loads, for local and staging runs. |
| `smoke-test.sh` | End-to-end check against a real listener: real TLS, real backends, real routing. |

## install-systemd.sh

```sh
sudo ./scripts/install-systemd.sh             # build, install, do not start
sudo ./scripts/install-systemd.sh --start     # ... and enable + start (or restart)
sudo ./scripts/install-systemd.sh --uninstall # stop, disable, remove unit + binary
sudo ./scripts/install-systemd.sh --no-build  # install an already-built binary
./scripts/install-systemd.sh --dry-run        # print the plan, change nothing
```

Idempotent. It never overwrites an existing `config.yaml`, the certs directory
or a drop-in the operator wrote.

It builds from the checkout the script lives in, as the invoking user (never as
root: root usually has no `cargo` on `PATH`, and a root-owned `target/` breaks
the next local build), with `--locked` so the installed binary matches the
committed dependency set. Before `cargo` starts it checks for `cargo` and the C
toolchain aws-lc's vendored build needs (`cc`, `cmake`, `perl`, `pkg-config`) and
names the missing ones with their Debian/Ubuntu packages, instead of failing
minutes into the C build. `--no-build` skips all of that.

The order is the point. The candidate binary is staged beside the installed one
(under a temporary name, so the copy cannot fail with `ETXTBSY` and a
half-written file never sits at `/usr/local/bin/cauterp`) and validated there:
`--dump-config` against the installed config (parse, validation and
normalisation, no certificates needed), and — when the certs directory has
domain directories — the full `--validate` as the `cauterp` user, because root
can read everything and only the service user's view catches the common
deployment mistake of a certificate or key the daemon cannot open. Only after
both pass is the candidate renamed over the installed binary, atomic, with a
copy of the previous binary kept until the run is done. A config or certificate
that fails validation therefore leaves the installed binary and unit exactly as
they were. `--no-validate` skips the preflight.

With `--start`, the service has 15s to become active. If it does not, the
previous binary is renamed back, the service restarted, the unit's last journal
lines printed and the script exits non-zero.

`--dry-run` prints every action with its resolved paths — user, directories,
config seed, staged and renamed binary, drop-in, unit, validation, enable and
start — and changes nothing, so it needs no root and is safe to run anywhere.

Non-default paths (`CAUTERP_BIN_DST`, `CAUTERP_CONFIG_DIR`, `CAUTERP_CERTS_DIR`,
`CAUTERP_LOG_DIR`) are recorded in
`/etc/systemd/system/cauterp.service.d/50-cauterp-install-paths.conf`, which
also resets `ReadWritePaths` for a log directory outside `/var/log/cauterp`
(the unit runs under `ProtectSystem=strict`). The shipped `cauterp.service` is
never edited, and `--uninstall` removes only that drop-in.

## install-docker.sh

```sh
./scripts/install-docker.sh                  # build, validate, start
./scripts/install-docker.sh --no-build --logs
./scripts/install-docker.sh --force-recreate
./scripts/install-docker.sh --down           # stop and remove
```

Idempotent. It preflights `docker` and the compose plugin, then requires
`./config.yaml` and a non-empty `./certs`: `docker-compose.yml` bind-mounts both
read-only, and a missing certs directory is the most common first-run failure.

It builds the image (unless `--no-build`, which needs the image to exist
already), runs the daemon's own `--validate` inside that image with the same two
read-only mounts, and only then starts the container with `docker compose up -d`
(`--force-recreate` passes the flag through). A container that is not running
within 15s, or that exits right after starting, fails the script with its last
40 log lines. `--down` stops and removes the container and its network.
`--logs` follows the log once the container is up. `config.yaml` and `certs/`
are never written: the mounts are read-only and the script only reads them.

## gen-certs.sh

```sh
./scripts/gen-certs.sh app.local                  # certs/app.local/{fullchain,privkey}.pem
./scripts/gen-certs.sh app.local 127.0.0.1 ::1
./scripts/gen-certs.sh app.local --dir /srv/certs --days 30 --force
```

One self-signed RSA-2048/SHA-256 certificate per host, valid for `--days`
(default 2), in the layout cauterp loads: `<dir>/<host>/fullchain.pem` and
`<dir>/<host>/privkey.pem` under `--dir` (default `./certs`). The host goes into
the subjectAltName as `IP:` for an address literal and `DNS:` otherwise, so an
IPv4 or IPv6 address works too. Keys are `0600`, certificate directories `0755`,
so a service user can read the pair.

Nothing is overwritten without `--force`: a host that already has a complete
pair is skipped (the script stays idempotent), and a half-written pair is an
error rather than a silently mismatched certificate and key. At the end it
prints the absolute `cert_path`/`key_path` snippet for `config.yaml`, and the
`CAUTERP_CERTS_DIR` that needs no snippet.

## smoke-test.sh

Needs only `bash`, `curl` (built with HTTP/2, which the ALPN check needs), `openssl`
and `python3`, and a binary that is already built — the script never builds.

```sh
make smoke                                            # release build + test
scripts/smoke-test.sh                                 # uses target/{release,debug}/cauterp
CAUTERP_BIN=/usr/local/bin/cauterp scripts/smoke-test.sh
```

It starts two throwaway `python3 -m http.server` backends plus a socket fixture
that answers only after a pause, all on ephemeral loopback ports, and the proxy
on `127.0.0.1:8443` / `:8080` with self-signed certs for
`app.test`, `static.test` and `service.test`, all inside a `mktemp` directory
that the exit trap removes. Set `CAUTERP_SMOKE_HTTPS_PORT` and
`CAUTERP_SMOKE_HTTP_PORT` to run a second copy beside a live instance.

Then it asserts, printing `ok <name>` per check and exiting non-zero on the
first failure: proxy passthrough of both backends, the plain-HTTP `301` to
`https://` with the port dropped, `return 403`, `return` with a body, a `root`
static file, traversal above the static root (`404`), `basic_auth` (`401` then
`200`), `deny: ["all"]`, `limit_req` (`429` on the immediate second request),
`/health`, `/metrics` and the `/status` JSON document on the reserved domain,
and `444` for a `Host` that disagrees with the SNI.

Fail-closed TLS is asserted at the handshake rather than inferred from that
`444`: a ClientHello with no SNI and one naming an unknown host must both be
aborted with no certificate presented, a configured name must complete, and each
rejection must leave a `tls clienthello fingerprint` line carrying its `sni`
and `domain=None`. Both halves of all-or-nothing reload are covered too: one
`SIGHUP` adds a route while the old ones keep serving, and a config that does
not even parse swaps nothing — the process stays up, every previous route still
answers — before a good reload is proven to take effect again.

The directives the README documents are then exercised end to end: `error_page`
(a local `404` carrying the file's body, `Content-Type` from its extension),
`add_header` on a proxied response and on a `413`, `max_body_bytes` (`413` over
the cap), ALPN `h2` (`openssl s_client` reports `h2`, and a real h2 request
reports `%{http_version}` 2), the per-IP concurrency cap (`503` with
`Retry-After: 1` and `Connection: close` while a request stalled on a backend
holds the only slot, `200` again once it finishes), and the global rate bucket
(`200` then `429` after a reload refills it, `200` again once the plain limits
are restored).

CI runs it as the `smoke` job (`make smoke`), against the release profile that
ships. Run it by hand too after a change to TLS, routing, access control, rate
limiting or the reload path — it needs a listener, so it is the one check the
`check` job cannot replace.
