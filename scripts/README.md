# scripts

| Script | What it does |
| --- | --- |
| `install-systemd.sh` | Builds and installs cauterp as a systemd service, with a preflight and an uninstall mode. Run as root from anywhere in the checkout. |
| `smoke-test.sh` | End-to-end check against a real listener: real TLS, real backends, real routing. |

## install-systemd.sh

```sh
sudo ./scripts/install-systemd.sh             # build, install, do not start
sudo ./scripts/install-systemd.sh --start     # ... and enable + start (or restart)
sudo ./scripts/install-systemd.sh --uninstall # stop, disable, remove unit + binary
sudo ./scripts/install-systemd.sh --no-build  # install an already-built binary
```

Idempotent. It never overwrites an existing `config.yaml`, the certs directory
or a drop-in the operator wrote, and re-running it while the service is up is
safe: the binary is installed under a temporary name and renamed into place, so
the copy cannot fail with `ETXTBSY` and cannot leave a half-written binary at
`/usr/local/bin/cauterp`. The running process keeps the old binary until the
service is restarted.

It builds from the checkout the script lives in, as the invoking user (never as
root: root usually has no `cargo` on `PATH`, and a root-owned `target/` breaks
the next local build), with `--locked` so the installed binary matches the
committed dependency set. `--no-build` skips that step.

Before reporting success it runs two checks, because a bad install otherwise
shows up as a restart loop: `--dump-config` on the installed config (parse,
validation and normalisation, no certificates needed), and — when the certs
directory has content — the full `--validate` as the `cauterp` user. Running
that as the service user is the point: root can read everything, so only the
service user's view catches the common deployment mistake of a certificate or
key the daemon cannot open. `--no-validate` skips both.

Non-default paths (`CAUTERP_BIN_DST`, `CAUTERP_CONFIG_DIR`, `CAUTERP_CERTS_DIR`,
`CAUTERP_LOG_DIR`) are recorded in
`/etc/systemd/system/cauterp.service.d/50-cauterp-install-paths.conf`, which
also resets `ReadWritePaths` for a log directory outside `/var/log/cauterp`
(the unit runs under `ProtectSystem=strict`). The shipped `cauterp.service` is
never edited, and `--uninstall` removes only that drop-in.

## smoke-test.sh

Needs only `bash`, `curl`, `openssl` and `python3`, and a binary that is already
built — the script never builds.

```sh
make smoke                                            # release build + test
scripts/smoke-test.sh                                 # uses target/{release,debug}/cauterp
CAUTERP_BIN=/usr/local/bin/cauterp scripts/smoke-test.sh
```

It starts two throwaway `python3 -m http.server` backends on ephemeral loopback
ports and the proxy on `127.0.0.1:8443` / `:8080` with self-signed certs for
`app.test`, `static.test` and `service.test`, all inside a `mktemp` directory
that the exit trap removes. Set `CAUTERP_SMOKE_HTTPS_PORT` and
`CAUTERP_SMOKE_HTTP_PORT` to run a second copy beside a live instance.

Then it asserts, printing `ok <name>` per check and exiting non-zero on the
first failure: proxy passthrough of both backends, the plain-HTTP `301` to
`https://` with the port dropped, `return 403`, `return` with a body, a `root`
static file, traversal above the static root (`404`), `basic_auth` (`401` then
`200`), `deny: ["all"]`, `limit_req` (`429` on the immediate second request),
`/health` and `/metrics` on the reserved domain, `444` for a `Host` that
disagrees with the SNI, and one `SIGHUP` reload that adds a route while the old
ones keep serving.

CI runs it as the `smoke` job (`make smoke`), against the release profile that
ships. Run it by hand too after a change to TLS, routing, access control, rate
limiting or the reload path — it needs a listener, so it is the one check the
`check` job cannot replace.
