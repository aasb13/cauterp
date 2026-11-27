# scripts

| Script | What it does |
| --- | --- |
| `install-systemd.sh` | Builds and installs cauterp as a systemd service (run as root from the repo root). |
| `smoke-test.sh` | End-to-end check against a real listener: real TLS, real backends, real routing. |

## smoke-test.sh

Needs only `bash`, `curl`, `openssl` and `python3`, and a binary that is already
built — the script never builds.

```sh
cargo build --release && scripts/smoke-test.sh
CAUTERP_BIN=/usr/local/bin/cauterp scripts/smoke-test.sh
```

It starts two throwaway `python3 -m http.server` backends on ephemeral loopback
ports and the proxy on `127.0.0.1:8443` / `:8080` with self-signed certs for
`app.test`, `static.test` and `service.test`, all inside a `mktemp` directory
that the exit trap removes. Then it asserts, printing `ok <name>` per check and
exiting non-zero on the first failure: proxy passthrough of both backends,
`return 403`, `return` with a body, a `root` static file, traversal above the
static root (`404`), `basic_auth` (`401` then `200`), `deny: ["all"]`,
`limit_req` (`429` on the immediate second request), `/health` and `/metrics` on
the reserved domain, `444` for a `Host` that disagrees with the SNI, and one
`SIGHUP` reload that adds a route while the old ones keep serving.

CI does not run it: the workflow is formatting, lints, unit tests and the
`--dump-config` round trip, and needs no listener. Run the smoke test by hand
after a change to TLS, routing, access control, rate limiting or the reload
path.
