# Operating the daemon

What a running cauterp exposes to whoever has a shell on the box: the flags it
takes, the signals it listens for, the local control socket, the files it
writes, and the messages it leaves behind when something is wrong. The config
schema is in `config.yaml` and the README; this page is about the process.

## Command line and environment

Everything is a clap derive in `src/main.rs` (`struct Cli`). A flag wins over
its environment variable, which wins over the built-in default.

| Flag | Environment | Default |
| --- | --- | --- |
| `--config`, `-c` | `CAUTERP_CONFIG` | `/etc/cauterp/config.yaml` |
| `--log-dir`, `-l` | `CAUTERP_LOG_DIR` | `/var/log/cauterp` |
| `--log-format` | `LOG_FORMAT` | `text` |
| `--log-retain-days` | `CAUTERP_LOG_RETAIN_DAYS` | `14` |
| `--certs-dir` | `CAUTERP_CERTS_DIR` | `/etc/cauterp/certs` |
| `--https-addr` | `CAUTERP_HTTPS_ADDR` | `0.0.0.0:443` |
| `--http-addr` | `CAUTERP_HTTP_ADDR` | `0.0.0.0:80` |
| `--control-socket` | `CAUTERP_CONTROL_SOCKET` | `/run/cauterp/control.sock` |
| `--proxy-protocol` | `CAUTERP_PROXY_PROTOCOL` | `off` |
| `--backend-timeout-secs` | `CAUTERP_BACKEND_TIMEOUT_SECS` | `30` |
| `--max-request-body-bytes` | `CAUTERP_MAX_REQUEST_BODY_BYTES` | `10485760` |
| `--body-idle-timeout-secs` | `CAUTERP_BODY_IDLE_TIMEOUT_SECS` | `60` |
| `--shutdown-grace-secs` | `CAUTERP_SHUTDOWN_GRACE_SECS` | `5` |
| `--validate` | — | off |
| `--dump-config` | — | off |
| `<COMMAND>` | — | none, the daemon starts |

`LOG_FORMAT` is the one variable without the `CAUTERP_` prefix. `RUST_LOG` is
read by the tracing subscriber rather than by clap: it raises or lowers the
error-file and stderr layers, and never the access file (see
[Log files](#log-files)). `--proxy-protocol` accepts `off`, `peek` or
`enforce`; `--log-format` accepts `text`, `json` or `combined`.

`cauterp <COMMAND>` is the control-socket client: the words are joined into one
line, sent to `--control-socket`, and the reply is printed with exit status 0
for `OK` and 1 for `ERR` (or an unreachable socket). It reads no config and no
certificates, so it works from any account that can reach the socket:

```sh
cauterp ports
cauterp listen close 80
cauterp listen open 80
```

Two modes inspect instead of serving. `--validate` loads the config and every
certificate without binding, prints a report (domain and location counts, each
cert's path and expiry, the action each location resolved to) and exits
non-zero when anything failed, after listing every problem on stderr.
`--dump-config` prints the normalised effective config as re-parseable YAML and
exits `0`; it does not read certificates. Neither creates a missing config
file, and the two flags conflict.

## Startup

A normal start writes one `cauterp starting` line (version, config path, certs
dir, log dir, format and both addresses), then `loaded configuration`, then
`cauterp listening (https + http-redirect)`. If `--config` names a file that
does not exist, the parent directory and the built-in default config are
created first, logged as `config file not found; created with default
contents`.

Both ports are probed for availability before the listeners bind, so a
conflict fails the start with the address in the message rather than inside a
spawned task: `address already in use — another process is listening on this
port`, or `permission denied — are you root? (ports < 1024 require root or
CAP_NET_BIND_SERVICE)`. An unwritable log directory is fatal too, with the
`sudo install -d -o cauterp -g cauterp -m 0750 <dir>` command that fixes it.

## Signals

### SIGHUP reloads config and certificates

`SIGHUP` (or `systemctl reload cauterp`) logs `SIGHUP received; reloading
config and certificates`, re-reads `config.yaml`, every certificate and key,
and the basic-auth users files, then swaps the rebuilt state in one pass. The
users files are picked up because each route carries its own loaded credential
table, and the routes are rebuilt from scratch.

The reload is all-or-nothing. A failure at any stage logs an `ERROR` naming
that stage and the path (or `certs_dir`) it was reading, swaps nothing, and
leaves the previous config and certificates serving:

| `stage` | What failed | Message beside the stage and path |
| --- | --- | --- |
| `config parse` | YAML syntax, unknown key, validation | `config reload failed; continuing with previous config and certificates` |
| `routing build` | a location could not be resolved | `routing config reload failed; ...` (or `default routing config reload failed; ...`) |
| `cert load` | a certificate or key is missing or unreadable | `cert reload failed; ...` (or `default-cert reload failed; ...`) |

A failed reload also increments
`cauterp_config_reloads_total{result="failed"}`, which is how a reload that has
been quietly failing for a week shows up in `/metrics`
([docs/observability.md](observability.md)).

A successful reload swaps the routing table (including the `default` catch-all
and wildcard patterns), the certificates and per-domain TLS policies, the
`limits` limiter, `trusted_proxies` and the `service` config, then logs
`config and certificates hot-reloaded successfully` with the domain count and
reports the new certificates' expiry. It also starts the health-probe loops for
any group in the new generation; the previous generation's loops hold a `Weak`
on groups the swap has dropped and end by themselves.

Two kinds of state deliberately start over, because they were derived from the
old config: every rate-limit bucket and per-IP concurrency slot
([docs/rate-limiting.md](rate-limiting.md)), and every upstream group's
balancing cursor, in-flight counts and health records
([docs/upstreams.md](upstreams.md)).

CLI settings are bound at startup and a reload cannot change them: the listen
addresses, log directory, certs directory, control socket, PROXY-protocol
mode, log format, log retention, the three timeouts and the shutdown grace.
Changing any of them needs a restart.

### SIGTERM and SIGINT

The first `SIGTERM` or `SIGINT` starts a graceful shutdown and logs `interrupt
received; graceful shutdown in progress (press Ctrl+C again to force exit)`.
The listener is closed immediately and stays closed for the whole drain, and
the process exits when in-flight requests finish or `--shutdown-grace-secs`
(default `5`) elapses, whichever comes first. A second signal logs `second
interrupt signal received; forcing exit` and exits at once with status `130`.

Any response body still streaming holds its connection, and therefore a
shutdown guard, until the transfer ends or the deadline is reached. A large
download therefore makes the drain run to the full grace period, and because
new connections are refused throughout, that period is downtime. Set the grace
to `0` to exit without draining.

### Certificate expiry monitor

Every certificate is checked once at startup and then every 24 hours, and again
after every successful reload. The warning threshold is a fixed 30 days
(`CERT_WARN_DAYS` in `src/tls.rs`).

| State | Level | Message (`domain=` beside it) |
| --- | --- | --- |
| healthy | `INFO` | `certificate is valid` — startup and reload only; the periodic pass passes `log_healthy: false`, so a healthy cert stays quiet every 24h |
| fewer than 30 days left | `WARN` | `served certificate expires soon`, with `days` and `expires` |
| already expired | `ERROR` | `served certificate is EXPIRED; clients will reject it` |
| on-disk file newer than the loaded cert | `WARN` | `certificate renewed on disk; reload or restart required to serve the new cert` |

The `default` catch-all certificate gets the same four verdicts with `cert=` in
place of `domain=` (`default certificate is valid`, `... expires soon`,
`... is EXPIRED`, `... renewed on disk`). A renewal-detection read that fails
is a `WARN` (`cert expiry monitor: cannot re-read cert file`, or the `default`
variant), not an `ERROR`: the served certificate still works, only the monitor
is degraded. All of these are ordinary WARN/ERROR events, so they land in
`error.log` and stderr, and `journalctl -u cauterp -g certificate` finds them.
A renewed certificate is only served after a `SIGHUP` or a restart; the monitor
names the requirement but does not act on it.

## Control socket

The daemon binds a Unix domain socket at `--control-socket`, default
`/run/cauterp/control.sock`. An empty string disables it and logs `control
socket disabled (--control-socket is empty)`. An existing file at the path is
removed before binding, the parent directory is created if absent, and the
socket is chmodded to `0600` so only its owner can connect — the umask
default would have made the admin channel reachable by every local account.

A failure to bind is not fatal: it logs `failed to bind control socket;
continuing without it` at `WARN` and the proxy serves normally. That is the
intended behaviour for a missing runtime directory, and it is also why a daemon
that lost its admin channel looks healthy in every other respect.

The protocol is one line each way. A client connects, writes one UTF-8 command
line terminated by `\n`, and reads one UTF-8 reply line terminated by `\n`
before the server closes the connection. A trailing `\r` and surrounding
whitespace are trimmed. The reply always starts with `OK` or `ERR`, so a shell
test can branch without parsing the rest. A connection that closes before
sending a byte gets no reply at all, and no reply ever contains an interior
newline.

| Command | Reply |
| --- | --- |
| an empty line | `OK` |
| `ping` | `OK pong` |
| `version` | `OK cauterp <version>`, the version the binary was built from |
| `ports` | `OK https=0.0.0.0:443 listening http=0.0.0.0:80 listening` |
| `listen close [all\|https\|http\|PORT]` | `OK https released` (one `label state` pair per selected listener) |
| `listen open [all\|https\|http\|PORT]` | `OK https listening` |
| `help` | `OK commands: ping, help, version, ports, listen close\|open [all\|https\|http\|PORT]` |
| anything else | `ERR unknown command` |

```sh
cauterp ports                                   # the same as the socat line below
cauterp listen close 80
cauterp listen open 80
printf 'ping\n' | socat - UNIX-CONNECT:/run/cauterp/control.sock   # OK pong
echo | socat - UNIX-CONNECT:/run/cauterp/control.sock             # OK, the liveness probe
```

`cauterp <COMMAND>` joins its arguments into one line and speaks the same
protocol (`--control-socket` selects the path), so no client tooling is needed.

### Releasing and retaking a port

`listen close` drops the listening socket, so another process can bind that
address — a certificate client running a standalone `:80` challenge, a one-off
service that needs `:443` — while the daemon, its configuration and its
certificate store keep running. The selector is a listener label (`https`,
`http`), the configured port number (`443`, `80`), or `all`; omitted, it means
`all`. `listen open` binds the same address again and resumes accepting.

Closing a port stops new connections only: connections already accepted,
including an in-flight request or an upgraded tunnel, are served to their end by
their own tasks. The freed port is genuinely free — the kernel releases it with
the socket, so an unrelated process binds it without `SO_REUSEPORT` tricks.

`listen open` fails with `ERR https: bind 0.0.0.0:443: Address already in use`
when something else holds the port; the listener stays released and the daemon
keeps serving its other ports, so the command can be retried once the port is
free. `ports` reports the current state of every listener. A released port
refuses connections at the TCP level (no RST from cauterp: nothing is listening),
and TLS/HTTP behaviour once it is open again is unchanged.

The vocabulary is otherwise closed: no command reloads the config, stops the
daemon, changes a setting or returns counters — `/metrics` and `/status` on the
reserved service domain are the observability channel, a `SIGHUP` is the reload
channel, and the port commands are the only mutation. Nothing on the socket is
reachable over the network or over TLS. Unknown commands are logged at `DEBUG`
as `control command (unknown)` with the text that arrived; every release and
rebind is logged at `INFO`.

## Log files

Two daily-rotating files are appended in `--log-dir`:
`access.log.YYYY-MM-DD` and `error.log.YYYY-MM-DD`. Each sink receives a
different slice of the event stream:

| Sink | Contents |
| --- | --- |
| `access.log.*` | only events with the target `cauterp::access`, one line per proxied request, with no level or target prefix. Written regardless of `RUST_LOG`, so no request goes unlogged. |
| `error.log.*` | every other event at `WARN` and above. `RUST_LOG` moves that floor: `RUST_LOG=info` also writes INFO lines here, `RUST_LOG=error` keeps only errors. |
| stderr / journald | everything at `INFO` and above, access lines included, with level and target so `journalctl -g` can filter. `RUST_LOG` applies here too, default `info`. |

`--log-format` selects the access-line shape: `text` (default, `key=value`
fields), `json` (one object per request) and `combined` (Apache/NCSA plus
`request_ms`, `upstream_ms` and `request_id`). `json` is also the only format
that makes the error file JSON; `text` and `combined` leave it as plain text.
The field sets, the request-id rules and the escaping are in
[docs/access-log.md](access-log.md).

A single background task wakes every hour. It gzips every uncompressed file
whose date suffix is not today (the current day's file is being appended to and
is left alone), and then deletes archives — `*.gz` only — whose date is
`--log-retain-days` (default `14`) or more days old. `0` keeps archives
forever, so only compression happens. Uncompressed files are never deleted, and
a future-dated name is kept because a clock skew must not delete the file the
daemon is about to write into.

```sh
journalctl -u cauterp -g cauterp::access            # access lines, live
journalctl -u cauterp -g certificate                # cert-expiry and renewal lines
journalctl -u cauterp -g 68a1b2c3-1e                # one request's whole story
zgrep '" 5[0-9][0-9] ' /var/log/cauterp/access.log.*.gz
```

## Troubleshooting

Every entry below is the `message` field of a tracing event; the fields that
explain it sit on the same line, so grep on the message and read the rest.

| Log line | What it means and what to do |
| --- | --- |
| `reject handshake: unknown SNI` (`WARN`, with `sni=`) | A client asked for a name that is not in `domains` and no `default` catch-all exists, so the handshake aborted with no certificate presented. Add the domain (with its certificate) or a `default` section. The connection still has its `INFO tls clienthello fingerprint` line, which names the `sni` that was asked for. |
| `reject handshake: ClientHello carried no SNI` (`WARN`) | Same fail-closed path for a client that sent no SNI at all — usually an IP-address request or a scanner. Give that address a name, or add a `default` section. |
| `host/sni mismatch -> 444` (`WARN`, with `sni=` and `host=`) | The TLS SNI and the request's `Host`/`:authority` disagree. This is a smuggling signal, so the request is dropped with zero response bytes and never logged to the access log. Find the client or load balancer that rewrites one but not the other. |
| `authority/host mismatch -> 444` (`WARN`, with `uri_host=` and `header_host=`) | The request carried its authority twice (absolute-form URI and `Host`, or h2 `:authority` and `Host`) with different values. Same cause as above, one layer earlier. |
| `domain not configured -> 444` (`WARN`, with `sni=` and `host=`) | The request reached HTTP, but the name it carried has no routing entry and there is no `default` catch-all. A `Host` that differs from the certificate's name is the usual cause; otherwise add the domain. |
| `no SNI and no request authority -> 444` (`WARN`) | Neither layer named a host. Usually a health check that dialled the IP directly; give it a `Host` header or use the reserved service domain. |
| `upstream request failed` (`WARN`, with `status=`, `backend=`, `error=`) | The request ended with a 5xx, and this line follows the access line for it. `error=` is the upstream text when the proxy produced the failure, `-` when the backend answered the 5xx itself; `request_id=` joins it to the access line and to whatever the backend logged. |
| `backend request failed` (`ERROR`, with `backend=` and `error=`) / `backend request timed out` (`ERROR`, with `timeout_secs=`) | The proxy synthesized a `502` / `504`. A connection error points at the member's address or refusal; a timeout means it did not answer within `--backend-timeout-secs`. With `upstreams`, these are also the failures that park a member. |
| `health check: cannot build the backend client; stopping probes for this group` (`ERROR`) | The group's `upstream_tls` material could not be read when the probe client was built, so probing stops for that group until the next reload. Check `trusted_ca`, `client_cert` and `client_key`. |
| `access denied` (`WARN`, with `reason=` and `status=`) | A location's `allow`/`deny`, basic auth or body cap rejected the request before forwarding. `reason=` says which. |
| reload failed with `stage="config parse"` | The new YAML did not parse or validate; the old config keeps serving. A parse error's `error=` begins with `<path>:<line>:<column>:`, a validation error is prefixed with `<path>:` and lists every problem it found. Fix it, then run `--validate` before the next `SIGHUP`. |
| reload failed with `stage="cert load"` | A certificate or key in the new config is missing or unreadable by the service user. Nothing was swapped; `--validate` reproduces it. |
| `failed to bind control socket; continuing without it` (`WARN`) | The socket path is not writable. Under the shipped unit, `ProtectSystem=strict` makes `/run` read-only, and `RuntimeDirectory=cauterp` is what lets systemd create `/run/cauterp` owned by the service user. A custom `--control-socket` needs a writable directory of its own. |
| `served certificate is EXPIRED; clients will reject it` (`ERROR`) | Nothing to fix in the daemon: renew the certificate, then `SIGHUP`. Until then every client that validates the chain fails the handshake. |
| `certificate renewed on disk; reload or restart required to serve the new cert` (`WARN`) | The renewal hook did not reload the daemon. Run `systemctl reload cauterp`. |
| startup fatal `cannot create log directory ...` | `--log-dir` is missing or owned by root; the message prints the exact `install -d` for the service user. |
