# Access log

cauterp writes one access line per *proxied* request (a request that reached a
backend, including the `502`/`504` the proxy synthesises itself) once the
response body has finished streaming — so `bytes` is what actually crossed the
wire and the request time includes the body transfer, not just the headers.
Rejected requests (`444`) never reach the access log; they are WARN lines on the
error log.

Three facts are new to this version: every line carries a **request id**, the
upstream exchange is recorded (**status, header time, total time, retries**), and
the TLS **version and JA3/JA4** of the connection that carried the request are on
the line. `--log-format combined` produces Apache lines for the tooling people
point at these files.

## Request ids

The proxy reads `X-Request-ID` from the client request:

- Accepted **as-is** when it is 8–64 characters of `[A-Za-z0-9._-]`. That is the
  usual shape of an id from an edge proxy or a client library.
- Otherwise **replaced** with a minted id of the form `<epoch-seconds-in-hex>-<counter>`
  (e.g. `68a1b2c3-1e`). A rejected value is never forwarded or logged: an id
  containing spaces, quotes or control characters is the one field a client could
  use to split or forge access-log lines.

The id is then written onto the request sent to the backend (`X-Request-ID`) and
echoed on the response — proxied, `502`/`504`, and `444` alike — so a client or an
operator can quote it. The same id appears on the access line and on the error
line when the upstream failed.

## Formats

`--log-format` (or `LOG_FORMAT`) selects the access-line shape. The error log
follows `json` only; it is plain text otherwise.

### `text` (default)

```
request remote_addr=Some(203.0.113.7) method=GET path=/a/b domain=example.local backend=127.0.0.1:8080 status=200 bytes=512 duration_ms=12.345 referer=- user_agent=curl/8.5.0 request_id=68a1b2c3-1 upstream_status=200 upstream_ms=4 upstream_headers_ms=1 retries=0 tls_version=TLSv1.3 ja3=a1b2c3... ja4=t13d1516h2_...
```

`remote_addr` is the client IP actually used: the PROXY-protocol address when
`--proxy-protocol` is on and a header was present, else the TCP peer. `-` marks
an absent value.

### `json`

The same fields as one JSON object per request, for log aggregation:

```json
{"timestamp":"2026-11-28T22:47:31.123456Z","level":"INFO","fields":{"message":"request","remote_addr":"Some(203.0.113.7)","method":"GET","path":"/a/b","domain":"example.local","backend":"127.0.0.1:8080","status":200,"bytes":512,"duration_ms":"12.345","referer":"-","user_agent":"curl/8.5.0","request_id":"68a1b2c3-1","upstream_status":200,"upstream_ms":4,"upstream_headers_ms":1,"retries":0,"tls_version":"TLSv1.3","ja3":"a1b2c3...","ja4":"t13d1516h2_..."},"target":"cauterp::access"}
```

### `combined`

Apache/NCSA common-log line, extended with referer and user agent and followed by
three extra fields:

```
203.0.113.7 - - [28/Nov/2026:22:47:31 +0000] "GET /a/b?c=1 HTTP/1.1" 200 512 "https://ref.example/" "curl/8.5.0" 12 4 68a1b2c3-1
```

Field order: client IP (`%h`), ident, user, UTC timestamp, `"METHOD target
HTTP/x.y"` (the target is origin-form and keeps the query), status, body bytes,
`"referer"`, `"user-agent"`, then `request_ms`, `upstream_ms` and `request_id`.
Absent values are `-`; quotes and backslashes inside the target, referer and user
agent are backslash-escaped. The three trailing fields are what `goaccess` and
`awstats` ignore; their standard fields sit exactly where they expect them.

The timestamp is always UTC — the `+0000` is literal, not the host's offset — so a
file read on any machine sorts correctly.

## Upstream facts

| field                | meaning                                                                 |
| -------------------- | ----------------------------------------------------------------------- |
| `upstream_status`    | status the backend answered with; `-` when the proxy synthesised 502/504 |
| `upstream_headers`   | dispatch to backend response headers (`$upstream_header_time`)           |
| `upstream`           | dispatch to the last upstream body byte (`$upstream_response_time`)      |
| `retries`            | 1 when a stale pooled connection was retried on a fresh one              |
| `tls_version`        | negotiated protocol version of the client connection                     |
| `ja3` / `ja4`        | ClientHello fingerprints, identical to the per-connection TLS log line    |

Timings are rounded to whole milliseconds; `duration_ms` keeps three decimals so
a fast local request does not collapse to `0`. `upstream_ms` ends when the last
upstream frame is pulled, not when the client finishes reading — a slow client
does not inflate it. A body dropped mid-transfer (client gone) reports header
time, the last moment the upstream is known to have moved.

The JA3/JA4 hashes are recomputed from the ClientHello rama caches on the request,
with the negotiated version left unknown exactly as the per-connection line does,
so `grep` on either log finds the other.

## Error pairing

A 5xx access line is followed by a WARN on the error log carrying the same
request id and the upstream error text:

```
WARN upstream request failed request_id=68a1b2c3-1 domain=example.local backend=127.0.0.1:8080 status=502 error=connection refused
```

So `journalctl -u cauterp -g 68a1b2c3-1` yields the access line, the reason, and
anything the backend logged under the id it received.

## Archival and retention

A single background task wakes hourly, gzips each `access.log.*`/`error.log.*`
file whose date suffix is not today, then deletes **archives** (`*.gz`) whose
date suffix is `--log-retain-days` (default 14) or more days old. `0` keeps
archives forever. Uncompressed files are never deleted.

## Reading them

```sh
# requests that failed upstream in a combined-format file (field 9 is the status)
grep '" 5[0-9][0-9] ' /var/log/cauterp/access.log.* | cut -d' ' -f1,9

# goaccess against the combined format
goaccess /var/log/cauterp/access.log.* --log-format=COMBINED

# one request's whole story, in any format
journalctl -u cauterp -g 68a1b2c3-1
```
