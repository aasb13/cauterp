# Observability: `/metrics`, `/health` and `/status`

Before this surface existed, a running cauterp was opaque: the access log says
what one request did, but nothing says how many requests a domain is taking, how
many are being rejected, how long a backend is really taking, or whether a config
reload has been failing for a week. These endpoints are that signal, in a form a
scraper can rate rather than a form a human has to grep.

They are served by the proxy itself on the reserved `service` domain — the same
domain that used to answer every path with a hello page — and are never
forwarded to a backend.

## Schema

```yaml
service:
  name: status.example.com     # the reserved domain (needs a cert, as always)
  reserve_default: false
  metrics: true                # serve /metrics and /status; default true
  metrics_path: /metrics       # default
  health_path: /health         # default
```

`metrics: false` turns off `/metrics` and `/status` together. `/health` is served
regardless: a liveness probe is not an information leak, and a deploy that wants
the proxy probed should still get an honest answer.

`metrics_path` and `health_path` must start with `/` and may not be `/` (the
hello page) or `/status` (the fixed JSON path), nor equal each other; config
load rejects all of those, so the routing decision in `serve_reserved` is
unambiguous.

## Endpoints

Only on the reserved service domain. A proxied domain's `/metrics` is still
forwarded to its backend — the proxy must never shadow an application's own
metrics endpoint.

| Path | Method | Response |
| --- | --- | --- |
| `/health` | GET | `200`, `text/plain`, body `ok\n` |
| `/metrics` | GET | `200`, `text/plain; version=0.0.4`, Prometheus text exposition |
| `/status` | GET | `200`, `application/json`, compact summary |
| `/` | GET | `200`, the hello page |
| anything else | GET | `404`, empty |
| a configured path | other | `405`, `Allow: GET` |

All of them are `cache-control: no-store`: a scrape or a probe must see this
instant, not a proxy in front of it.

`/status` is a small flat object:

```json
{
  "version": "0.1.0",
  "uptime_seconds": 3612.412,
  "started_at": "2026-11-28T09:14:02Z",
  "requests_total": 910234,
  "errors_total": 118,
  "domains": { "app.example.com": 902110, "api.example.com": 8100, "(unmatched)": 24 }
}
```

`errors_total` is refused requests plus backend failures the client saw
(`connect`, `timeout`, `status_5xx`). A recovered `stale_retry` is not an error —
the client got its answer.

## Metrics

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `cauterp_build_info` | gauge | `version` | Always `1`; the version is the label. |
| `cauterp_uptime_seconds` | gauge | — | Seconds since the process started. |
| `cauterp_active_requests` | gauge | — | Requests currently in flight. |
| `cauterp_requests_total` | counter | `domain`, `method`, `status` | Every request the proxy finished, however it answered. |
| `cauterp_responses_total` | counter | `domain`, `class` | The same requests, by status class (`1xx`…`5xx`). |
| `cauterp_response_bytes_total` | counter | `domain` | Response body bytes actually streamed to clients. |
| `cauterp_request_duration_seconds` | histogram | `domain` | Time from request to response headers. |
| `cauterp_upstream_errors_total` | counter | `domain`, `kind` | Backend failures: `connect`, `timeout`, `stale_retry`, `status_5xx`. |
| `cauterp_rejected_total` | counter | `reason` | Requests refused before routing. |
| `cauterp_config_reloads_total` | counter | `result` | SIGHUP reloads: `ok`, `failed`. |

Histogram buckets: `0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5,
5, 10` seconds, plus `+Inf`. The exposition renders them cumulatively, as the
format requires; the stored counters are per bucket.

`cauterp_rejected_total{reason}` values: `sni_host_mismatch` (the TLS SNI and the
HTTP `Host`/`:authority` disagree), `unknown_domain`, `no_sni`, and — for the
access-control work that has not landed yet — `rate_limit`, `denied`, `auth`.
Those three are always exported (as zero) so a dashboard query does not have to
change when access control arrives.

## What is deliberately not a label

Cardinality is the whole game in a proxy: one label taken from the request is a
series a client can mint for free. So:

- **No path, ever.** `/metrics` reports per domain, not per URL.
- **No raw `Host`.** Domains are interned to a dense index at config load and
  the index is carried in the routing table, so the request path never hashes a
  hostname. The label is one of the configured names, `(unmatched)` for the
  catch-all and for every rejection, or `(overflow)` once a process has seen
  more than 256 distinct domains across its lifetime of config reloads.
- **Methods are normalised**: `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `OPTIONS`,
  `PATCH`, `TRACE`, `CONNECT`, and `OTHER` for anything else. HTTP methods are
  case-sensitive tokens, so `get` is `OTHER`.
- **Statuses are three-digit codes** and are stored by number; a code outside
  `100..=599` is not recorded at all (rama's HTTP layer cannot produce one).
- A domain with no recorded activity contributes no series at all, which keeps
  the scrape of a many-domain proxy readable.

Rejected requests are attributed to `(unmatched)`: a 444 never reaches a
backend, so charging it to a hostname the client merely claimed would let a scan
of random `Host` values distort a configured domain's numbers.

## What the numbers mean precisely

- `cauterp_request_duration_seconds` measures **time to response headers**. A
  long download is one fast observation plus a long body; the body itself is
  measured by `cauterp_response_bytes_total` when it ends.
- `cauterp_response_bytes_total` counts body bytes as they are handed to the
  client, via the same counting wrapper the access log uses — so a chunked or
  streamed response contributes its real size, not its (absent)
  `Content-Length`.
- `cauterp_upstream_errors_total{kind="status_5xx"}` counts a 5xx the backend
  produced. The proxy's own 502/504 are `connect` / `timeout` respectively, and
  are also visible in `cauterp_requests_total` by status.
- Counters are process-wide and reset on restart. `cauterp_uptime_seconds` is
  there to make that obvious rather than surprising.

## Operational notes

- `/metrics` is not authenticated. It is reachable from whatever can reach the
  reserved domain, so do not put that name in public DNS unless you mean it; the
  labels expose domain names and request counts, nothing about paths, clients,
  or certificate material.
- Scraping costs one snapshot copy plus a string render per request. At ordinary
  scrape intervals (15–60s) that is nothing; it is not a hot path.
- A SIGHUP that fails to load the new config answers the old one, counts
  `cauterp_config_reloads_total{result="failed"}`, and leaves the counters
  untouched — the reload is still all-or-nothing.
