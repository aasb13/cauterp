# Rate limiting and connection limits

cauterp has no authentication, so the only thing between a single client and
every worker in the process is admission control. This page documents the two
knobs that provide it: process/client concurrency caps in a top-level `limits`
section, and nginx-style `limit_req` rate limits per location.

## Schema

```yaml
limits:                          # top-level, optional
  max_connections: 5000          # concurrent in-flight requests, process-wide
  connections_per_ip: 200        # concurrent in-flight requests per client IP
  rate:                          # optional global token bucket per client IP
    rps: 100
    burst: 200

domains:
  - name: api.example.com
    locations:
      - path: /api
        proxy_pass: "http://127.0.0.1:5000"
        limit_req:
          rps: 20
          burst: 40
          key: ip                # ip (default) | domain | location
          status: 429            # 429 (default) | 503
```

Every field is optional and independent. With no `limits` section and no
`limit_req` on any location, behaviour is exactly what it was before these
options existed.

## Concurrency caps

`max_connections` and `connections_per_ip` count **concurrent in-flight
requests**, not TCP connections: two keep-alive requests on one socket are
counted one at a time, and an HTTP/2 connection carrying ten concurrent streams
counts ten. Both are implemented with `tokio::sync::Semaphore`, and admission is
non-blocking (`try_acquire_owned`): a request that cannot be admitted is
rejected immediately rather than queued, so a flood cannot turn into a pile of
suspended futures holding memory.

A permit is held for the life of the request as the proxy sees it — from
admission until the backend's response headers are ready — and released by
`Drop` on every exit path, including the 444 rejections and backend errors.

> **Limitation.** The permit is released when response headers are ready, not
> when the (possibly streamed) response body finishes. Long downloads therefore
> stop occupying a connection slot once the backend starts answering; the
> streaming phase is bounded by the body idle timeout instead. Extending the
> permit into the body is a change to the response-staging path, which this
> feature deliberately does not touch.

## Rate limits

Two kinds of token bucket exist, both refilled lazily from `Instant` on each
lookup — `tokens = min(burst, tokens + elapsed × rps)` — so no timer, sweeper
task, or background thread is involved and an idle client's bucket costs
nothing but an entry in a map.

- `limits.rate` is a **per-client-IP** bucket applied at admission, before the
  request is routed (so it covers unknown hosts, `444`s and `return` locations
  too).
- A location's `limit_req` is applied once the request has matched that
  location, i.e. only for traffic that location actually serves.

`key` decides what a location's counter is partitioned by:

| `key`      | bucket per                                  | use it for                                        |
| ---------- | ------------------------------------------- | ------------------------------------------------- |
| `ip`       | (location, client IP) — the default         | normal per-client fairness                        |
| `domain`   | (location, requested `Host`)                | catching many clients sharing one hostname        |
| `location` | the location, all clients and hosts alike   | a bulkhead in front of one expensive location     |

`domain` matters for the `default` catch-all, where one location block serves
many hostnames: with `key: domain`, each served hostname gets its own bucket.

Two different limits never share buckets: each bucket key is namespaced by the
configured block the location belongs to (the domain name, or `<default>`) plus
the location's configured path prefix. The **request path is never part of a
key** — an attacker controls it, so keying on it would let `GET /a`, `GET /b`,
… mint unbounded buckets. Cardinality is bounded by the config and by the number
of distinct client IPs.

## Rejections

| situation                     | status | headers                                  |
| ----------------------------- | ------ | ---------------------------------------- |
| `limit_req` / `limits.rate`   | 429 (or the location's `status`) | `Retry-After: 1`, empty body |
| `max_connections` / `connections_per_ip` | 503 | `Retry-After: 1`, `Connection: close`, empty body |

Every rejection logs one WARN line carrying the bucket key and the limit
(`rps`/`burst`, or the configured cap), and — like the other early exits — it
produces **no access-log entry**.

## Memory bounds

Buckets live in 16 shards (`std::sync::Mutex` each) with a hard cap of 100 000
entries process-wide, i.e. 6 250 per shard. When a shard is full, inserting a
new key evicts that shard's least recently used bucket. Eviction is what makes a
source-IP flood harmless: the map thrashes instead of growing, and the buckets
that survive are the ones being used.

Per-IP concurrency semaphores are similarly capped at 8 192 keys (512 per
shard); an eviction prefers a semaphore with all its permits returned, so a
client's slot is never revoked while it is holding one.

## Reload behaviour

`SIGHUP` (or `systemctl reload cauterp`) rebuilds the whole limiter from the
new config and swaps it atomically with the routing table. That means:

- a reload **resets every counter**: existing bucket levels and in-flight
  concurrency accounting start from zero;
- a reload can therefore be used to raise a client's budget, and equally means
  a reload during an attack lets the attacker start over;
- a reload that fails to parse swaps nothing, so the previous limits (and their
  current counts) stay in effect, like every other part of the config.

## What this does not do

- **No per-client authentication or quota.** A source IP is the only identity:
  a client behind CGNAT shares a bucket with everyone else behind it, and a
  client with many addresses gets many buckets.
- **No `X-Forwarded-For` awareness.** The client is the TCP peer, or the
  PROXY-protocol source when that mode is enabled; a header claiming another
  address is ignored (and overwritten on the way to the backend).
- **No per-domain limits on the reserved `service` route's content beyond the
  global ones.** The `service` locations are not `locations` blocks, so they
  carry no `limit_req`; they are still subject to `limits`.
- **No slow-client accounting.** Rate limits are charged on request *starts*;
  the body idle timeout, not this feature, bounds a client that dribbles a body.
