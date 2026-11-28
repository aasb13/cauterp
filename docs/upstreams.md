# Upstream groups

A `location` can forward to more than one backend, balance across them, retry a
failed request on another member, and speak TLS to the member with its own trust
and identity settings. The single-backend `proxy_pass` still works exactly as
before: it is the one-member form of a group, so it shares the same send path,
the same retry rules and the same passive health.

```yaml
locations:
  - path: /
    upstreams:                       # alternative to a single proxy_pass; 1..n members
      - proxy_pass: "http://10.0.0.1:8080"
        weight: 3                    # default 1
      - proxy_pass: "https://10.0.0.2:8443"
    strategy: round_robin            # round_robin (default) | least_conn | ip_hash
    retries: 1                       # default 0, max 5
    health_check:                    # optional: probe the members yourself
      path: /healthz                 # default "/"
      interval: 5                    # seconds between rounds, default 5
      timeout: 2                     # seconds per probe, default 2
      unhealthy_after: 3             # consecutive failures before parking, default 3
    upstream_tls:                    # only valid when some member is https://
      verify: true                   # default true
      trusted_ca: /etc/cauterp/ca.pem  # additive to the system roots
      server_name: backend.internal
      client_cert: /etc/cauterp/client.pem
      client_key: /etc/cauterp/client.key
```

Exactly one of `proxy_pass`, `upstreams` and `return` may appear per location.
`strategy`, `retries` and `upstream_tls` belong to an upstream location and are
rejected on a `return` location rather than silently ignored. `health_check`
goes further and demands `upstreams`: beside a single `proxy_pass`, a `return`
or a `root` there is no group to probe, so the table is a config error.

## Balancing

| Strategy | How a member is chosen |
| --- | --- |
| `round_robin` (default) | Rotates through a cycle whose length is the total weight; a member with `weight: 3` takes three positions of every four. Members that are parked drop out of the cycle. |
| `least_conn` | The member with the fewest requests in flight. Ties go to the heavier member, then to the earlier one in the list. |
| `ip_hash` | FNV-1a over the client IP and the public domain, modulo the total weight. One client sticks to one member for as long as the member list is unchanged. No session table exists to grow or to lose. |

Selection state — the round-robin cursor, the per-member in-flight counts, and
each member's health record — lives with the group. A SIGHUP reload rebuilds the
routing table from the new config, so a reload starts that state fresh, which is
the honest outcome: health observed under the old config says nothing about the
new one.

`ip_hash` needs a client address. When a connection carries none (no PROXY
header and no peer address), that request falls back to round robin instead of
pinning every such client to one member.

## Retries

`retries` is the number of *extra* attempts, each on a member this request has
not already tried, and each recorded against the member that failed.

A retry happens only when both hold:

- **The failure is a transport failure.** The request provably never produced a
  response: the connection was closed under it (`ConnectionReset`,
  `BrokenPipe`, `UnexpectedEof`, a closed/incomplete HTTP message) or could not
  be established (`ConnectionRefused`, a connect `TimedOut`). A malformed
  response, a body error or an unexpected status is a real backend fault and
  becomes a 502/504 instead.
- **The request is replayable.** The method is idempotent (`GET`, `HEAD`,
  `OPTIONS`, `TRACE`) and the body already complete, so sending it again cannot
  duplicate a side effect at the backend. A `POST` is never replayed, however
  many retries are configured.

A response that has started streaming is never retried: the attempt ends when
response *headers* arrive, so a failure after that point is the body stream's
problem, not a retry decision.

The configured `--backend-timeout-secs` is the budget for the whole attempt
sequence, not per attempt — retries cannot multiply how long a client waits.

### The stale-connection replay is separate

A pooled connection can be closed by the backend while it sits idle, and the
proxy only finds out when the next request is written to it. That is a keepalive
artifact, not a backend fault, so the request is replayed once on a fresh
connection to the *same* member regardless of `retries` — which is why a routine
backend restart does not turn into a 502 with the default configuration. Such a
failure does not count against the member's health.

## Health

One record per member, written from two directions: the requests a member is
asked to serve, and — only when the location configures `health_check` — the
probe loop cauterp runs itself. Both feed the same streak and the same park, so
`least_conn` and the other strategies never see two competing opinions about one
member.

### Passive: judged by real requests

Without a `health_check`, cauterp sends no traffic of its own: a member is judged
only by the requests it is asked to serve.

- Three consecutive transport failures park a member. A parked member is skipped
  by every selection strategy.
- A park lasts 1s and doubles with each consecutive park — 1s, 2s, 4s, 8s, 16s,
  30s, 30s. One successful response resets the member completely: no park, no
  streak, next park starts at 1s again.
- If every member is parked, the request is still served: the group uses the
  member with the fewest lifetime failures (ties: heavier member, then earlier
  member). Answering 502 while a possibly-healthy backend exists is worse than
  trying it.

### Active: `health_check`

With `health_check` configured, one background loop per group probes every member
of the group on its own address, one round every `interval` seconds:

| Probe outcome | Effect |
| --- | --- |
| 2xx or 3xx | A pass. Clears the streak, the park level and any park — the same `note_success` path a completed request takes, so one good probe resets the member exactly like one good request. |
| Transport error, deadline miss (`timeout`), or any 4xx/5xx | A failure. Advances the shared streak; at `unhealthy_after` consecutive failures the member is parked. |

A 404 at the health path is a misconfiguration, not health, which is why only
2xx and 3xx pass. nginx's default `match` says the same thing.

A probe-driven park lasts exactly one interval (`parked_until = now + interval`),
not the passive 1s..30s doubling: the loop is its own clock and re-tests the
member at its next round, so a longer park would be dead time and a shorter one
would prove nothing. While parked, the member is skipped by every strategy; the
next round either clears it with a pass or parks it again.

Probes go through the group's own client, so an `https://` member is probed with
that group's `upstream_tls` settings. Each request is a plain `GET` on the
member's authority with a cauterp `User-Agent`, and rounds are sequential — a
slow member delays the round rather than stacking probes on top of each other.

The loops belong to the config generation that created them: a `SIGHUP` reload
builds a new routing table, and the old generation's loops exit when their group
disappears with it. Nothing has to be cancelled, and no probe from the old config
can park a member of the new one.

The access log's `backend` field always names the member the response came from
(or the last member tried, for a 502/504). Probes never produce an access line:
they are the proxy's own traffic, not a client request.

## Backend TLS

`upstream_tls` applies to the whole group and only to its `https://` members; a
table on a group with no `https://` member is a config error.

- `verify` (default `true`) — verify the member's certificate chain and name.
  Setting `false` is for a lab backend with a self-signed certificate, and it
  cannot be combined with `trusted_ca`: adding trust anchors while verifying
  nothing is a contradiction.
- `trusted_ca` — a PEM file of additional trust anchors, *additive* to the
  system roots. For an internal CA; a backend with a public certificate needs
  nothing here.
- `server_name` — the SNI (and certificate name) to present, for a backend
  reached by IP or by a name that is not the one in its certificate. Validated
  as a hostname at config load.
- `client_cert` / `client_key` — a PEM certificate chain and its private key for
  mutual TLS. They must be set together.

A group that configures none of these uses the process-wide pooled client, so
plain `http://` traffic and default-`https://` traffic keep sharing one
connection pool. A group that configures any of them gets its own pooled client,
built once on first use: a pool keys connections by authority alone, so a
connection built with one TLS configuration must never be handed to a request
that asked for another.

The PEM files are read when that client is built — the first request that
reaches the group — not when the config is parsed, because `--validate` and
config parsing must not construct HTTP clients. A wrong path is therefore a 502
plus an `ERROR` log naming the file, not a startup failure. `--validate` does
reject the shape: empty paths, half a client certificate, a `trusted_ca` without
verification, a malformed `server_name`, and an `upstream_tls` table on a group
with no `https://` member.
