# Access control

Per-location access control for cauterp: source allow/deny rules, HTTP basic
auth, a request-body cap, and response headers — plus the real-client-IP
resolution all of them match on. Everything is configured on a `locations`
entry, so it applies with the same longest-prefix match that selects the
backend, and it applies to `return` locations as well as `proxy_pass` ones.

```yaml
trusted_proxies: ["127.0.0.1/32", "::1/128"]   # top-level, optional
domains:
  - name: app.example.com
    locations:
      - path: /admin
        proxy_pass: "http://127.0.0.1:9000"
        allow: ["10.0.0.0/8", "192.168.1.0/24", "2001:db8::/32"]
        deny: ["all"]
        basic_auth:
          realm: "admin"
          users_file: /etc/cauterp/users
        max_body_bytes: 1048576
        add_header:
          X-Frame-Options: DENY
```

Every directive is optional and any combination is valid. A location that
configures none of them behaves exactly as before.

## Evaluation order

`allow`/`deny` first, then `basic_auth`, then `max_body_bytes`. A denied
request learns nothing about the credentials, and an unauthenticated client
learns nothing about the body cap. The checks run after the location is
selected and before the request is forwarded, and — importantly — before the
`X-Forwarded-*` strip, so the client chain is still visible to the
trusted-proxy walk described below.

A rejection is deliberately bare: `403`, `401`, or `413` with an empty body
(the `401` carries `WWW-Authenticate: Basic realm="<realm>"`) and one WARN
line naming the domain, path, client IP, and reason. Like `return`, a rejected
request produces no access-log entry.

## `allow` / `deny`

nginx's access-module semantics:

- Rules from both lists are matched in **config order**: the YAML keys are
  flattened into one ordered list in the order they appear in the file, and the
  entries inside a list keep their own order.
- The **first matching rule wins**. A source that matches no rule is allowed.
- `all` matches every source, including a request whose client address could
  not be determined.
- Entries are `addr/prefix` CIDRs. Host bits past the prefix are ignored
  (`10.0.0.1/8` is `10.0.0.0/8`), `/0` matches a whole address family, and a
  prefix longer than the address width is a config error. IPv4 and IPv6 rules
  are distinct; a v4-mapped-v6 peer (`::ffff:10.0.0.1`, what a dual-stack
  listener reports for a v4 client) is matched as the v4 address it is.

Ordering across the two keys is the whole point. `allow` the LAN followed by
`deny: ["all"]` is an allowlist; the reverse order never denies anything.

```yaml
allow: ["10.0.0.0/8", "192.168.1.0/24"]
deny: ["all"]
```

## Real client IP and `trusted_proxies`

Rules match the **real** client, not the TCP peer. `real_client_ip` (also used
by the rate limiter, so both always agree on who the client is) resolves it as:

1. Start from the peer address — the PROXY-protocol address when that layer
   parsed a header, otherwise the TCP peer.
2. If the peer is inside `trusted_proxies`, walk `X-Forwarded-For` from the
   **right** and take the first hop that is not itself a trusted proxy (nginx
   `real_ip_recursive`).
3. Otherwise the peer address is the client. This is the default: without
   `trusted_proxies`, `X-Forwarded-For` is client-controlled and is ignored
   entirely, so behaviour is identical to a proxy without this feature.

The walk fails closed. A hop that does not parse as an IP address ends it and
the peer address is used; a chain in which every hop is trusted also falls back
to the peer, since such a chain names nobody the proxy could not already see.

`trusted_proxies` is read at startup and on SIGHUP like the rest of the config.
Keep it as narrow as the load balancer in front of you: every address listed
here can name its own client.

## `basic_auth`

```yaml
basic_auth:
  realm: "admin"
  users_file: /etc/cauterp/users
```

The users file is `user:secret` lines; blank lines and lines starting with `#`
are ignored. `secret` is either:

- a 64-digit hex SHA-256 of the password (lower or upper case hex), or
- `{plain}<password>` — **for testing only**. The plaintext is hashed at load
  and never kept in memory, but the file on disk is readable by anyone who can
  read it, which defeats the point on a real system.

Duplicates, an empty name or secret, a malformed hex digest, and a missing or
unreadable file are all config errors: the proxy refuses to start (or to
reload) rather than silently denying everyone. A users file with no entries is
also a config error for the same reason.

The file is read on every config load, so `SIGHUP` re-reads it — adding or
removing a user needs a reload, not a restart.

Credentials are compared in constant time: the supplied username and secret are
SHA-256'd and compared against stored digests of the same width
(`subtle::ConstantTimeEq`), and every user is visited with the results combined
bitwise, so timing reveals neither the outcome nor which username exists.

## `max_body_bytes`

A hard cap on the request body for that location. Two halves:

- A declared `Content-Length` above the cap is rejected with `413` before
  anything is forwarded.
- A body the framing does not bound (a chunked upload) is wrapped in a counting
  limiter that errors as soon as the cap is crossed, so the backend sees the
  upload abort mid-stream.

`0` means "no body": any request that declares one is rejected, while a request
with no body still passes. The process-wide `BodyLimitLayer`
(`--max-request-body-bytes`) still applies everywhere as an outer bound — a
location cap can only be tighter, which is the useful direction.

## `add_header`

A mapping of header name to value, applied to **every** response the location
produces: proxied responses, `return`, the `401`/`403`/`413` denials, and the
`502`/`504` errors. Values are inserted, not appended, so a configured header
always **overwrites** the backend's value of the same name — which is what
makes it usable for policy headers such as `X-Frame-Options` that a backend
must not be able to weaken.

`Connection`, `Content-Length`, and `Transfer-Encoding` are rejected at config
load: setting them from config would desynchronise the message body.
