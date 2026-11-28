# Frontend TLS: wildcard SNI and per-domain policy

How the port-443 listener picks a certificate and a TLS policy for each
ClientHello, and what is rejected outright. The fail-closed rules from
`README.md` are unchanged: this document only describes what can now be
configured, and what it still refuses.

## Schema

Everything is optional; an entry with no `tls` block behaves exactly as it did
before these options existed.

```yaml
domains:
  - name: "*.example.com"          # wildcard: exactly one label
    cert_path: /etc/cauterp/wild.pem
    key_path: /etc/cauterp/wild.key
    tls:
      min_version: "1.2"           # "1.2" (default) | "1.3"
      alpn: ["h2", "http/1.1"]     # default; the only supported values
      client_auth: require         # none (default) | request | require
      client_ca: /etc/cauterp/client-ca.pem
```

`min_version` and `alpn` are validated at config parse time, so a typo fails
`--validate` and refuses the reload. `client_ca` must be set exactly when
`client_auth` is not `none`; a CA with `client_auth: none` is an error rather
than a silent no-op, because that config looks mTLS-protected and is not.

## Wildcard patterns

A pattern is `*.` followed by at least two labels. `*` matches exactly one
label:

| pattern         | `example.com` | `a.example.com` | `a.b.example.com` |
| --------------- | ------------- | --------------- | ----------------- |
| `*.example.com` | no            | yes             | no                |

Two patterns may both match — `*.example.com` and `*.eu.example.com` for
`a.eu.example.com` — and the longest suffix wins. An exact configured name
always beats any pattern, so a specific host can carry its own certificate
beside a wildcard that also covers it. Matching is ASCII case-insensitive; the
request's own SNI and `Host` are never rewritten.

Rejected at config load: `*example.com` (`*` must be a whole label),
`a.*.com` (middle wildcard), `*.com` (one-label suffix — it would claim a whole
TLD), empty labels, labels over 63 characters, characters outside
`[A-Za-z0-9_-]`, and duplicate patterns (the duplicate check runs on the
canonical lowercase, dot-stripped name, so `*.Example.COM.` collides with
`*.example.com`).

The HTTP routing table resolves with the identical precedence. A request that
terminated TLS on a wildcard certificate therefore reaches that pattern's
`locations` instead of being refused with `444` for lack of an exact entry.
SNI/`Host` **equality** is still compared on the two exact request values, so
the anti-smuggling rule is unaffected: a wildcard certificate never makes two
different host names interchangeable. A refusal of this kind writes no HTTP
bytes at all — the connection is closed below the HTTP stack, with a TLS
`close_notify` on this transport and then EOF.

## Per-domain TLS policy

Each domain gets its own pre-built `rustls::ServerConfig`, so the protocol
version, ALPN list and client-auth mode are chosen by the SNI that selected the
certificate — not by a process-wide setting.

- `min_version: "1.3"` restricts the handshake to TLS 1.3. `"1.2"` (the
  default) accepts TLS 1.2 and 1.3.
- `alpn` must be a non-empty list of `h2` and/or `http/1.1`, without repeats, in
  preference order. There is no HTTP/3 listener, so `h3` is not accepted;
  advertising it would make clients fail over from a protocol cauterp cannot
  speak. An empty list is rejected because it means "advertise nothing", which
  no client interprets the way an operator would expect.
- `client_auth: request` asks for a client certificate and verifies one that is
  presented, but accepts a client that presents none.
- `client_auth: require` aborts the handshake when no certificate verifies
  against `client_ca`. No HTTP request is read and no HTTP error is returned:
  the client sees a TLS alert.

The reserved `service` domain and the `default` catch-all have no `tls` block;
they always use the process default (TLS 1.2 minimum, `h2`/`http/1.1`, no client
auth).

## Load-time verification

Every certificate and key is checked when it is loaded — at startup, on
`--validate`, and on every SIGHUP reload. A failure is a hard error, and on
reload it swaps nothing (the old config and certs keep serving).

- **Key matches certificate.** The DER SubjectPublicKeyInfo derived from the
  private key must equal the leaf certificate's, byte for byte. A mismatch
  would otherwise load fine and then abort every handshake for that domain,
  which reads as "the site is down" rather than "the config is wrong".
- **Certificate covers the configured name.** The leaf's `subjectAltName` DNS
  entries must include the configured name. For an exact rule, a wildcard SAN
  entry that matches it also counts (one wildcard cert, several exact rules).
  For a wildcard rule, the entry must be the pattern itself. A cert for
  `a.example.com` configured under `*.example.com` is rejected: it cannot serve
  the other subdomains the rule claims.

`subjectAltName` only; the `commonName` is ignored, as clients ignore it.

## Hot reload

Certificates, TLS options and wildcard patterns are all part of the SIGHUP
snapshot. `systemctl reload cauterp` re-reads `config.yaml` and every cert and
key, rebuilds all per-domain configs, and swaps them atomically. New handshakes
see the new policy immediately; established connections keep theirs.
