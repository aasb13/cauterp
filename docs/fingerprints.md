# TLS and HTTP/2 fingerprints

Every TLS connection to :443 is fingerprinted from its ClientHello, before a
certificate is chosen and before any HTTP request exists, and accepted HTTP/2
requests additionally get an Akamai h2 fingerprint. This page says what
those values are made of, what the log lines look like, how to use them, and
where their authority ends: it describes a logging feature, not a control.

## What is captured, and when

| Signal | Layer | Computed for | Emitted on |
| --- | --- | --- | --- |
| JA3 (raw + md5) | TLS | every parsed ClientHello on :443 | `tls clienthello fingerprint`, one line per connection |
| JA4 (raw + truncated SHA-256) | TLS | every parsed ClientHello on :443 | the same line |
| PeetPrint (raw + md5) | TLS | every parsed ClientHello on :443 | the same line |
| Akamai h2 (raw + md5) | HTTP/2 | accepted HTTP/2 requests on a routed domain | `h2 fingerprint`, one line per request |
| JA3, JA4 hashes | TLS | proxied requests | the access line, as `ja3=` / `ja4=` |

Inclusion is the point of the TLS half: a connection whose SNI names no
configured domain, one with no SNI at all, and one aborted by
`client_auth: require` are all fingerprinted, because the ClientHello is read
before any of those decisions. A scan of random hostnames therefore leaves one
line per attempt rather than silence.

The h2 fingerprint is the opposite case. It is derived from HTTP/2 frames, so it
can only exist for a request that finished the handshake, passed admission, and
was routed to a `domains` entry or the `default` catch-all. A `444`, a
rate-limit rejection and a request for the reserved `service` domain produce no
h2 line. HTTP/1.1 has no SETTINGS frame and never produces one either.

The :80 listener serves a plain redirect and logs no fingerprints.

## Where it happens

`FingerprintService` in `src/main.rs` sits between `PeekTlsClientHelloService`
and `TlsAcceptorLayer`, so it sees the parsed `ClientHello` on the way in and
delegates to the TLS acceptor afterwards. It calls `log_fingerprint` in
`src/fingerprint.rs`, the only code that formats the per-connection line. The h2
line is produced in `ProxyService::serve_inner_with` in `src/proxy.rs`, from
`AkamaiH2::compute` over the request extensions.

The TLS line's `domain` field is the SNI *when that string is a configured
name* — the entries of `domains`, plus the reserved `service` name
(`build_domain_names` in `src/main.rs`). It is `None` for a missing SNI, for an
unknown one, for a host that resolved through a wildcard pattern (the set holds
the pattern, not the host), and for a host served by the `default` catch-all.
`sni` is the SNI as received, normalized: ASCII-lowercase, with one trailing
dot stripped.

## How the values are computed

All three TLS fingerprints come from the same parsed `ClientHello` object rama
builds at the peek stage, and all three are computed with the negotiated version
left as `None`, because at that point nothing has been negotiated. Each therefore
uses the ClientHello's own version field — 771 (`TLSv1.2`) in a modern TLS 1.3
hello, which still advertises 1.3 through the `supported_versions` extension.
JA3 and JA4 drop GREASE ids from the lists they hash, which is what keeps them
stable for a client that rotates GREASE on every connection; PeetPrint keeps
them as a literal `GREASE` token instead.

### JA3

Inputs, in this order: the version field, the cipher list **in the order the
client sent it**, the extension ids **in the order sent**, the supported groups,
and the EC point formats. Ids are decimal and joined with `-` inside each
section, sections with `,`; a missing section is left empty. The raw string is
logged as `ja3.raw`, and `ja3.hash` is the MD5 of it as 32 lowercase hex
characters.

```text
771,4865-4866-4867-49195-49199-49196-49200,0-23-65281-10-11-35-16-5-51-43-13-45-28-41,29-23-24,0
```

Because the cipher and extension order is significant, JA3 changes when a
library reorders its lists even with identical capabilities: it is the most
brittle of the three and the easiest for a client to perturb.

### JA4

JA4 is a three-part string, `a_b_c`, designed to survive the reordering that
breaks JA3:

- `a` is human-readable: transport (`t` for TCP, `q` for QUIC — unreachable
  here, no UDP listener), version (`13`, `12`, `11`, `10`), `d` or `i` for SNI
  present or absent, the count of cipher suites and of extensions as two
  digits each (capped at `99`), then the first and last character of the first
  ALPN protocol (`h2` → `h2`, `http/1.1` → `h1`, absent → `00`).
- `b` is the first six bytes of the SHA-256 of the cipher ids, sorted
  numerically, as four lowercase hex digits joined by `,`; empty input hashes
  to `000000000000`.
- `c` is the same treatment of the extension ids sorted numerically — with
  `0000` (SNI) and `0010` (ALPN) removed, since they are already in `a` —
  followed by `_` and the signature algorithms in the order the client sent
  them. The `_` is omitted when the client sends no signature algorithms.

```text
t12d1516h2_8daaf6152771_02713d6af862
```

The `12` is the hello's version field, not the negotiated version: at peek time
nothing has been negotiated, so every captured hello reports its legacy value,
which a TLS 1.3 client still sets to `771` (`TLSv1.2`) and advertises 1.3 in
`supported_versions`. A fingerprint database that hashes a completed handshake
will show `t13` for the same client; compare your own lines with each other, not
with an outside column.

`ja4.hash` is the hashed form above and `ja4.raw` is the same shape with the
cipher, extension and signature lists spelled out, which is what you want when
you have to explain why two clients differ.

JA4 is the field to group on. Its counts and its ALPN chars separate an HTTP/2
browser from an HTTP/1.1 scanner at a glance. Parts `b` and `c` sort their ids,
so a library that reorders its cipher or extension lists keeps the same JA4
while its JA3 changes — signature-algorithm order is the one list `c` preserves,
as the spec requires.

### PeetPrint

PeetPrint covers a wider slice of the hello than JA3 and is hashed with MD5 the
same way. The raw string is eight pipe-separated sections, from the ClientHello
in this order:

```text
supported_versions|alpn|supported_groups|signature_algorithms|psk_key_exchange_mode|certificate_compression|cipher_suites|extension_ids
```

ALPN entries are rendered as `2`, `1.1` or `1.0`, ids inside a section are
joined with `-`, the PSK section is empty when the client sent no
`psk_key_exchange_modes` extension, GREASE ids are written as the literal
`GREASE` rather than dropped, and the extension list is sorted numerically.
Because it takes versions from `supported_versions` rather than the legacy
version field, it separates a TLS 1.3 client from a TLS 1.2-only one that JA3
cannot.

### Akamai h2

`S[settings]|WU|P[priorities]|PS[pseudo-headers]`:

- `S` is the client's SETTINGS parameters as `id:value`, `;`-separated, in the
  order the client sent them; unknown setting ids are omitted.
- `WU` is the connection-level WINDOW_UPDATE increment, or `00` when there was
  none.
- `P` is one `stream_id:exclusive:depends_on:weight` per PRIORITY frame, or `0`.
- `PS` is the pseudo-header order of the first request, comma-separated, as
  letters: `m` method, `p` path, `a` authority, `s` scheme.

That last part is the fingerprint's real payload: browsers disagree about where
`:authority` sits, and a library emitting `mpas` instead of `masp` is not
sending what a browser sends. `akamai.h2.hash` is the MD5 of the whole string,
`akamai.h2.raw` the string itself.

## The log lines

Two lines, both at `INFO`, and both with the target being the module that
emits them (`cauterp::fingerprint` and `cauterp::proxy` respectively):

```text
2026-12-05T20:31:02.418739Z  INFO cauterp::fingerprint: tls clienthello fingerprint ja3.hash=a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4 ja3.raw=771,4865-4866-4867-49195-49199,0-23-65281-10-11-35-16-5-51-43-13-45-28-41,29-23-24,0 ja4.hash=t12d1516h2_8daaf6152771_02713d6af862 ja4.raw=t12d1516h2_1301,1302,1303,c02b,c02f_000a,000b,000d,002b,002d_0403,0503,0603,0804,0805,0806 peet.hash=2ff9c2a3b2b6a2c8e1b3b2a0c7f0d4e9 peet.raw=772-771|2-1.1|29-23-24|1027-2052|||4865-4866-4867|0-10-11-13-16-23-35-43-45-51-65281 source_ip=Some(203.0.113.7:54321) sni=Some("app.example.com") domain=Some("app.example.com")
```

The order and names of the fields are the declaration order in
`log_fingerprint`; a client that omits a section leaves that section of
`peet.raw` empty, between two pipes.

```text
2026-12-05T20:31:02.534120Z  INFO cauterp::proxy: h2 fingerprint akamai.h2.hash=6d5f3a0c1e9b7d2a4c8f0e1b3a5c7d9e akamai.h2.raw=2:0;4:4194304;8:1|15663105|0|masp source_ip=203.0.113.7 domain=app.example.com
```

The `source_ip` shape differs: the TLS line logs a `SocketAddress` (with the
source port), the h2 line a bare `IpAddr`. Both take the PROXY-protocol source
when a header is present, falling back to the TCP peer.

When the h2 capture is missing from a request — HTTP/1.1, or a request that
never completed a SETTINGS exchange — the fallback is a `DEBUG` line under
`cauterp::proxy`, `akamai h2 fingerprint not available`, carrying the rama
error, the source IP and the domain. It is invisible at the default level, so a
request with no h2 line is one whose frames were not captured; the line cannot
tell you which of the two reasons applies from the default output.

`log_fingerprint` also handles the case of no parsed `ClientHello` with a
separate line, `tls connection without parseable clienthello`, whose hash
fields are all `n/a`. The service in `src/main.rs` always passes the hello the
peeker produced, so the wiring in this tree never takes that path.

### Where the lines land

| Sink | Filter | These lines |
| --- | --- | --- |
| stderr / journald | `RUST_LOG`, default `info` | both, at default settings |
| `error.log.YYYY-MM-DD` | `RUST_LOG`, default `warn`, excluding `cauterp::access` | neither, at default settings |
| `access.log.YYYY-MM-DD` | `cauterp::access` target only | only the `ja3=`/`ja4=` fields of a proxied request |

On a default installation the fingerprints are in the journal and not in
`error.log`. To put them in the file, pass an explicit filter such as
`RUST_LOG=warn,cauterp::fingerprint=info`: a `RUST_LOG` holding any valid
directive replaces the built-in default rather than adding to it, so a bare
`RUST_LOG=cauterp::fingerprint=info` would silence everything else.

The access line carries the two hashes and nothing else: `ja3=` and `ja4=` in
the `text` and `json` shapes, absent from `combined`. They are recomputed from
the same `ClientHello` by `client_hello_fingerprints` in `src/proxy.rs` with the
negotiated version left `None`, so the two agree byte for byte. PeetPrint and
the h2 value are not on the access line.

## Using the values

**Grouping scanners.** A scanner that rotates source addresses still tends to
reuse one TLS library, so group the connection lines by `peet.hash` or
`ja4.hash` and count the distinct `source_ip` values behind each. A hash seen
from hundreds of addresses with `domain=None` on every line is a scan, whatever
the addresses say. `ja4.hash` is the better grouping key (its counts and ALPN
chars survive reordering); `peet.hash` is the better discriminator between
clients that look alike at the JA3 level.

**Correlating a rejection.** A handshake refused for its SNI — missing, unknown,
or failing `client_auth: require` — leaves a fingerprint line with `domain=None`,
and, when the request got as far as HTTP, a `WARN` under `cauterp::proxy` such as
`domain not configured -> 444`. Read the two together on stderr or in the
journal: the fingerprint line says who opened the connection, the WARN says why
it ended. A `host/sni mismatch -> 444` is the other case: the SNI *was*
configured, so `domain` is `Some` and the WARN names the disagreement instead.
Either way, a `444` produces no access line, so the fingerprint line is the only
record that the connection existed.

**Correlating a request with a connection.** `ja3=`/`ja4=` on the access line
match `ja3.hash`/`ja4.hash` on the connection line, so you can join a request
to the handshake that carried it without a connection id. The access line's
request id then links it to the `upstream request failed` WARN, if there is
one, and for HTTP/2 the h2 line adds the frame-level view of the same client.

**Allow-listing.** There is no config key that names a fingerprint, and that is
deliberate: see below. Restricting who may connect is `allow`/`deny` on
address ranges ([docs/access-control.md](access-control.md)) and the caps in
`limits` ([docs/rate-limiting.md](rate-limiting.md)), neither of which consults
a fingerprint.

## What a fingerprint is not

Nothing in this page affects routing, admission, access control, backend
selection or the metrics counters. The values are computed, logged, and read by
no other code path; there is no configuration key, no environment variable and
no control-socket command that consumes them. Treat them as enrichment on a log
line, not as a gate.

- **They are client-controlled.** Every input is inside the ClientHello, which
  the client composes, and nothing in it is proof of anything. A client that
  wants a particular hash produces one. A fingerprint describes a TLS library,
  not a person.
- **They break on honest changes and on purpose.** A browser update, a new
  extension, a library reordering its ciphers: all change JA3 and PeetPrint
  without anything hostile happening. A client that shuffles its cipher and
  extension order per connection — which some TLS libraries support as an
  option — changes its hash on every attempt and cannot be grouped at all. Any
  rule written against a literal hash needs a review every release cycle, which
  is why the shipped configuration has no such rule.
- **They collide.** Everyone running the same library version on the same
  operating system shares one hash; a fleet behind one NAT is one `source_ip`
  with one fingerprint, and a botnet can look like a corporate proxy.
- **They are not an identity.** There is no secret and no nonce in one, and
  nothing survives a client that reconnects with a different library. It can
  neither authenticate nor authorise, nor be a rate-limit key: the limiter keys
  on the client address ([docs/rate-limiting.md](rate-limiting.md)).
- **The h2 half is narrower than the TLS half.** It exists only for accepted
  HTTP/2 requests on a routed domain, so a survey built from `h2 fingerprint`
  lines covers a different population than one built from
  `tls clienthello fingerprint` lines; compare counts within one of them.
