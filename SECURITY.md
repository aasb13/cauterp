# Security policy

cauterp sits in front of everything an operator's backends serve, so a bug here
is usually a bug in all of them at once. Reports are welcome. The sections
below say how to send one, what the project commits to in return, and which
behaviour is a guarantee worth attacking versus a documented decision that is
not a vulnerability.

## Reporting a vulnerability

**Do not open a public issue, pull request, discussion, or commit that
describes an unfixed vulnerability.** A public report is a disclosure, and it
starts the clock whether or not a fix exists.

Send the report privately instead:

- Use the forge's private vulnerability reporting for this repository, when it
  offers one (GitHub calls it a draft security advisory). This is preferred,
  because the thread, the fix and the eventual advisory stay in one place.
- Otherwise message the maintainer (`@4dwin`) directly on the forge.
- There is no published PGP key yet. If the report needs to be encrypted, say
  so and one will be provided out of band before you send details.

A useful report contains:

- the version or commit (`cauterp --version`, or the short sha of the tree you
  built),
- the smallest config that shows the behaviour, with paths and backend
  addresses redacted as needed,
- the reproduction — `curl`, `openssl s_client`, or a client snippet, plus the
  SNI and `Host` you used,
- what you expected and what happened instead,
- the log evidence: the `tls clienthello fingerprint` line, an access line with
  its `request id`, or the error-log line,
- the impact you believe it has, and who is exposed by it.

`.github/ISSUE_TEMPLATE/security-vulnerability.yml` carries the same questions
as a form; use it for anything that is already coordinated, or for a report
with nothing exploitable in it (a missing check, a hardening gap, a wrong
guarantee in the documentation).

## What happens next

- An acknowledgement within five business days.
- Triage and a severity assessment within ten business days, with either a fix
  plan or a reasoned decision that the report falls outside the scope below.
- The fix lands on `master`, which is the only supported line: there are no
  tagged releases and therefore no backports yet. The advisory is published
  once a fixed tree is available, so operators can pin to a commit before the
  details are public.
- Target disclosure is 90 days from acknowledgement. It moves earlier if the
  issue is being exploited, and later only if you agree.
- You are credited in the advisory unless you ask not to be. There is no bug
  bounty.

## Scope

These are the invariants the project actually promises. A report that breaks
one of them is in scope.

| Area | The guarantee, and what breaking it looks like |
| --- | --- |
| Fail-closed TLS | A ClientHello with no SNI, or an SNI with no matching certificate, aborts the handshake and presents no certificate — unless a `default` section opts into a catch-all. Any path that answers a handshake outside that opt-in is a bug. |
| SNI / `Host` agreement | A request whose SNI and HTTP `Host` disagree answers `444`, including on the `default` catch-all and the `service` domain. A lookup that answers before this comparison is the worst kind of report. |
| Access control | `allow`/`deny`, `basic_auth`, `max_body_bytes`, `limits` and `limit_req` cannot be bypassed by a crafted authority, path, encoding, or framing. `trusted_proxies` and PROXY protocol cannot be turned into a spoofed client identity by a client when they are not configured as trusted. |
| Static files | A request to a `root` location cannot serve a file outside the canonicalised root — through `..`, percent-encoding, a symlink, or a range request — nor read a file the OS would deny the proxy user. |
| Framing and smuggling | Conflicting `Content-Length`/`Transfer-Encoding`, duplicate or obfuscated headers, CRLF in a forwarded value, or an upgrade tunnel that leaks bytes or state between two requests must not desynchronise the connection or reach the backend as a different request. A pooled upstream connection must never be handed to a second client. |
| Upstream TLS | With `upstream_tls.verify` at its default `true`, nothing bypasses chain and name verification. Client keys and configured CAs are never logged or sent anywhere else. |
| Reload | A failing config parse or certificate load swaps nothing and the old config and certificates keep serving. An unprivileged writer cannot change what is served through the reload path. |
| Local surface | The control socket rejects another user's commands, and `/metrics`, `/status` and `/health` answer only on the reserved `service` domain. Certificates, keys, basic-auth credentials and authorization headers never reach a log line. |
| Availability | A single unauthenticated request or connection cannot panic, hang or exhaust the process beyond what `limits` is documented to bound. |

Out of scope, because it is a documented decision or an operator opt-out rather
than a broken guarantee:

- **Configuration that opts out of a guarantee.** A `default` catch-all,
  `upstream_tls.verify: false`, `client_auth` deliberately off, an
  `allow: ["all"]`, a missing `trusted_proxies` behind a load balancer, no
  `limits`, or a deployment with no certificates. These are the documented
  consequence of the configuration.
- **Features that do not exist.** HTTP/3, response caching, compression, ACME,
  `proxy_pass` path rewriting, regex or named locations, health checks beyond
  the plain HTTP `GET` of `health_check`, per-path metrics labels. The list is
  in the README; a missing feature is not a vulnerability.
- **The known caveats.** `444` is an HTTP-layer approximation, not nginx's
  silent close. `X-Forwarded-For` is single-hop and counts the connection peer,
  not a header chain. `444`s are error-log lines, and `return`, static-file and
  reserved-domain responses produce no access line. Counters reset on restart
  and reload.
- **Fingerprints.** JA3/JA4/PeetPrint are observability, not authentication. A
  client that shapes its ClientHello is expected to shape its fingerprint.
- **Volumetric traffic.** DDoS, scanner noise, and floods that the configured
  `limits` are meant to bound — unless a single request defeats those limits
  outright, which is the availability row above.
- **Dependencies.** Report an upstream issue in rama, rustls, aws-lc or another
  crate to that project too. A heads-up here is still appreciated, because a
  version bump is ours to make.
- **Anything needing root, a malicious backend, or physical access.** Backends
  are trusted by design, and the host is the operator's half of the threat
  model.

## Safe harbour

Research done in good faith and within this policy will not be pursued legally.
That covers testing a deployment you own or operate, using test data, and
stopping at the first proof of the behaviour — no data exfiltration, no
destruction, no degradation beyond the minimal test. Do not test deployments
you do not operate, and do not touch real user data.
