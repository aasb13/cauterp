# Documentation

These pages are the detail behind [README.md](../README.md). The README is the
tour: what cauterp is, what it does, and the five commands that get a proxy
answering. One page here then takes one area and states its rules, its defaults,
the errors it can produce and the behaviour that surprises people. Each page is
written against the code in this repository, so a default, an error string or a
log line quoted here is one the binary produces.

## Pages

| Page | The question it answers | Who reads it |
| --- | --- | --- |
| [access-control.md](access-control.md) | How do I restrict a location by source address, by HTTP basic auth, or by request-body size — and which address are those rules matched on? | Whoever is putting a private endpoint behind the proxy |
| [access-log.md](access-log.md) | What is on one access line, when is it written, and how do I join it to a request id and an upstream failure? | Whoever reads the logs during an incident |
| [architecture.md](architecture.md) | How is the `:443` listener assembled, what does each module own, and what sequence does a request pass through? | A contributor's first hour, and anyone reasoning about layer order |
| [config.md](config.md) | How is `config.yaml` checked, what does a rejection report, and how do I see what cauterp made of my file? | Anyone editing the config, before the first restart |
| [deployment.md](deployment.md) | How do I install the binary, lay out certificates, and run it under systemd or Docker? | Whoever owns the host |
| [fingerprints.md](fingerprints.md) | What are JA3, JA4, PeetPrint and the Akamai h2 fingerprint made of, and what may I conclude from them? | Whoever is triaging scanning traffic |
| [observability.md](observability.md) | What do `/metrics`, `/health` and `/status` expose, and what are the numbers actually counting? | Whoever builds the dashboard or the alert |
| [operations.md](operations.md) | Which flags, signals, sockets and files does a running daemon have, and what does it leave behind when it fails? | Whoever is on call |
| [rate-limiting.md](rate-limiting.md) | How do the concurrency caps, the global bucket and per-location `limit_req` admit or reject a request? | Whoever is sizing the box or stopping a flood |
| [routing.md](routing.md) | How does a host become a routing entry, and how is a location chosen and forwarded? | Anyone writing a `locations` block, and contributors |
| [static-files.md](static-files.md) | How does `root` serve a directory, and how do `index`, `spa`, `autoindex` and `error_page` interact? | Whoever serves a site off disk |
| [tls.md](tls.md) | How is a certificate chosen from the SNI, what do wildcards cover, and what does the per-domain TLS policy allow? | Whoever holds the certificates |
| [upstreams.md](upstreams.md) | How does a group balance, retry, park a failing member, probe it, and talk TLS to it? | Whoever runs the backends |

Two of them are reference pages rather than explanations —
[config.md](config.md) for the schema's validation rules and
[operations.md](operations.md) for the process surface — and are written to be
jumped into rather than read end to end.

## Finding the page for a problem

| What you are looking at | Page |
| --- | --- |
| A host or a path that is not being served, or served by the wrong location | [routing.md](routing.md), then [config.md](config.md) |
| A handshake that fails, a client that sees no certificate, a certificate that will not load | [tls.md](tls.md) |
| A client that gets `401`, `403` or `413` | [access-control.md](access-control.md) |
| A client that gets `429` or `503` while the box is otherwise healthy | [rate-limiting.md](rate-limiting.md) |
| A backend that keeps being chosen, or a request that fails after a retry | [upstreams.md](upstreams.md) |
| A page that 404s instead of serving `index.html`, or an `error_page` body that is ignored | [static-files.md](static-files.md) |
| A per-domain number to put on a dashboard | [observability.md](observability.md) |
| What one request did, and which upstream answered it | [access-log.md](access-log.md) |
| A scan, a burst of unknown SNIs, or a decision about a fingerprint | [fingerprints.md](fingerprints.md) |
| A refusal to start, a refused reload, a `--validate` failure | [config.md](config.md), then [operations.md](operations.md) |
| An install, a unit file, a container | [deployment.md](deployment.md) |
| Which layer a behaviour belongs to before you change it | [architecture.md](architecture.md) |

## Reading order

### Evaluating cauterp for the first time

Start with [README.md](../README.md) and run its five commands against a local
backend; nothing here makes sense before a request has been through the proxy.

1. [architecture.md](architecture.md) — the shape of the process, so the names
   on the later pages have somewhere to live.
2. [tls.md](tls.md) — the fail-closed handshake, which is the design decision
   everything else is arranged around.
3. [routing.md](routing.md) — what happens to a request once the handshake has
   succeeded.
4. [config.md](config.md) — how the file you just wrote is checked, and how a
   mistake is reported.

Skip [deployment.md](deployment.md) and [operations.md](operations.md) on a
first pass; they describe a host you do not have yet.

### Running it in production

1. [deployment.md](deployment.md) — install, certificate layout, the pre-deploy
   gates.
2. [operations.md](operations.md) — flags, signals, logs and the control socket,
   which is what you reach for at 03:00.
3. [tls.md](tls.md) and [upstreams.md](upstreams.md) — the two places a config
   error takes the site down rather than degrading it.
4. [access-control.md](access-control.md) and
   [rate-limiting.md](rate-limiting.md) — what stands between a client and the
   backends.
5. [observability.md](observability.md) and [access-log.md](access-log.md) — the
   two views of what the proxy is doing, one aggregated and one per request.
6. [fingerprints.md](fingerprints.md) — read it before writing any rule against
   a fingerprint, and expect to re-read it after the next browser release.

### Changing the code

Read [AGENTS.md](../AGENTS.md) first: it carries the contributor contract — the
build discipline, the schema-change checklist, the test conventions and the
invariants a change must not break. Then:

1. [architecture.md](architecture.md) — the module map and the layer order.
   It links the page for each feature beside the module that owns it, so this
   is also how you find the page for the area you are about to touch.
2. [routing.md](routing.md) — the request path, which most changes touch.
3. [config.md](config.md) — a schema change reaches four places at once, and
   this page is where the validation rules are stated.

## How these pages are written

Prose first, tables for surfaces that are genuinely tabular — a schema, a set of
flags, a status mapping. A claim about a default, an error message or a log line
is quoted from the code that produces it, and a sibling page is linked rather
than restated, so a rule has exactly one home. There is no changelog here and
nothing about how a feature came to exist: a page describes what the repository
does now.
