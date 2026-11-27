# The config layer

`config.yaml` is read once at startup and again on every `SIGHUP`. This page
covers how it is checked and how to see what cauterp made of it; the schema
itself is described in `README.md` and in the comment header of the default
config cauterp writes on a fresh install.

## Unknown keys are an error

Every struct in the schema — the top level, a `domains` entry, `default`,
`service`, a `locations` entry and its `return` — rejects unknown keys. A typo
used to be worse than a failure: `proxy_pas` was dropped, the location kept its
default `/` path and no action, and the result was a host that answered 404 for
everything, which reads like a routing bug rather than a spelling mistake.

Now it is a startup error that names the field and the alternatives:

```
config.yaml:12:5: unknown field `proxy_pas`, expected one of `path`, `proxy_pass`, `return`
```

The position is the start of the YAML node that failed (the mapping holding the
unknown key), because that is the mark the parser records while scanning.

`return:` is an untagged enum — a bare status or a `{ status, location }` map —
so an unknown key inside it can only be reported as `data did not match any
variant of untagged enum Return`. It is still rejected, and still located.

## What is validated

Errors are collected, not short-circuited: one run reports every problem it
finds, each prefixed with the entry it is about (`domains[2] "app.example.com":`,
`domains[0].locations[1]:`, `service.name "svc.example.com":`), so a config is
fixed in one pass rather than one restart per mistake.

- **Hostnames** follow RFC 1123: letters, digits and hyphens per label, no
  leading or trailing hyphen, at most 63 bytes per label and 253 in total. A
  leading `*.` label (`*.example.com`) is accepted for wildcard matching. A name
  carrying a scheme, a port or a path is rejected — it could never match an SNI,
  so it is always a typo.
- **`proxy_pass` authorities** must be an address: a numeric port in 1–65535 (or
  no port at all, which takes the scheme's default), no `user:pass@`, no stray
  second `:`. IPv6 literals must be bracketed (`https://[2001:db8::1]:8443`).
- **`service`** must reserve something, and `reserve_default: true` alone is not
  enough: the reserved route still needs a `name` to answer as, and cert paths
  need a name to serve.
- **Domains** must be unique after normalisation (`Example.COM` and
  `example.com.` collide), location paths must be unique within a host after
  normalisation (`/api` and `/api/` collide), and at least one routable target
  must exist (a `domains` entry, a `default` section, or a `service.name`).

## `--dump-config`

```
cauterp --config /etc/cauterp/config.yaml --dump-config
```

Prints the configuration as cauterp resolved it, and exits 0. Everything the
loader does silently is spelled out: hostnames lowercased and stripped of a
trailing dot, domains sorted by name, locations longest-path-first, `path` and
`forward_host`/`forward_port` filled in, and each `proxy_pass` rewritten from
the action it resolved to (its scheme and authority — the backend the proxy
will connect to, with any trailing `/` gone). `return` actions appear as the
status or redirect they resolved to.

The output is valid config in the same schema, so it can be diffed against the
file or fed back in with `--config`. Two comment lines at the top are ignored by
the parser. Certificates are not read, so this works before the certs exist.

Like `--validate`, it needs the file to exist and never creates one.

## `--validate`

```
cauterp --config /etc/cauterp/config.yaml --validate
```

The pre-deploy gate. It prints a report and exits 0 only when the config and
every certificate are usable:

```
config OK: /etc/cauterp/config.yaml
domains: 2, locations: 3, default: yes

app.example.com
  cert: /etc/cauterp/certs/app.example.com/fullchain.pem
  expires: 2027-03-01 (92 days left)
  /api         proxy https://10.0.0.5:8443
  /admin       return 403
```

A config error is printed on its own (with line and column) and exits non-zero
before any certificate is touched — a missing certs directory can never hide a
config problem. Certificate failures are gathered, printed together on stderr,
and still appear beside the config report rather than instead of it.

## Reload diagnostics

`SIGHUP` re-reads the config and every certificate, and swaps them only if all
of it loaded. A failed reload logs `stage` — `config parse`, `routing build` or
`cert load` — together with the path it was reading, so a YAML typo and an
unreadable key file are distinguishable from the log line alone:

```
ERROR cauterp: config reload failed; continuing with previous config and certificates
      stage="config parse" path="/etc/cauterp/config.yaml"
      error=/etc/cauterp/config.yaml:12:5: unknown field `proxy_pas`, expected one of ...
```

The old config and certificates keep serving either way.
