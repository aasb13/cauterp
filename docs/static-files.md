# Serving files: `root`, `error_page`, and `return` bodies

A `locations` entry can already forward to a backend (`proxy_pass`) or answer a
bare status (`return`). This document covers the third action, `root`, which
serves a directory from disk — static sites, SPAs, and hand-written error pages
— plus the body form of `return` and the per-domain `error_page` table.

```yaml
domains:
  - name: static.example.com
    error_page:                  # status -> file path, served with that status
      "404": /404.html
      "502": /502.html
    locations:
      - path: /
        root: /srv/www/site      # absolute path
        index: [index.html]      # default ["index.html"]
        spa: true                # serve index.html for unmatched paths (default false)
        autoindex: false         # directory listing (default false)
      - path: /forms
        return: { status: 200, body: "ok\n", content_type: "text/plain" }
```

## `root`

`root` is mutually exclusive with `proxy_pass` and `return`. It must be an
absolute path: a relative root would depend on the directory cauterp happened to
start from, which is not a thing a proxy config should quietly depend on.

The requested path is percent-decoded once and then split into segments.
Any `..` segment — literal or percent-encoded, `../` or `%2e%2e%2f` — rejects the
request with `404`; `a/../b` is not collapsed into `b`, because a request trying
to walk up has no business here. The resolved file is then canonicalised (so
symlinks are followed) and must still start with the canonicalised root, so a
symlink inside the root that points outside it is a miss, not an escape.

A miss is `404`, unless `spa: true` is set, in which case the first `index` file
is served with `200`. Traversal rejections never get the SPA fallback.
`index` entries must be plain file names (`index.html`, not `sub/index.html`) so
a location cannot be talked into serving another directory's index.

`autoindex: true` renders an HTML listing for a directory with no index file.
Names are HTML-escaped in the text and percent-encoded in the link, and the
`..` entry is omitted at the root.

### HTTP semantics

- `Content-Type` from the file extension (`mime_guess`), omitted when unknown.
- `ETag` from size and modification time, `Last-Modified` in IMF-fixdate.
- `If-None-Match` (including `*` and weak validators) and `If-Modified-Since`
  answer `304`; the ETag wins when both are sent.
- `HEAD` returns the headers with no body.
- A single `Range` answers `206` with `Content-Range`, clamped to the file;
  an unsatisfiable or malformed range answers `416` with `Content-Range:
  bytes */<len>`. Multiple ranges are answered with the full representation.
  `If-Range` is honoured as a strong validator: the range is ignored when the
  ETag or the date no longer matches.
- A directory URL without its trailing slash is redirected `301` to the
  canonical URL, keeping the query string.
- Methods other than `GET` and `HEAD` answer `405` with `Allow: GET, HEAD`.
- Bodies stream from the file in 64 KiB frames; nothing is buffered whole.

File responses are cauterp's own answers, not a backend's, so they produce no
access-log entry — the same rule as `return`.

## `return` with a body

```yaml
locations:
  - path: /health
    return: { status: 200, body: "ok\n", content_type: "text/plain" }
```

`content_type` is optional and defaults to `text/plain; charset=utf-8`. A body
requires a 2xx–5xx status, and `content_type` without a body is a config error.
`return: 404` and `return: { status: 301, location: ... }` are unchanged.

## `error_page`

```yaml
domains:
  - name: static.example.com
    error_page:
      "404": /404.html
      "502": /502.html
```

Keys are 4xx/5xx status codes; anything else (a `200`, or a non-numeric key) is
a config error, as is a relative file path. When a matching status is produced —
locally, by a `return`, a location miss, or a `root` miss; or upstream, as a
`500`, `502`, `503`, or `504` — the file's body is served with the original
status. `Content-Type` comes from the file extension and defaults to `text/html`.

An unreadable or missing error file leaves the original response untouched, so a
broken error page cannot turn one failure into another. Upstream `4xx` responses
are never rewritten: a backend's own `404` page is the application's.

Error-page bodies are read whole; error documents are small by definition.
