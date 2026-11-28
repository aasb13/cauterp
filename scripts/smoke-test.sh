#!/usr/bin/env bash
#
# End-to-end smoke test against a real listener: three throwaway hosts
# (app.test, static.test, service.test) on 127.0.0.1:8443 in front of two
# python3 backends, asserting routing, access control, rate limiting, static
# files, the plain-HTTP redirect, the reserved domain, Host/SNI disagreement,
# fail-closed TLS (and the fingerprint line each rejected handshake leaves),
# one SIGHUP reload that takes and one that is refused, and every directive the
# README documents but nothing exercised.
# Needs bash, curl, openssl and python3, plus an already-built binary (this
# never builds): target/release/cauterp, target/debug/cauterp or CAUTERP_BIN.
set -euo pipefail

# Fixed by default to match the README's local-run example; override both to
# run a second copy beside a live instance.
HTTPS_PORT="${CAUTERP_SMOKE_HTTPS_PORT:-8443}"
HTTP_PORT="${CAUTERP_SMOKE_HTTP_PORT:-8080}"

fail() { printf 'FAIL %s: %s\n' "$1" "$2" >&2; exit 1; }
ok() { printf 'ok %s\n' "$1"; }

CAUTERP_BIN="${CAUTERP_BIN:-}"
if [ -z "$CAUTERP_BIN" ]; then
  for c in target/release/cauterp target/debug/cauterp; do
    if [ -x "$c" ]; then CAUTERP_BIN="$c" && break; fi
  done
fi
[ -n "$CAUTERP_BIN" ] && [ -x "$CAUTERP_BIN" ] \
  || fail setup "no cauterp binary; run 'cargo build --release' or set CAUTERP_BIN"
for tool in curl openssl python3; do
  command -v "$tool" >/dev/null || fail setup "$tool is required"
done
# Without HTTP/2 in curl the h2 assertions below would pass vacuously instead of
# failing, so a curl that cannot speak h2 is a setup error, not a skip.
curl --version | grep -qw HTTP2 \
  || fail setup "curl has no HTTP/2 support, which the ALPN assertions need"

WORK="$(mktemp -d)"
PROXY_PID=""
BACKEND_PIDS=()
cleanup() {
  local pid
  for pid in "$PROXY_PID" ${BACKEND_PIDS[@]+"${BACKEND_PIDS[@]}"}; do
    [ -z "$pid" ] || kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM
printf 'workspace %s\n' "$WORK"

free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'; }
PORT1="$(free_port)"
PORT2="$(free_port)"
PORT3="$(free_port)"

CERTS="$WORK/certs"
for host in app.test static.test service.test; do
  mkdir -p "$CERTS/$host"
  openssl req -x509 -nodes -newkey rsa:2048 -days 2 -subj "/CN=$host" \
    -addext "subjectAltName=DNS:$host" -keyout "$CERTS/$host/privkey.pem" \
    -out "$CERTS/$host/fullchain.pem" 2>/dev/null \
    || fail certs "openssl could not sign a certificate for $host"
done
ok "self-signed certificates"

mkdir -p "$WORK/backend1" "$WORK/backend2" "$WORK/site" "$WORK/logs"
printf 'backend-one' >"$WORK/backend1/index.html"
printf 'backend-two' >"$WORK/backend2/two"
printf 'static-ok' >"$WORK/site/hello.txt"
printf '<html>index</html>' >"$WORK/site/index.html"
printf 'app-404-page' >"$WORK/site/404.html"
printf 'headers-ok' >"$WORK/backend1/headers"
printf 'alice:{plain}s3cret\n' >"$WORK/users"
# Every location needs an action, so the deny/limit locations answer 200 and
# the directive under test decides whether a request gets that far.
CONFIG="$WORK/config.yaml"
write_config() {
  local path=$1 extra=${2:-}
  cat >"$path" <<EOF
limits: { max_connections: 256, connections_per_ip: 64 }
domains:
  - name: app.test
    error_page: { "404": "$WORK/site/404.html" }
    locations:
      - { path: /, proxy_pass: "http://127.0.0.1:$PORT1" }
      - { path: /gone, return: 404 }
      - { path: /headers, proxy_pass: "http://127.0.0.1:$PORT1", add_header: { X-Frame-Options: DENY } }
      - { path: /small, proxy_pass: "http://127.0.0.1:$PORT1", max_body_bytes: 4, add_header: { X-Frame-Options: DENY } }
      - { path: /slow, proxy_pass: "http://127.0.0.1:$PORT3" }
      - { path: /two, proxy_pass: "http://127.0.0.1:$PORT2" }
      - { path: /forbidden, return: 403 }
      - { path: /direct, return: { status: 200, body: "direct-body\n", content_type: text/plain } }
      - path: /private
        return: { status: 200, body: "authenticated\n" }
        basic_auth: { realm: smoke, users_file: "$WORK/users" }
      - { path: /denied, return: 200, deny: ["all"] }
      - { path: /limited, return: 200, limit_req: { rps: 0.001, burst: 1 } }
$extra
  - name: static.test
    locations:
      - path: /
        root: "$WORK/site"
        index: [index.html]
service: { name: service.test, metrics: true }
EOF
}
write_config "$CONFIG"
(cd "$WORK/backend1" && exec python3 -m http.server "$PORT1" --bind 127.0.0.1) >"$WORK/b1.log" 2>&1 &
BACKEND_PIDS+=($!)
(cd "$WORK/backend2" && exec python3 -m http.server "$PORT2" --bind 127.0.0.1) >"$WORK/b2.log" 2>&1 &
BACKEND_PIDS+=($!)
# A backend that accepts and answers a few seconds later: a request waiting on
# an upstream is the one state a request stays in flight long enough to hold an
# admission slot, since the proxy releases the slot before it streams a response
# body. It is never probed at startup: /slow is only requested in the admission
# block, long after this process has bound its port.
python3 -c '
import socket, sys, time
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(sys.argv[1])))
srv.listen(8)
while True:
    conn, _ = srv.accept()
    time.sleep(4)
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    conn.close()
' "$PORT3" >"$WORK/b3.log" 2>&1 &
BACKEND_PIDS+=($!)

wait_for_http() {
  for _ in $(seq 1 100); do curl -fsS --max-time 1 -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.1; done
  fail backend "did not answer $1"
}
wait_for_http "http://127.0.0.1:$PORT1/"
wait_for_http "http://127.0.0.1:$PORT2/two"
ok "backends listening"
"$CAUTERP_BIN" --config "$CONFIG" --certs-dir "$CERTS" --log-dir "$WORK/logs" \
  --https-addr "127.0.0.1:$HTTPS_PORT" --http-addr "127.0.0.1:$HTTP_PORT" \
  --control-socket "" >"$WORK/cauterp.log" 2>&1 &
PROXY_PID=$!

A="https://app.test:$HTTPS_PORT"
S="https://static.test:$HTTPS_PORT"
V="https://service.test:$HTTPS_PORT"
curl_https() {
  curl -k -sS --max-time 5 \
    --resolve "app.test:$HTTPS_PORT:127.0.0.1" \
    --resolve "static.test:$HTTPS_PORT:127.0.0.1" \
    --resolve "service.test:$HTTPS_PORT:127.0.0.1" "$@"
}
assert_status() {
  local name=$1 want=$2 url=$3 got; shift 3
  got="$(curl_https -o /dev/null -w '%{http_code}' "$@" "$url")" || fail "$name" "curl failed for $url"
  [ "$got" = "$want" ] || fail "$name" "expected $want from $url, got $got"
  ok "$name"
}
assert_body() {
  local name=$1 want=$2 url=$3 got; shift 3
  got="$(curl_https "$@" "$url")" || fail "$name" "curl failed for $url"
  [ "$got" = "$want" ] || fail "$name" "expected '$want' from $url, got '$got'"
  ok "$name"
}
# Header names are case-insensitive and the proxy's casing is its own, so the
# match is on a lowercase prefix of the whole dumped header block.
assert_header() {
  local name=$1 url=$2 prefix=$3 headers; shift 3
  headers="$(curl_https -D - -o /dev/null "$@" "$url")" || fail "$name" "curl failed for $url"
  printf '%s\n' "$headers" | grep -qi -- "^$prefix" \
    || fail "$name" "$url did not send a '$prefix' header: $headers"
  ok "$name"
}
# One handshake attempt, output (stdout and stderr merged) and exit status kept
# apart by the caller. `</dev/null` stops s_client from waiting on a terminal,
# and `timeout` bounds an abort that would otherwise sit on a socket the proxy
# has already closed.
tls_handshake() {
  timeout 10 openssl s_client -connect "127.0.0.1:$HTTPS_PORT" "$@" </dev/null 2>&1
}
assert_tls_rejected() {
  local name=$1 out rc=0; shift
  out="$(tls_handshake "$@")" || rc=$?
  [ "$rc" -ne 124 ] || fail "$name" "s_client timed out instead of being aborted"
  [ "$rc" -ne 0 ] || fail "$name" "the handshake completed; it should have been aborted"
  # A certificate anywhere in the output means the server answered a ClientHello
  # it has no cert for — the exact leak fail-closed mode exists to prevent.
  case "$out" in
    *"BEGIN CERTIFICATE"*) fail "$name" "the server presented a certificate: $out" ;;
  esac
  ok "$name"
}
# The bytes a client actually receives for one request, counted over a real TLS
# connection. A refusal is indistinguishable from a server that hangs up, and
# only the wire can show that: a status code here would mean the 444 status line
# is still being written.
tls_response_bytes() {
  local sni=$1 host=$2
  python3 - "$HTTPS_PORT" "$sni" "$host" <<'PY'
import socket, ssl, sys

port, sni, host = int(sys.argv[1]), sys.argv[2], sys.argv[3]
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
total = 0
try:
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            tls.sendall(
                f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
            )
            while True:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                total += len(chunk)
except TimeoutError:
    # Silence that never ends is not a refusal: the client would sit on an open
    # socket, so this is a failure whatever the byte count says.
    sys.exit(f"the connection stayed open after {total} byte(s)")
except (ssl.SSLError, OSError):
    # A bare TCP close (no close_notify) ends the loop the same way from the
    # client's point of view; whatever was already read still counts.
    pass
print(total)
PY
}
assert_tls_accepted() {
  local name=$1 out rc=0; shift
  out="$(tls_handshake "$@")" || rc=$?
  [ "$rc" -eq 0 ] || fail "$name" "the handshake failed for a configured domain: $out"
  case "$out" in
    *"BEGIN CERTIFICATE"*) ok "$name" ;;
    *) fail "$name" "no certificate in the server's output: $out" ;;
  esac
}
wait_until() {
  for _ in $(seq 1 150); do
    [ "$(curl_https -o /dev/null -w '%{http_code}' "$1" 2>/dev/null || true)" = "$2" ] && return 0
    sleep 0.1
  done
  return 1
}
dump_log() { printf -- '--- cauterp log ---\n' >&2; cat "$WORK/cauterp.log" >&2; }
# Both log sinks are non-blocking (`tracing_appender`), so a line can land a
# moment after the event it records; poll instead of sleeping a fixed interval.
wait_for_log() {
  local name=$1 pattern=$2
  for _ in $(seq 1 40); do
    grep -qE -- "$pattern" "$WORK/cauterp.log" && ok "$name" && return 0
    sleep 0.05
  done
  dump_log; fail "$name" "no log line matching /$pattern/"
}
# A successful reload acknowledges itself only in the log, and one that moves no
# route has nothing else to observe, so wait for the handler's own line before
# asserting the behaviour it brings.
reload_count() { grep -cF 'hot-reloaded successfully' "$WORK/cauterp.log" || true; }
reload() {
  local before; before="$(reload_count)"
  kill -HUP "$PROXY_PID" || fail reload "could not signal pid $PROXY_PID"
  for _ in $(seq 1 100); do
    [ "$(reload_count)" -gt "$before" ] && return 0
    sleep 0.05
  done
  dump_log; fail reload "SIGHUP did not reload the config"
}

wait_until "$V/health" 200 || { dump_log; fail proxy "never answered $V/health"; }
ok "proxy listening"

# The :80 listener exists only to redirect, and it is plain HTTP, so the check
# needs a Host header rather than SNI. The target is https://<host><path> with
# the port dropped (443 is implicit), which is the behaviour clients rely on.
redirect="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code} %{redirect_url}' \
  -H 'Host: app.test' "http://127.0.0.1:$HTTP_PORT/hello?x=1")" \
  || fail redirect "curl failed for the plain-HTTP listener"
[ "$redirect" = "301 https://app.test/hello?x=1" ] \
  || fail redirect "expected '301 https://app.test/hello?x=1', got '$redirect'"
ok "plain HTTP redirects to HTTPS"

assert_body "passthrough returns the backend body" "backend-one" "$A/"
assert_body "second backend serves its own body" "backend-two" "$A/two"
assert_status "return 403" 403 "$A/forbidden"
assert_body "return with a body" "direct-body" "$A/direct"
assert_body "static file" "static-ok" "$S/hello.txt"
assert_status "static traversal is 404" 404 "$S/../etc/passwd" --path-as-is --http1.1
assert_status "basic auth without credentials" 401 "$A/private"
assert_body "basic auth with credentials" "authenticated" "$A/private" -u alice:s3cret
assert_status "deny all" 403 "$A/denied"
assert_status "limit_req admits the first request" 200 "$A/limited"
assert_status "limit_req rejects the next one" 429 "$A/limited"
assert_body "reserved domain /health" "ok" "$V/health"
metrics="$(curl_https "$V/metrics")" || fail metrics "curl failed for $V/metrics"
case "$metrics" in
  *cauterp_requests_total*) ok "reserved domain /metrics" ;;
  *) fail metrics "$V/metrics does not mention cauterp_requests_total" ;;
esac
# /status is what a human or a probe reads instead of the exposition format, so
# the shape is asserted too: a JSON content type and the three fields a
# dashboard keys on, not just a 200.
assert_status "reserved domain /status" 200 "$V/status"
assert_header "reserved domain /status is JSON" "$V/status" "content-type: application/json"
status_body="$(curl_https "$V/status")" || fail status "curl failed for $V/status"
for field in version requests_total domains; do
  case "$status_body" in
    *"\"$field\""*) ;;
    *) fail status "$V/status does not report $field: $status_body" ;;
  esac
done
ok "reserved domain /status reports version, requests_total and domains"
# nginx's 444 writes nothing at all: the connection is closed under the HTTP
# stack, so there is no status line to read. curl turns an empty reply into exit
# 52 without a status code, so the byte count comes from a raw TLS client.
refused_bytes="$(tls_response_bytes app.test other.test)" \
  || fail "Host/SNI disagreement closes with no bytes" "the TLS client failed"
[ "$refused_bytes" = 0 ] \
  || fail "Host/SNI disagreement closes with no bytes" "the client read $refused_bytes response byte(s)"
ok "Host/SNI disagreement closes the connection with no response bytes"
assert_body "the proxy still serves after a refused connection" "backend-one" "$A/"

# Fail-closed TLS, asserted at the handshake rather than inferred from the
# refusal above: a ClientHello that names no configured domain is aborted with no
# certificate presented (a fallback cert would hand a scanner this proxy's
# hostnames), while a configured name completes the handshake. `-noservername`
# keeps openssl from inventing an SNI to make the case pass by accident.
assert_tls_rejected "a ClientHello with no SNI is refused" -noservername
assert_tls_rejected "a ClientHello with an unknown SNI is refused" -servername nosuch.test
assert_tls_accepted "a ClientHello naming a configured domain completes" -servername app.test

# The rejections above must also be visible in the log: fingerprint.rs runs
# before cert resolution, so probing traffic is recorded with its SNI and with
# `domain=None` (the resolved domain, empty when no configured domain matched).
# The no-SNI and unknown-SNI cases are asserted separately, so a change that
# silently carries the SNI forward cannot satisfy both at once.
wait_for_log "the no-SNI rejection is fingerprinted" \
  'tls clienthello fingerprint .*sni=None domain=None'
wait_for_log "the unknown-SNI rejection is fingerprinted with its SNI" \
  'tls clienthello fingerprint .*sni=Some\("nosuch\.test"\) domain=None'

# A new route appears after SIGHUP; the routes that were already there keep
# serving, which is what an all-or-nothing reload has to preserve.
write_config "$CONFIG" '      - { path: /blocked, return: 200, deny: ["all"] }'
kill -HUP "$PROXY_PID" || fail reload "could not signal pid $PROXY_PID"
wait_until "$A/blocked" 403 || { dump_log; fail reload "/blocked did not answer 403 after SIGHUP"; }
ok "reload picks up the new location"
assert_body "reload keeps the return route" "direct-body" "$A/direct"
assert_body "reload keeps the proxied route" "backend-one" "$A/"

# The other half of all-or-nothing: a config that cannot even be parsed swaps
# nothing. `max_connections` is a `usize`, so a string there fails at parse
# (before any certificate is read) and the daemon must keep serving the config
# it already has — no half-updated routing table, no exit.
sed -i 's/^limits: .*/limits: { max_connections: "many" }/' "$CONFIG"
kill -HUP "$PROXY_PID" || fail reload "could not signal pid $PROXY_PID"
wait_for_log "a config that does not parse is refused" 'config reload failed'
kill -0 "$PROXY_PID" 2>/dev/null || { dump_log; fail reload "the proxy exited on a bad config"; }
ok "a parse failure leaves the daemon running"
assert_body "failed reload keeps the proxied route" "backend-one" "$A/"
assert_body "failed reload keeps the direct answer" "direct-body" "$A/direct"
assert_status "failed reload keeps the location the last reload added" 403 "$A/blocked"
assert_body "failed reload keeps the reserved domain" "ok" "$V/health"

# The good config again, without the extra location: /blocked disappearing is
# what proves the file on disk is once more the one being served.
write_config "$CONFIG"
reload
assert_status "a good reload after a refused one drops the location" 404 "$A/blocked"
assert_body "a good reload after a refused one keeps the proxied route" "backend-one" "$A/"

# --- directives the README documents, end to end ---------------------------
# error_page replaces the body of a *local* 404 only. app.test's `/` location
# proxies every other path, so a path it does not name is the backend's own 404
# and keeping that page is the documented behaviour; the local 404 under test
# comes from `return: 404`, which takes the same error-page path as a location
# or static miss. The Content-Type follows the file's extension, not the status.
assert_body "error_page body for a local 404" "app-404-page" "$A/gone"
assert_header "error_page content type comes from the .html extension" \
  "$A/gone" "content-type: text/html"

# add_header is set on every response the location produces, the proxied ones
# included; the denial case is asserted with max_body_bytes below. The backend
# is never trusted to supply a policy header of its own.
assert_body "add_header leaves the proxied body alone" "headers-ok" "$A/headers"
assert_header "add_header on a proxied response" "$A/headers" "x-frame-options: DENY"

# max_body_bytes refuses a declared body over the cap before anything reaches
# the backend, and the location's add_header still applies to that denial — the
# 413 is the proxy's own response, not a pass-through.
assert_status "max_body_bytes rejects a declared body over the cap" 413 \
  "$A/small" --data '0123456789'
assert_header "add_header also applies to the 413 denial" \
  "$A/small" "x-frame-options: DENY" --data '0123456789'

# ALPN offers h2 ahead of http/1.1 by default, so a client that asks for h2 must
# get it and a request on that connection must be served as h2 — a downgrade to
# http/1.1 here would silently halve the concurrency the listener advertises.
alpn="$(tls_handshake -alpn h2 -servername app.test)" \
  || fail alpn "s_client failed for app.test with ALPN h2"
case "$alpn" in
  *"ALPN protocol: h2"*) ok "ALPN selects h2 for a client that offers it" ;;
  *) fail alpn "the server did not select h2: $alpn" ;;
esac
version="$(curl_https --http2 -o /dev/null -w '%{http_version}' "$A/")" \
  || fail http2 "curl failed for $A/"
[ "$version" = 2 ] || fail http2 "expected HTTP/2 from $A/, got HTTP/$version"
ok "an h2 request is served over HTTP/2"

# Admission control counts in-flight requests, not sockets, and the slot is
# released once a response head exists — so it is held by a request waiting on
# an upstream, not by a slow client. The next request is refused rather than
# queued, with 503 and `Connection: close` (a client told the service is
# overloaded should not keep the socket), which is what distinguishes it from
# the rate rejection below.
write_config "$CONFIG"
sed -i 's/^limits: .*/limits: { max_connections: 256, connections_per_ip: 1 }/' "$CONFIG"
reload
# The stalled request takes the only per-IP slot for the ~4s the fixture backend
# holds it; a slow *download* would not, because the slot is released as soon as
# the response head exists.
curl_https -o /dev/null "$A/slow" &
SLOW_PID=$!
# Registered where the exit trap looks, so a failed assertion below cannot leave
# the request running.
BACKEND_PIDS+=("$SLOW_PID")
wait_until "$A/" 503 || { dump_log; fail admission "the held slot did not reject the next request"; }
ok "connections_per_ip rejects while its only slot is held"
assert_status "the rejection is 503, not a queue" 503 "$A/" --http1.1
assert_header "the 503 carries Retry-After" "$A/" "retry-after: 1" --http1.1
# HTTP/2 has no Connection header, so the close is asserted on HTTP/1.1 where it
# is the server's actual signal.
assert_header "the 503 asks an HTTP/1.1 client to close" "$A/" "connection: close" --http1.1
# Let the stalled request finish rather than killing it: the permit goes back
# when the proxy's upstream await ends, and the request completing on its own is
# what proves the release, not a client disconnect being noticed.
wait "$SLOW_PID" 2>/dev/null || true
wait_until "$A/" 200 || { dump_log; fail admission "the released slot never admitted a request"; }
ok "the released slot admits the next request"
write_config "$CONFIG"
reload
assert_status "the plain limits config drops the per-IP cap" 200 "$A/"

# The global bucket is deliberately microscopic (one request per 1000s), so that
# block comes last: everything after it would be rejected. A reload rebuilds the
# limiter from scratch, which is what makes the bucket start full and the first
# request admitted. `limits.rate` answers 429; only the concurrency caps answer
# 503 (docs/rate-limiting.md).
sed -i 's/^limits: .*/limits: { max_connections: 256, connections_per_ip: 64, rate: { rps: 0.001, burst: 1 } }/' "$CONFIG"
reload
assert_status "limits.rate admits the first request after the reload" 200 "$A/"
assert_status "limits.rate rejects the next one" 429 "$A/"

# Back to the plain limits, so the script also proves a reload that loosens the
# limits takes effect: the same request answers 200 again.
write_config "$CONFIG"
reload
assert_status "the plain limits config admits requests again" 200 "$A/"

printf 'smoke test passed\n'
