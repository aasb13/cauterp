#!/usr/bin/env bash
#
# End-to-end smoke test against a real listener: three throwaway hosts
# (app.test, static.test, service.test) on 127.0.0.1:8443 in front of two
# python3 backends, asserting routing, access control, rate limiting, static
# files, the plain-HTTP redirect, the reserved domain, Host/SNI disagreement
# and one SIGHUP reload.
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
    locations:
      - { path: /, proxy_pass: "http://127.0.0.1:$PORT1" }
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
wait_until() {
  for _ in $(seq 1 150); do
    [ "$(curl_https -o /dev/null -w '%{http_code}' "$1" 2>/dev/null || true)" = "$2" ] && return 0
    sleep 0.1
  done
  return 1
}
dump_log() { printf -- '--- cauterp log ---\n' >&2; cat "$WORK/cauterp.log" >&2; }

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
assert_status "Host/SNI disagreement is 444" 444 "$A/direct" --http1.1 -H "Host: other.test"

# A new route appears after SIGHUP; the routes that were already there keep
# serving, which is what an all-or-nothing reload has to preserve.
write_config "$CONFIG" '      - { path: /blocked, return: 200, deny: ["all"] }'
kill -HUP "$PROXY_PID" || fail reload "could not signal pid $PROXY_PID"
wait_until "$A/blocked" 403 || { dump_log; fail reload "/blocked did not answer 403 after SIGHUP"; }
ok "reload picks up the new location"
assert_body "reload keeps the return route" "direct-body" "$A/direct"
assert_body "reload keeps the proxied route" "backend-one" "$A/"

printf 'smoke test passed\n'
