#!/usr/bin/env bash
#
# Generate self-signed certificates for local testing, in the layout cauterp
# reads: <dir>/<host>/fullchain.pem and <dir>/<host>/privkey.pem.
#
#   ./scripts/gen-certs.sh app.local
#   ./scripts/gen-certs.sh app.local static.local --dir /srv/certs --days 30
#   ./scripts/gen-certs.sh 127.0.0.1 ::1
#   ./scripts/gen-certs.sh app.local --force      # regenerate an existing pair
#
# RSA-2048, SHA-256, one self-signed certificate per host with the host in the
# subjectAltName (IP: for an address literal, DNS: for a name). The private key
# is 0600 and its directory 0755, so a service user can read the pair. Nothing
# is overwritten without --force, which makes a second run a no-op.
set -euo pipefail

DEFAULT_DIR="./certs"
DEFAULT_DAYS=2

DIR=""
DAYS=""
FORCE=0
HOSTS=()

usage() {
  cat <<'EOF'
Usage: ./scripts/gen-certs.sh <host> [<host> ...] [options]

Writes a self-signed certificate per host to DIR/<host>/fullchain.pem and
DIR/<host>/privkey.pem, the layout cauterp loads by default.

Options:
  -h, --help     Show this help.
      --dir DIR  Certificate directory to write into (default: ./certs).
      --days N   Days the certificate is valid for (default: 2).
      --force    Regenerate a host whose pair already exists.

An IPv4/IPv6 address literal gets an IP: subjectAltName, every other host a
DNS: one. An existing pair is left alone unless --force is given.
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 2; }

# --- arguments ---------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    -h | --help) usage; exit 0 ;;
    --dir)
      [ $# -ge 2 ] || die "--dir needs a directory"
      DIR=$2
      shift
      ;;
    --days)
      [ $# -ge 2 ] || die "--days needs a number"
      DAYS=$2
      shift
      ;;
    --force) FORCE=1 ;;
    --) shift && HOSTS+=("$@") && break ;;
    -*) usage >&2; die "unknown option: $1" ;;
    *)
      HOSTS+=("$1")
      ;;
  esac
  shift
done

[ "${#HOSTS[@]}" -gt 0 ] || { usage >&2; die "at least one host is required"; }
[ -n "$DIR" ] || DIR=$DEFAULT_DIR
[ -n "$DAYS" ] || DAYS=$DEFAULT_DAYS

case "$DIR" in
  /) die "refusing to use / as the certificate directory" ;;
esac
case "$DAYS" in
  '' | *[!0-9]*) die "--days must be a positive whole number, got '$DAYS'" ;;
esac
[ "$DAYS" -gt 0 ] || die "--days must be a positive whole number, got '$DAYS'"

command -v openssl >/dev/null 2>&1 || die "openssl is required"

# A host becomes a path component, so anything that could escape the directory
# or confuse the windcard/name handling is rejected up front.
valid_host() {
  case "$1" in
    '' | . | .. | -*) return 1 ;;
  esac
  printf '%s' "$1" | grep -Eq '^[A-Za-z0-9._*:-]+$'
}

# Classify an address literal: a dotted quad or anything with a colon is an IP
# literal (an IPv6 address), everything else is a DNS name.
san_for() {
  local host=$1
  if printf '%s' "$host" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || [ "${host#*:}" != "$host" ]; then
    printf 'IP:%s' "$host"
  else
    printf 'DNS:%s' "$host"
  fi
}

# Brackets are how an IPv6 literal is written on a command line and in a URL,
# never part of the address or of a sensible directory name.
bare_host() {
  local host=$1
  host=${host#\[}
  host=${host%\]}
  printf '%s' "$host"
}

TMP_KEY=""
TMP_CERT=""
TMP_LOG=""
cleanup() {
  [ -z "$TMP_KEY" ] || rm -f -- "$TMP_KEY"
  [ -z "$TMP_CERT" ] || rm -f -- "$TMP_CERT"
  [ -z "$TMP_LOG" ] || rm -f -- "$TMP_LOG"
}
trap cleanup EXIT

mkdir -p -- "$DIR" || die "cannot create $DIR"
DIR_ABS="$(cd -- "$DIR" && pwd)"

FAILED=0
WRITTEN=()
SKIPPED=()

for arg in "${HOSTS[@]}"; do
  host="$(bare_host "$arg")"
  if ! valid_host "$host"; then
    printf 'error: %s is not a usable host name (letters, digits, dot, dash, underscore and * only)\n' "$arg" >&2
    FAILED=$((FAILED + 1))
    continue
  fi

  out="$DIR_ABS/$host"
  cert="$out/fullchain.pem"
  key="$out/privkey.pem"
  san="$(san_for "$host")"

  if [ -f "$cert" ] && [ -f "$key" ] && [ "$FORCE" = 0 ]; then
    printf 'skip %s: %s already holds a pair (use --force to regenerate)\n' "$host" "$out"
    SKIPPED+=("$host")
    continue
  fi
  if [ "$FORCE" = 0 ] && { [ -e "$cert" ] || [ -e "$key" ]; }; then
    printf 'error: %s holds an incomplete pair (one of fullchain.pem, privkey.pem); pass --force to replace it\n' "$out" >&2
    FAILED=$((FAILED + 1))
    continue
  fi

  mkdir -p -- "$out" || {
    printf 'error: cannot create %s\n' "$out" >&2
    FAILED=$((FAILED + 1))
    continue
  }
  chmod 0755 -- "$out"
  # Staged and moved into place, so a failed run never leaves a certificate
  # beside a key it does not match.
  TMP_KEY="$out/.privkey.pem.$$"
  TMP_CERT="$out/.fullchain.pem.$$"
  TMP_LOG="$out/.openssl.log.$$"
  if ! openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days "$DAYS" \
    -subj "/CN=$host" -addext "subjectAltName=$san" \
    -keyout "$TMP_KEY" -out "$TMP_CERT" >"$TMP_LOG" 2>&1; then
    printf 'error: openssl failed for %s:\n' "$host" >&2
    sed 's/^/  /' "$TMP_LOG" >&2
    rm -f -- "$TMP_KEY" "$TMP_CERT" "$TMP_LOG"
    TMP_KEY=""
    TMP_CERT=""
    TMP_LOG=""
    FAILED=$((FAILED + 1))
    continue
  fi
  chmod 0600 -- "$TMP_KEY"
  chmod 0644 -- "$TMP_CERT"
  mv -f -- "$TMP_KEY" "$key"
  TMP_KEY=""
  mv -f -- "$TMP_CERT" "$cert"
  TMP_CERT=""
  rm -f -- "$TMP_LOG"
  TMP_LOG=""
  printf 'wrote %s (RSA-2048, %s day(s), SAN %s)\n' "$out" "$DAYS" "$san"
  WRITTEN+=("$host")
done

if [ "${#WRITTEN[@]}" -eq 0 ] && [ "${#SKIPPED[@]}" -eq 0 ]; then
  exit 1
fi

cat <<EOF

Point config.yaml at these files (absolute paths, so they work from any cwd):

  domains:
EOF
for host in ${WRITTEN[@]+"${WRITTEN[@]}"} ${SKIPPED[@]+"${SKIPPED[@]}"}; do
  printf '    - name: %s\n      cert_path: %s/%s/fullchain.pem\n      key_path: %s/%s/privkey.pem\n' \
    "$host" "$DIR_ABS" "$host" "$DIR_ABS" "$host"
done
cat <<EOF

No cert_path/key_path is needed when the certs directory is this one:
  CAUTERP_CERTS_DIR=$DIR_ABS
EOF

[ "$FAILED" -eq 0 ] || exit 1
