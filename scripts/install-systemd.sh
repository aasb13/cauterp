#!/usr/bin/env bash
#
# Install cauterp as a systemd service.
#
#   sudo ./scripts/install-systemd.sh                  # build, install, do not start
#   sudo ./scripts/install-systemd.sh --start          # ... then enable and (re)start
#   sudo ./scripts/install-systemd.sh --no-build       # install the existing binary
#   sudo ./scripts/install-systemd.sh --uninstall      # stop, disable, remove unit + binary
#   sudo ./scripts/install-systemd.sh --uninstall --purge
#
# Idempotent: safe to re-run after a rebuild. An existing config.yaml, the
# certs directory and any systemd drop-in the operator wrote are never
# overwritten.
#
# The script always rebuilds from the checkout it lives in, with `--locked`, so
# the binary it installs matches the source at the path you ran it from. Pass
# `--no-build` to install a binary you built yourself (or one from a release
# archive); without it a stale `target/release/cauterp` is never silently
# installed.
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

# --- paths (override via environment if you need a different layout) ----------
BIN_SRC="${CAUTERP_BIN_SRC:-$REPO_ROOT/target/release/cauterp}"
BIN_DST="${CAUTERP_BIN_DST:-/usr/local/bin/cauterp}"
CONFIG_DIR="${CAUTERP_CONFIG_DIR:-/etc/cauterp}"
CERTS_DIR="${CAUTERP_CERTS_DIR:-/etc/cauterp/certs}"
LOG_DIR="${CAUTERP_LOG_DIR:-/var/log/cauterp}"
UNIT_SRC="$REPO_ROOT/cauterp.service"
UNIT_DST="/etc/systemd/system/cauterp.service"
# The unit's own defaults. A path override is only meaningful if the unit is
# told about it, which is what the drop-in below does.
UNIT_BIN_DST="/usr/local/bin/cauterp"
UNIT_CONFIG_DIR="/etc/cauterp"
UNIT_CERTS_DIR="/etc/cauterp/certs"
UNIT_LOG_DIR="/var/log/cauterp"
DROPIN_DIR="/etc/systemd/system/cauterp.service.d"
DROPIN="$DROPIN_DIR/50-cauterp-install-paths.conf"
SERVICE_USER="cauterp"

DO_BUILD=1
DO_VALIDATE=1
DO_ENABLE=0
DO_START=0
UNINSTALL=0
PURGE=0

fatal() { printf 'fatal: %s\n' "$*" >&2; exit 1; }
warn() { printf 'warning: %s\n' "$*" >&2; }

usage() {
  cat <<'EOF'
Usage: sudo ./scripts/install-systemd.sh [options]

  -h, --help        Show this help.
      --no-build    Do not run cargo; install CAUTERP_BIN_SRC as it is.
      --no-validate Skip the config/certificate preflight (still parsed by the
                    daemon at start).
      --enable      Enable the unit at boot.
      --start       Enable at boot and (re)start the service now.
      --uninstall   Stop and disable the service, remove the unit, the managed
                    drop-in and the installed binary. Configuration, certs and
                    logs are left in place.
      --purge       With --uninstall: also delete the config, certs and log
                    directories and the cauterp service user.

Environment overrides (defaults in parentheses):
  CAUTERP_BIN_SRC   (target/release/cauterp in this checkout)
  CAUTERP_BIN_DST   (/usr/local/bin/cauterp)
  CAUTERP_CONFIG_DIR (/etc/cauterp)
  CAUTERP_CERTS_DIR (/etc/cauterp/certs)
  CAUTERP_LOG_DIR   (/var/log/cauterp)

Non-default paths are written into a systemd drop-in so the installed unit
actually uses them; the shipped cauterp.service is never edited.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h | --help) usage; exit 0 ;;
    --no-build) DO_BUILD=0 ;;
    --no-validate) DO_VALIDATE=0 ;;
    --enable) DO_ENABLE=1 ;;
    --start) DO_START=1; DO_ENABLE=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --purge) PURGE=1 ;;
    *) usage >&2; fatal "unknown argument: $1" ;;
  esac
  shift
done

# --- preflight ---------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || fatal "must run as root (creates a system user and installs to /usr/local/bin, /etc, /var/log and the systemd unit)"
[ -d /run/systemd/system ] || fatal "systemd is not running (no /run/systemd/system); use the Docker image instead of this script"
[ -f "$UNIT_SRC" ] || fatal "unit file not found at $UNIT_SRC"
for path in "$BIN_DST" "$UNIT_DST"; do
  case "$path" in /*) ;; *) fatal "path is not absolute: $path" ;; esac
done

if [ "$PURGE" = 1 ] && [ "$UNINSTALL" = 0 ]; then
  fatal "--purge only makes sense together with --uninstall"
fi

# Delete a directory only if it is an absolute path that is safe to remove.
# --purge is the one destructive mode in this script, so the guard is checked
# once more here rather than trusting the environment overrides above.
purge_dir() {
  local p=$1
  case "$p" in
    / | /bin | /etc | /home | /lib | /lib64 | /opt | /root | /run | /sbin | /srv | /usr | /var) fatal "refusing to purge $p" ;;
    /*/*) ;;
    *) fatal "refusing to purge non-nested path: $p" ;;
  esac
  if [ -d "$p" ]; then
    echo "==> removing $p"
    rm -rf -- "$p"
  fi
}

purge_user() {
  if getent passwd "$SERVICE_USER" >/dev/null; then
    echo "==> removing system user '$SERVICE_USER'"
    userdel "$SERVICE_USER" 2>/dev/null || warn "userdel $SERVICE_USER failed; the user still exists"
  fi
}

# --- uninstall ---------------------------------------------------------------
if [ "$UNINSTALL" = 1 ]; then
  if systemctl list-unit-files cauterp.service >/dev/null 2>&1; then
    systemctl stop cauterp 2>/dev/null || true
    systemctl disable cauterp 2>/dev/null || true
  fi
  echo "==> removing $UNIT_DST and $DROPIN"
  rm -f -- "$UNIT_DST" "$DROPIN"
  rmdir --ignore-fail-on-non-empty "$DROPIN_DIR" 2>/dev/null || true
  systemctl daemon-reload 2>/dev/null || true
  echo "==> removing $BIN_DST"
  rm -f -- "$BIN_DST"
  if [ "$PURGE" = 1 ]; then
    purge_dir "$CONFIG_DIR"
    # Certs may live outside the config dir (Certbot, a custom layout); the
    # override is honoured, and a shared directory like /etc/letsencrypt is
    # never touched because it is not one of the paths this script creates.
    [ "$CERTS_DIR" = "$CONFIG_DIR" ] || purge_dir "$CERTS_DIR"
    purge_dir "$LOG_DIR"
    purge_user
  else
    echo
    echo "Configuration ($CONFIG_DIR), certificates ($CERTS_DIR) and logs ($LOG_DIR)"
    echo "were kept. Re-run with --uninstall --purge to delete them too."
  fi
  exit 0
fi

# --- build -------------------------------------------------------------------
# Build as the invoking user, never as root: root usually has no cargo on PATH,
# and a root-owned target/ makes the developer's next local build fail. The
# repository path and flags are passed as positional arguments so a checkout
# path containing spaces or quotes survives the trip through `su`.
build_release() {
  local -a cargo_args=(build --release --locked)
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    if ! su -l "$SUDO_USER" -s /bin/bash -c 'command -v cargo >/dev/null' </dev/null; then
      fatal "cargo is not on PATH for '$SUDO_USER'; build the binary first (cargo build --release --locked) and re-run with --no-build"
    fi
    # shellcheck disable=SC2016  # $1/$@ expand in the login shell, not here
    # `--` ends su's own option parsing: without it a `--release` argument is
    # rejected by su ("unrecognized option") before the shell ever sees it.
    su -l "$SUDO_USER" -s /bin/bash -c 'cd -- "$1" && shift && exec cargo "$@"' \
      -- bash "$REPO_ROOT" "${cargo_args[@]}" </dev/null
  else
    (cd "$REPO_ROOT" && cargo "${cargo_args[@]}")
  fi
}

if [ "$DO_BUILD" = 1 ]; then
  echo "==> building release binary (cargo build --release --locked)"
  build_release
fi
[ -x "$BIN_SRC" ] || fatal "no executable at $BIN_SRC; run 'cargo build --release --locked' or drop --no-build"

version="$("$BIN_SRC" --version 2>/dev/null || true)"
case "$version" in
  cauterp\ *) echo "==> $BIN_SRC is $version" ;;
  *) fatal "$BIN_SRC does not run as cauterp (--version said '${version:-nothing}'); is it the right binary for this architecture?" ;;
esac

# --- dedicated non-root system user (idempotent) -----------------------------
if ! getent passwd "$SERVICE_USER" >/dev/null; then
  echo "==> creating system user '$SERVICE_USER'"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
else
  echo "==> system user '$SERVICE_USER' already exists"
fi

# --- directories -------------------------------------------------------------
echo "==> creating directories"
install -d -o root -g root -m 0755 "$CONFIG_DIR"
install -d -o root -g root -m 0755 "$CERTS_DIR"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$LOG_DIR"

# --- binary ------------------------------------------------------------------
# Install to a temporary name in the destination directory, then rename it into
# place. A plain `install` over a running binary fails with ETXTBSY ("Text file
# busy"), and a partially written binary left at the destination after an
# interrupted copy is worse than no update at all. rename(2) is atomic and the
# running process keeps its already-mapped inode.
TMP_BIN=""
cleanup() { [ -z "$TMP_BIN" ] || rm -f -- "$TMP_BIN"; }
trap cleanup EXIT
TMP_BIN="$BIN_DST.tmp.$$"
echo "==> installing binary to $BIN_DST"
install -m 0755 -- "$BIN_SRC" "$TMP_BIN"
mv -f -- "$TMP_BIN" "$BIN_DST"
TMP_BIN=""

# --- config (only if absent; never overwrite an operator's config) ------------
if [ ! -f "$CONFIG_DIR/config.yaml" ]; then
  if [ -f "$REPO_ROOT/config.yaml" ]; then
    echo "==> seeding $CONFIG_DIR/config.yaml from the repo example"
    install -m 0644 -- "$REPO_ROOT/config.yaml" "$CONFIG_DIR/config.yaml"
  else
    echo "==> no config.yaml found to seed; the service writes a default on first start"
  fi
else
  echo "==> config already present at $CONFIG_DIR/config.yaml (left untouched)"
fi

# --- unit + path drop-in ------------------------------------------------------
# The shipped unit hardcodes the default paths. When an override points
# elsewhere, express it in a drop-in systemd merges over the unit, instead of
# rewriting the unit (which the next install would overwrite) or ignoring the
# override (which would leave the service reading the default paths). The unit
# runs under ProtectSystem=strict, so a non-default log dir has to be named in
# ReadWritePaths= too, which a drop-in resets before adding it.
echo "==> installing systemd unit to $UNIT_DST"
install -D -m 0644 -- "$UNIT_SRC" "$UNIT_DST"

if [ "$BIN_DST" != "$UNIT_BIN_DST" ] || [ "$CONFIG_DIR" != "$UNIT_CONFIG_DIR" ] ||
   [ "$CERTS_DIR" != "$UNIT_CERTS_DIR" ] || [ "$LOG_DIR" != "$UNIT_LOG_DIR" ]; then
  echo "==> recording non-default paths in $DROPIN"
  install -d -m 0755 "$DROPIN_DIR"
  {
    echo "# Written by scripts/install-systemd.sh; it is replaced on every"
    echo "# install and removed by --uninstall. Do not edit: put your own"
    echo "# overrides in a separate .conf file in this directory."
    echo "[Service]"
    printf 'Environment="CAUTERP_CONFIG=%s/config.yaml"\n' "$CONFIG_DIR"
    printf 'Environment="CAUTERP_CERTS_DIR=%s"\n' "$CERTS_DIR"
    printf 'Environment="CAUTERP_LOG_DIR=%s"\n' "$LOG_DIR"
    if [ "$BIN_DST" != "$UNIT_BIN_DST" ]; then
      echo "# An empty assignment clears the unit's ExecStart before replacing it."
      echo "ExecStart="
      printf 'ExecStart="%s"\n' "$BIN_DST"
    fi
    if [ "$LOG_DIR" != "$UNIT_LOG_DIR" ]; then
      echo "ReadWritePaths="
      printf 'ReadWritePaths="%s"\n' "$LOG_DIR"
    fi
  } >"$DROPIN"
elif [ -f "$DROPIN" ]; then
  echo "==> removing the path drop-in left by an earlier install with overrides"
  rm -f -- "$DROPIN"
  rmdir --ignore-fail-on-non-empty "$DROPIN_DIR" 2>/dev/null || true
fi
systemctl daemon-reload

# --- preflight: the same checks the unit will hit at start --------------------
# `--dump-config` parses, validates and normalises without touching certs, so a
# typo in the config is caught here rather than as a restart loop. When certs
# are present, the full `--validate` runs as the service user: that is the only
# way to prove the cauterp user can actually read the files, which root can
# always do and which is the most common deployment mistake. Both subcommands
# exit before logging is initialised, so they need no writable log directory.
if [ "$DO_VALIDATE" = 1 ]; then
  echo "==> validating $CONFIG_DIR/config.yaml"
  "$BIN_DST" --dump-config --config "$CONFIG_DIR/config.yaml" >/dev/null ||
    fatal "config validation failed (run: $BIN_DST --dump-config --config $CONFIG_DIR/config.yaml)"

  if [ -n "$(find "$CERTS_DIR" -mindepth 1 -maxdepth 1 -type d -print -quit 2>/dev/null)" ]; then
    echo "==> validating config + certificates as '$SERVICE_USER'"
    if command -v runuser >/dev/null 2>&1; then
      runuser -u "$SERVICE_USER" -- "$BIN_DST" --validate \
        --config "$CONFIG_DIR/config.yaml" --certs-dir "$CERTS_DIR"
    else
      su -s /bin/sh "$SERVICE_USER" -c "$(printf '%q --validate --config %q --certs-dir %q' \
        "$BIN_DST" "$CONFIG_DIR/config.yaml" "$CERTS_DIR")"
    fi || fatal "certificate validation failed as '$SERVICE_USER'; check that the cert and key files are readable by that user (chown root:$SERVICE_USER + chmod 0640, or setfacl for a Certbot live/ layout) and re-run"
  else
    echo "==> no certificate directories under $CERTS_DIR yet; the certificate half of --validate is skipped"
  fi
fi

# --- enable / start -----------------------------------------------------------
if [ "$DO_ENABLE" = 1 ]; then
  echo "==> enabling cauterp.service at boot"
  systemctl enable cauterp
fi
if [ "$DO_START" = 1 ]; then
  if systemctl is-active --quiet cauterp; then
    echo "==> restarting cauterp.service"
    systemctl restart cauterp
  else
    echo "==> starting cauterp.service"
    systemctl start cauterp
  fi
fi

# --- next steps ---------------------------------------------------------------
if systemctl is-active --quiet cauterp && [ "$DO_START" = 0 ]; then
  echo
  echo "note: cauterp is running the previous binary. 'systemctl restart cauterp'"
  echo "      switches it to the one just installed (or re-run with --start)."
fi

cat <<EOF

Installed. Next steps:

1. Place certificates for each domain. With the default layout:
     $CERTS_DIR/<domain>/fullchain.pem
     $CERTS_DIR/<domain>/privkey.pem
   Make them readable by the $SERVICE_USER user, e.g.:
     chown root:$SERVICE_USER $CERTS_DIR/<domain>/*.pem
     chmod 0640 $CERTS_DIR/<domain>/*.pem

   Or point cert_path/key_path in $CONFIG_DIR/config.yaml at Certbot's layout
   (/etc/letsencrypt/live/<domain>/) and grant the $SERVICE_USER user read access:
     setfacl -R -m u:$SERVICE_USER:rX /etc/letsencrypt/live /etc/letsencrypt/archive

   Re-check at any time (config + certificates, as the service runs them):
     $BIN_DST --validate --config $CONFIG_DIR/config.yaml --certs-dir $CERTS_DIR

2. Edit $CONFIG_DIR/config.yaml to define your domains/backends.
EOF

if [ "$DO_START" = 1 ]; then
  cat <<EOF

3. cauterp.service is enabled and running. Check it with:
     systemctl status cauterp && journalctl -u cauterp -f
EOF
else
  cat <<EOF

3. Enable and start the service:
     systemctl enable --now cauterp
EOF
fi
