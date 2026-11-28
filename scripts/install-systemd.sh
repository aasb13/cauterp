#!/usr/bin/env bash
#
# Install cauterp as a systemd service.
#
#   sudo ./scripts/install-systemd.sh                  # build, install, do not start
#   sudo ./scripts/install-systemd.sh --start          # ... then enable and (re)start
#   sudo ./scripts/install-systemd.sh --no-build       # install the existing binary
#   sudo ./scripts/install-systemd.sh --uninstall      # stop, disable, remove unit + binary
#   sudo ./scripts/install-systemd.sh --uninstall --purge
#   ./scripts/install-systemd.sh --dry-run             # print the plan; needs no root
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
#
# Order matters: the candidate binary is validated against the installed config
# (and, as the service user, against the certificates) BEFORE it replaces the
# installed one, so a config or cert the daemon cannot load leaves everything as
# it was instead of installing a binary and unit that fail on the next restart.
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
DRY_RUN=0

# Candidate binary staged beside the destination, the previous binary's
# pre-swap copy, and a config seeded by this run: all three are undone by the
# exit trap unless this run gets far enough to keep them.
TMP_BIN=""
BACKUP=""
SEEDED_CONFIG=""

fatal() { printf 'fatal: %s\n' "$*" >&2; exit 1; }
warn() { printf 'warning: %s\n' "$*" >&2; }
plan() { printf '    would %s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage: sudo ./scripts/install-systemd.sh [options]

  -h, --help        Show this help.
      --no-build    Do not run cargo; install CAUTERP_BIN_SRC as it is.
      --no-validate Skip the config/certificate preflight (still parsed by the
                    daemon at start).
      --enable      Enable the unit at boot.
      --start       Enable at boot and (re)start the service now; a service
                    that does not become active within 15s is rolled back to
                    the binary that was installed before this run.
      --dry-run     Print every action the install would take, with its resolved
                    paths, and change nothing. Needs no root.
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
    --dry-run) DRY_RUN=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --purge) PURGE=1 ;;
    *) usage >&2; fatal "unknown argument: $1" ;;
  esac
  shift
done

# --- preflight ---------------------------------------------------------------
# A dry run only prints, so it neither needs root nor a running systemd.
if [ "$DRY_RUN" = 1 ]; then
  echo "==> dry run: showing every action, changing nothing"
else
  [ "$(id -u)" -eq 0 ] || fatal "must run as root (creates a system user and installs to /usr/local/bin, /etc, /var/log and the systemd unit); --dry-run prints the plan without root"
  [ -d /run/systemd/system ] || fatal "systemd is not running (no /run/systemd/system); use the Docker image instead of this script"
fi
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
  if [ "$DRY_RUN" = 1 ]; then
    plan "stop and disable cauterp.service"
    plan "remove $UNIT_DST and $DROPIN"
    plan "run systemctl daemon-reload"
    plan "remove $BIN_DST"
    if [ "$PURGE" = 1 ]; then
      plan "remove $CONFIG_DIR, $CERTS_DIR, $LOG_DIR and the '$SERVICE_USER' user"
    else
      plan "keep $CONFIG_DIR, $CERTS_DIR and $LOG_DIR"
    fi
    exit 0
  fi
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

# --- build prerequisites -----------------------------------------------------
# rama's aws-lc-rs provider vendors and compiles aws-lc from C: it needs a C
# compiler, cmake, perl and pkg-config beside cargo. Checked as the user the
# build will run as, before cargo starts, because a missing cmake otherwise
# surfaces minutes into a C build as an error that names no prerequisite.
check_build_prereqs() {
  local -a missing=()
  local -a packages=()
  local tool
  for tool in cargo cc cmake perl pkg-config; do
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
      # shellcheck disable=SC2016  # $1 expands in the login shell, not here
      su -l "$SUDO_USER" -s /bin/bash -c 'command -v "$1" >/dev/null' -- bash "$tool" </dev/null 2>/dev/null ||
        missing+=("$tool")
    else
      command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
    fi
  done
  if [ "${#missing[@]}" -eq 0 ]; then
    return 0
  fi
  for tool in "${missing[@]}"; do
    case "$tool" in
      cargo) ;; # not a Debian package; named separately in the message
      cc) packages+=(build-essential) ;;
      *) packages+=("$tool") ;;
    esac
  done
  local message="missing build prerequisites: ${missing[*]}"
  if [ "${#packages[@]}" -gt 0 ]; then
    message="$message; install the Debian/Ubuntu packages: apt-get install -y ${packages[*]}"
  fi
  case " ${missing[*]} " in
    *" cargo "*)
      message="$message; cargo is not a Debian package, get it from https://rustup.rs or pass --no-build with a binary you built yourself"
      ;;
  esac
  fatal "$message"
}

# --- build -------------------------------------------------------------------
# Build as the invoking user, never as root: root usually has no cargo on PATH,
# and a root-owned target/ makes the developer's next local build fail. The
# repository path and flags are passed as positional arguments so a checkout
# path containing spaces or quotes survives the trip through `su`.
build_release() {
  local -a cargo_args=(build --release --locked)
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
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
  if [ "$DRY_RUN" = 1 ]; then
    plan "check that cargo, cc, cmake, perl and pkg-config are on PATH"
    check_build_prereqs
    plan "build with 'cargo build --release --locked' in $REPO_ROOT"
  else
    echo "==> checking build prerequisites"
    check_build_prereqs
    echo "==> building release binary (cargo build --release --locked)"
    build_release
  fi
fi

if [ "$DO_BUILD" = 0 ]; then
  [ -x "$BIN_SRC" ] || fatal "no executable at $BIN_SRC; run 'cargo build --release --locked' or drop --no-build"
fi

if [ -x "$BIN_SRC" ]; then
  version="$("$BIN_SRC" --version 2>/dev/null || true)"
  case "$version" in
    cauterp\ *) echo "==> $BIN_SRC is $version" ;;
    *) fatal "$BIN_SRC does not run as cauterp (--version said '${version:-nothing}'); is it the right binary for this architecture?" ;;
  esac
elif [ "$DRY_RUN" = 1 ]; then
  plan "check that $BIN_SRC reports a cauterp version once built"
fi

# --- dedicated non-root system user (idempotent) -----------------------------
# Created before validation because the certificate preflight below runs as this
# user; nothing the service loads is installed yet.
if [ "$DRY_RUN" = 1 ]; then
  plan "create the system user '$SERVICE_USER' if it does not exist (useradd --system --no-create-home --shell /usr/sbin/nologin)"
elif ! getent passwd "$SERVICE_USER" >/dev/null; then
  echo "==> creating system user '$SERVICE_USER'"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
else
  echo "==> system user '$SERVICE_USER' already exists"
fi

# --- directories -------------------------------------------------------------
if [ "$DRY_RUN" = 1 ]; then
  plan "create $CONFIG_DIR and $CERTS_DIR (root:root 0755) and $LOG_DIR ($SERVICE_USER:$SERVICE_USER 0750)"
else
  echo "==> creating directories"
  install -d -o root -g root -m 0755 "$CONFIG_DIR"
  install -d -o root -g root -m 0755 "$CERTS_DIR"
  install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$LOG_DIR"
fi

# --- config, seeded only when absent -----------------------------------------
# Seeded before validation so the preflight checks the exact file the unit will
# read. `SEEDED_CONFIG` makes the exit trap remove it again if this run fails
# validation, so a refused install leaves no half-installed config behind.
# CONFIG_WILL_EXIST says whether the daemon will find a config after this run,
# so a dry run plans the validation of a file it is only planning to seed.
CONFIG_WILL_EXIST=0
if [ ! -f "$CONFIG_DIR/config.yaml" ] && [ -f "$REPO_ROOT/config.yaml" ]; then
  CONFIG_WILL_EXIST=1
  if [ "$DRY_RUN" = 1 ]; then
    plan "seed $CONFIG_DIR/config.yaml from $REPO_ROOT/config.yaml"
  else
    echo "==> seeding $CONFIG_DIR/config.yaml from the repo example"
    install -m 0644 -- "$REPO_ROOT/config.yaml" "$CONFIG_DIR/config.yaml"
    SEEDED_CONFIG="$CONFIG_DIR/config.yaml"
  fi
elif [ -f "$CONFIG_DIR/config.yaml" ]; then
  CONFIG_WILL_EXIST=1
  echo "==> config already present at $CONFIG_DIR/config.yaml (left untouched)"
elif [ "$DRY_RUN" = 1 ]; then
  plan "leave $CONFIG_DIR/config.yaml absent; the daemon writes a default on first start"
fi

cleanup() {
  [ -z "$TMP_BIN" ] || rm -f -- "$TMP_BIN"
  [ -z "$BACKUP" ] || rm -f -- "$BACKUP"
  if [ -n "$SEEDED_CONFIG" ]; then
    printf 'removing %s, seeded by this failed run\n' "$SEEDED_CONFIG" >&2
    rm -f -- "$SEEDED_CONFIG"
  fi
}
trap cleanup EXIT

# --- stage the candidate binary ----------------------------------------------
# Staged under a temporary name in the destination directory rather than run
# from the checkout: the service user cannot necessarily reach a developer's
# $HOME, and validation has to prove *that user* can execute the binary the unit
# will run. `install` writes a new inode and the rename below is atomic, so a
# running service keeps its already-mapped binary and never hits ETXTBSY.
if [ "$DRY_RUN" = 1 ]; then
  plan "stage $BIN_SRC as $BIN_DST.tmp.<pid> (mode 0755)"
else
  TMP_BIN="$BIN_DST.tmp.$$"
  echo "==> staging $BIN_SRC as $TMP_BIN"
  install -m 0755 -- "$BIN_SRC" "$TMP_BIN"
fi

# The same checks the unit hits at start, run against the candidate before it is
# installed. `--dump-config` parses, validates and normalises without reading
# certs, so a typo is caught here rather than as a restart loop. When certs are
# present the full `--validate` runs as the service user: that is the only way
# to prove the cauterp user can actually read the files, which root can always
# do and which is the most common deployment mistake. Both subcommands exit
# before logging is initialised, so they need no writable log directory.
validate_candidate() {
  local bin=$1
  "$bin" --dump-config --config "$CONFIG_DIR/config.yaml" >/dev/null ||
    fatal "config validation failed (run: $bin --dump-config --config $CONFIG_DIR/config.yaml)"
  if [ -n "$(find "$CERTS_DIR" -mindepth 1 -maxdepth 1 -type d -print -quit 2>/dev/null)" ]; then
    echo "==> validating config + certificates as '$SERVICE_USER'"
    if command -v runuser >/dev/null 2>&1; then
      runuser -u "$SERVICE_USER" -- "$bin" --validate \
        --config "$CONFIG_DIR/config.yaml" --certs-dir "$CERTS_DIR" ||
        fatal "certificate validation failed as '$SERVICE_USER'; check that the cert and key files are readable by that user (chown root:$SERVICE_USER + chmod 0640, or setfacl for a Certbot live/ layout) and re-run"
    else
      su -s /bin/sh "$SERVICE_USER" -c "$(printf '%q --validate --config %q --certs-dir %q' \
        "$bin" "$CONFIG_DIR/config.yaml" "$CERTS_DIR")" ||
        fatal "certificate validation failed as '$SERVICE_USER'; check that the cert and key files are readable by that user (chown root:$SERVICE_USER + chmod 0640, or setfacl for a Certbot live/ layout) and re-run"
    fi
  else
    echo "==> no certificate directories under $CERTS_DIR yet; the certificate half of --validate is skipped"
  fi
}

if [ "$DO_VALIDATE" = 1 ]; then
  if [ "$CONFIG_WILL_EXIST" = 0 ]; then
    echo "==> no $CONFIG_DIR/config.yaml to validate; the daemon writes a default on first start"
  elif [ "$DRY_RUN" = 1 ]; then
    plan "validate $CONFIG_DIR/config.yaml with the candidate: $BIN_DST.tmp.<pid> --dump-config"
    plan "validate config + certificates as '$SERVICE_USER' ($BIN_DST.tmp.<pid> --validate) when any domain directory exists under $CERTS_DIR"
  else
    echo "==> validating $CONFIG_DIR/config.yaml with the candidate binary"
    validate_candidate "$TMP_BIN"
  fi
else
  echo "==> validation skipped (--no-validate); the daemon parses at start"
fi

# --- install the binary, keeping the previous one for rollback ---------------
# The backup is taken immediately before the swap and removed once the swap has
# survived (with --start) the service becoming active.
if [ "$DRY_RUN" = 1 ]; then
  plan "back up $BIN_DST to $BIN_DST.bak.<pid> if it exists"
  plan "rename $BIN_DST.tmp.<pid> to $BIN_DST"
else
  echo "==> installing binary to $BIN_DST"
  if [ -f "$BIN_DST" ]; then
    BACKUP="$BIN_DST.bak.$$"
    cp -p -- "$BIN_DST" "$BACKUP"
  fi
  mv -f -- "$TMP_BIN" "$BIN_DST"
  TMP_BIN=""
  # The seeded config has been validated against the binary that is now
  # installed, so it is the operator's from here on.
  SEEDED_CONFIG=""
fi

# --- unit + path drop-in ------------------------------------------------------
# The shipped unit hardcodes the default paths. When an override points
# elsewhere, express it in a drop-in systemd merges over the unit, instead of
# rewriting the unit (which the next install would overwrite) or ignoring the
# override (which would leave the service reading the default paths). The unit
# runs under ProtectSystem=strict, so a non-default log dir has to be named in
# ReadWritePaths= too, which a drop-in resets before adding it.
if [ "$DRY_RUN" = 1 ]; then
  plan "install $UNIT_SRC to $UNIT_DST"
else
  echo "==> installing systemd unit to $UNIT_DST"
  install -D -m 0644 -- "$UNIT_SRC" "$UNIT_DST"
fi

if [ "$BIN_DST" != "$UNIT_BIN_DST" ] || [ "$CONFIG_DIR" != "$UNIT_CONFIG_DIR" ] ||
   [ "$CERTS_DIR" != "$UNIT_CERTS_DIR" ] || [ "$LOG_DIR" != "$UNIT_LOG_DIR" ]; then
  if [ "$DRY_RUN" = 1 ]; then
    plan "write $DROPIN recording CAUTERP_CONFIG=$CONFIG_DIR/config.yaml, CAUTERP_CERTS_DIR=$CERTS_DIR and CAUTERP_LOG_DIR=$LOG_DIR for an ExecStart=$BIN_DST"
  else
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
  fi
elif [ -f "$DROPIN" ]; then
  if [ "$DRY_RUN" = 1 ]; then
    plan "remove the path drop-in left by an earlier install with overrides ($DROPIN)"
  else
    echo "==> removing the path drop-in left by an earlier install with overrides"
    rm -f -- "$DROPIN"
    rmdir --ignore-fail-on-non-empty "$DROPIN_DIR" 2>/dev/null || true
  fi
fi

if [ "$DRY_RUN" = 1 ]; then
  plan "run systemctl daemon-reload"
else
  systemctl daemon-reload
fi

# --- enable / start -----------------------------------------------------------
# Undo the swap: rename the pre-install binary back and restart, so a unit that
# fails because of the new binary is not the one systemd keeps retrying.
restore_previous_binary() {
  if [ -z "$BACKUP" ]; then
    printf 'there was no previous binary at %s to restore; fix the cause and re-run\n' "$BIN_DST" >&2
    return 0
  fi
  printf 'rolling back: restoring %s from %s\n' "$BIN_DST" "$BACKUP" >&2
  mv -f -- "$BACKUP" "$BIN_DST"
  BACKUP=""
  systemctl restart cauterp 2>/dev/null || true
}

# Bounded wait: Type=exec reports success once the process has exec'd, so
# "started" is not "staying up". A crash-looping unit still shows transiently
# active between restarts, which is why the caller treats 15s of never being
# active as a failure.
wait_for_active() {
  local _
  for _ in $(seq 1 15); do
    systemctl is-active --quiet cauterp && return 0
    sleep 1
  done
  return 1
}

if [ "$DO_ENABLE" = 1 ]; then
  if [ "$DRY_RUN" = 1 ]; then
    plan "enable cauterp.service at boot (systemctl enable cauterp)"
  else
    echo "==> enabling cauterp.service at boot"
    systemctl enable cauterp
  fi
fi
if [ "$DO_START" = 1 ]; then
  if [ "$DRY_RUN" = 1 ]; then
    plan "start (or restart) cauterp.service and wait up to 15s for it to become active"
    plan "restore the previous binary and restart if it does not"
  else
    if systemctl is-active --quiet cauterp; then
      echo "==> restarting cauterp.service"
      systemctl restart cauterp || true
    else
      echo "==> starting cauterp.service"
      systemctl start cauterp || true
    fi
    if ! wait_for_active; then
      printf 'cauterp.service did not become active within 15s; last journal lines:\n' >&2
      journalctl -u cauterp -n 30 --no-pager >&2 || true
      restore_previous_binary
      exit 1
    fi
    [ -z "$BACKUP" ] || rm -f -- "$BACKUP"
    BACKUP=""
  fi
else
  [ -z "$BACKUP" ] || rm -f -- "$BACKUP"
  BACKUP=""
fi

# --- next steps ---------------------------------------------------------------
if [ "$DRY_RUN" = 0 ]; then
  if systemctl is-active --quiet cauterp && [ "$DO_START" = 0 ]; then
    echo
    echo "note: cauterp is running the previous binary. 'systemctl restart cauterp'"
    echo "      switches it to the one just installed (or re-run with --start)."
  fi
fi

if [ "$DRY_RUN" = 1 ]; then
  echo
  echo "dry run: nothing was changed."
  exit 0
fi

cat <<EOF

Installed. Next steps:

1. Place certificates for each domain. With the default layout:
     $CERTS_DIR/<domain>/fullchain.pem
     $CERTS_DIR/<domain>/privkey.pem
   For a local or staging setup, scripts/gen-certs.sh <domain> writes exactly
   this layout. Otherwise make the files readable by the $SERVICE_USER user:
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
