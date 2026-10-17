#!/usr/bin/env bash
#
# Install cauterp as a systemd service.
#
# Run as root, from the repository root:
#   sudo ./scripts/install-systemd.sh
#
# Idempotent: safe to re-run after a rebuild to pick up a new binary. The
# operator's existing config.yaml and certs are never overwritten.
set -euo pipefail

# --- paths (override via environment if you need a different layout) ----------
BIN_SRC="${CAUTERP_BIN_SRC:-target/release/cauterp}"
BIN_DST="${CAUTERP_BIN_DST:-/usr/local/bin/cauterp}"
CONFIG_DIR="${CAUTERP_CONFIG_DIR:-/etc/cauterp}"
CERTS_DIR="${CAUTERP_CERTS_DIR:-/etc/cauterp/certs}"
LOG_DIR="${CAUTERP_LOG_DIR:-/var/log/cauterp}"
UNIT_SRC="$(cd "$(dirname "$0")/.." && pwd)/cauterp.service"
UNIT_DST="/etc/systemd/system/cauterp.service"
SERVICE_USER="cauterp"

# --- preflight ---------------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
  echo "fatal: must run as root (creates a system user and installs to" \
       "/usr/local/bin, /etc, /var/log, and the systemd unit)" >&2
  exit 1
fi

if [ ! -f "$UNIT_SRC" ]; then
  echo "fatal: unit file not found at $UNIT_SRC (run from the repo root)" >&2
  exit 1
fi

# Build the release binary if it is not already present. Build as the
# invoking user (who has cargo in PATH), not as root, since cargo is rarely
# in root's PATH and building as root pollutes target/ ownership.
if [ ! -x "$BIN_SRC" ]; then
  echo "==> release binary not found at $BIN_SRC; building (cargo build --release)"
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    su - "$SUDO_USER" -c "cd '$(pwd)' && cargo build --release"
  else
    cargo build --release
  fi
fi
if [ ! -x "$BIN_SRC" ]; then
  echo "fatal: release binary still missing at $BIN_SRC after build" >&2
  exit 1
fi

# --- dedicated non-root system user (idempotent) -----------------------------
if ! getent passwd "$SERVICE_USER" >/dev/null; then
  echo "==> creating system user '$SERVICE_USER'"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
else
  echo "==> system user '$SERVICE_USER' already exists"
fi

# --- directories -------------------------------------------------------------
echo "==> creating directories"
install -d -o root             -g root             -m 0755 "$CONFIG_DIR"
install -d -o root             -g root             -m 0755 "$CERTS_DIR"
install -d -o "$SERVICE_USER"  -g "$SERVICE_USER"  -m 0750 "$LOG_DIR"

# --- binary -------------------------------------------------------------------
echo "==> installing binary to $BIN_DST"
install -m 0755 "$BIN_SRC" "$BIN_DST"

# --- config (only if absent; never overwrite an operator's config) ------------
if [ ! -f "$CONFIG_DIR/config.yaml" ]; then
  if [ -f config.yaml ]; then
    echo "==> seeding $CONFIG_DIR/config.yaml from the repo example"
    install -m 0644 config.yaml "$CONFIG_DIR/config.yaml"
  else
    echo "==> no config.yaml found to seed; the service will write a default on first start"
  fi
else
  echo "==> config already present at $CONFIG_DIR/config.yaml (left untouched)"
fi

# --- unit ---------------------------------------------------------------------
echo "==> installing systemd unit to $UNIT_DST"
install -m 0644 "$UNIT_SRC" "$UNIT_DST"
systemctl daemon-reload

# --- next steps ---------------------------------------------------------------
cat <<EOF

Installed. Next steps:

1. Place certificates for each domain. With the default layout:
     $CERTS_DIR/<domain>/fullchain.pem
     $CERTS_DIR/<domain>/privkey.pem
   Make them readable by the cauterp user, e.g.:
     chown root:$SERVICE_USER $CERTS_DIR/<domain>/*.pem
     chmod 0640 $CERTS_DIR/<domain>/*.pem

   Or point cert_path/key_path in $CONFIG_DIR/config.yaml at Certbot's layout
   (/etc/letsencrypt/live/<domain>/) and grant the cauterp user read access:
     setfacl -R -m u:$SERVICE_USER:rX /etc/letsencrypt/live /etc/letsencrypt/archive

2. Edit $CONFIG_DIR/config.yaml to define your domains/backends.

3. Enable and start the service:
     systemctl enable --now cauterp

4. Check status and logs:
     systemctl status cauterp
     journalctl -u cauterp -f
EOF