#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "install-container.sh must be run as root" >&2
  exit 1
fi

INSTALL_DIR=$(cd "$(dirname "$0")/.." && pwd)
TARGET_DIR=/srv/app/nasmanager
# The container shares the host network namespace, so this is the address Kestrel itself binds.
# Keep it on loopback and front it with nginx: the portal trusts forwarded headers (real client IP,
# X-Forwarded-Proto) only from loopback, and a non-loopback bind would also expose cleartext HTTP.
WEB_BIND=${1:-127.0.0.1}
HELPER_SOCKET=/run/nasmanager/helper.sock

if [[ ! $WEB_BIND =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$|^localhost$ ]]; then
  echo "listen address must be a plain IPv4 address or localhost (e.g. 127.0.0.1), got: $WEB_BIND" >&2
  exit 1
fi
if [[ ! $WEB_BIND =~ ^(127\.|localhost$) ]]; then
  echo "WARNING: binding $WEB_BIND:5027 exposes the portal on that interface without TLS." >&2
  echo "         Prefer 127.0.0.1 plus a reverse proxy carrying X-Forwarded-For/Proto." >&2
fi

if [[ ! -f "$INSTALL_DIR/helper/helper.bin" || ! -d "$INSTALL_DIR/web" || ! -d "$INSTALL_DIR/container" ]]; then
  echo "run this script from the extracted staging directory (web/, helper/, container/ must be present)" >&2
  exit 1
fi

if [[ ! -f "$INSTALL_DIR/web/NASManager.dll" ]]; then
  echo "web assembly NASManager.dll not found in web/" >&2
  exit 1
fi

echo "==> Installing docker engine..."
if ! command -v docker >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq docker.io docker-compose
fi
systemctl enable --now docker

echo "==> Creating nasmanager user..."
if ! id -u nasmanager &>/dev/null; then
  useradd -r -s /usr/sbin/nologin -d "$TARGET_DIR" nasmanager
fi

echo "==> Staging files into $TARGET_DIR ..."
mkdir -p "$TARGET_DIR/config" "$TARGET_DIR/helper" "$TARGET_DIR/keys"
rm -rf "$TARGET_DIR/web"
mv "$INSTALL_DIR/web" "$TARGET_DIR/web"
mv "$INSTALL_DIR/helper/helper.bin" "$TARGET_DIR/helper/helper.bin"
cp "$INSTALL_DIR/container/Dockerfile" "$INSTALL_DIR/container/compose.yaml" "$TARGET_DIR/"
cp "$INSTALL_DIR/container/.dockerignore" "$TARGET_DIR/.dockerignore"
install -m 644 "$INSTALL_DIR/container/nasmanager-helper.service" /etc/systemd/system/nasmanager-helper.service
if [[ ! -f "$TARGET_DIR/config/appsettings.json" ]]; then
  install -m 644 "$INSTALL_DIR/container/appsettings.container.example.json" "$TARGET_DIR/config/appsettings.json"
  echo "  installed the example config; edit it before logging in"
fi
mkdir -p "$TARGET_DIR/helper/state"
chown -R root:root "$TARGET_DIR" /etc/systemd/system/nasmanager-helper.service
# Portal.Mail puts an SMTP password in this file; root:root 644 would let every local account read it,
# while the web process only needs group read (gid nasmanager) to bind-mount it into the container.
chown root:nasmanager "$TARGET_DIR/config/appsettings.json"
chmod 640 "$TARGET_DIR/config/appsettings.json"
chmod 755 "$TARGET_DIR/helper/helper.bin"
chmod 700 "$TARGET_DIR/helper/state"
chown -R nasmanager:nasmanager "$TARGET_DIR/keys"
chmod 700 "$TARGET_DIR/keys"

echo "==> Preparing the admin settings directory..."
# The helper writes /etc/nasmanager/settings.json as root; the container only reads it, mounted read-only below.
mkdir -p /etc/nasmanager
chown root:root /etc/nasmanager
chmod 755 /etc/nasmanager

WEB_UID=$(id -u nasmanager)
WEB_GID=$(id -g nasmanager)
WEB_TAG=$(date +%Y%m%d-%H%M%S)
HOST_NAME=$(hostname)
cat > "$TARGET_DIR/.env" <<EOF
WEB_TAG=$WEB_TAG
WEB_UID=$WEB_UID
WEB_GID=$WEB_GID
WEB_BIND=$WEB_BIND
HOST_NAME=$HOST_NAME
EOF
chmod 644 "$TARGET_DIR/.env"

echo "==> Starting the privileged helper..."
systemctl daemon-reload
systemctl enable --now nasmanager-helper
systemctl restart nasmanager-helper
for _ in {1..20}; do
  [[ -S $HELPER_SOCKET ]] && break
  sleep 0.5
done
if [[ ! -S $HELPER_SOCKET ]]; then
  echo "helper socket $HELPER_SOCKET never appeared; check: journalctl -u nasmanager-helper -n 50" >&2
  exit 1
fi
echo "  socket $(stat -c '%A %U:%G %n' "$HELPER_SOCKET")"

echo "==> Building and starting the web container..."
COMPOSE="docker compose"
docker compose version >/dev/null 2>&1 || COMPOSE=docker-compose
cd "$TARGET_DIR"
$COMPOSE build
$COMPOSE down --remove-orphans >/dev/null 2>&1 || true
$COMPOSE up -d

echo
echo "=============================="
echo "  Container deployment complete!"
echo "=============================="
echo
echo "  Config:        $TARGET_DIR/config/appsettings.json   (shared by web and helper)"
echo "  Compose:       $TARGET_DIR/compose.yaml  .env (tag $WEB_TAG, uid $WEB_UID:$WEB_GID)"
echo "  Listen:        http://$WEB_BIND:5027  (host network namespace, no port publishing)"
if [[ $WEB_BIND =~ ^(127\.|localhost$) ]]; then
  echo "                 front it with nginx: proxy_pass http://$WEB_BIND:5027 and pass"
  echo "                 Host, X-Forwarded-For and X-Forwarded-Proto"
fi
echo "  Web logs:      journalctl -t nasmanager -f"
echo "  Helper logs:   journalctl -u nasmanager-helper -f"
echo "  Helper socket: $HELPER_SOCKET (0660 root:$(id -gn nasmanager))"
echo "  Status:        docker ps -a --filter name=nasmanager; systemctl status nasmanager-helper"
