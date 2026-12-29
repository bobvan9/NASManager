#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "install.sh must be run as root" >&2
  exit 1
fi

INSTALL_DIR=$(cd "$(dirname "$0")" && pwd)

if [[ ! -f "$INSTALL_DIR/helper/helper.bin" ]]; then
  echo "install.sh must be run from the extracted archive (helper/helper.bin must be present)" >&2
  exit 1
fi

echo "==> Creating nasmanager user..."
if ! id -u nasmanager &>/dev/null; then
  useradd -r -s /usr/sbin/nologin -d /srv/nasmanager nasmanager
fi

echo "==> Preserving existing config..."
OLD_CONFIG=""
if [[ -f /srv/nasmanager/web/appsettings.json ]]; then
  OLD_CONFIG=$(mktemp)
  cp /srv/nasmanager/web/appsettings.json "$OLD_CONFIG"
  echo "  backed up appsettings.json"
fi

echo "==> Deploying to /srv/nasmanager ..."
mkdir -p /srv/nasmanager
rm -rf /srv/nasmanager/web /srv/nasmanager/helper
mv "$INSTALL_DIR/web" /srv/nasmanager/web
mv "$INSTALL_DIR/helper" /srv/nasmanager/helper

if [[ ! -f "/srv/nasmanager/web/NASManager.dll" ]]; then
  echo "web assembly NASManager.dll not found in web/" >&2
  exit 1
fi

if [[ -n "$OLD_CONFIG" ]]; then
  cp "$OLD_CONFIG" /srv/nasmanager/web/appsettings.json
  rm -f "$OLD_CONFIG"
  echo "  restored appsettings.json"
fi

echo "==> Setting permissions..."
chown -R root:root /srv/nasmanager/web /srv/nasmanager/helper
chmod 755 /srv/nasmanager/helper/helper.bin
find /srv/nasmanager/web -type d -exec chmod 755 {} \;
find /srv/nasmanager/web -type f -exec chmod 644 {} \;

echo "==> Configuring writable directories..."
KEYS_DIR=$(sed -n 's/.*"DataProtectionPath"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /srv/nasmanager/web/appsettings.json | head -n1)
KEYS_DIR=${KEYS_DIR:-/srv/nasmanager/keys}
mkdir -p "$KEYS_DIR" /srv/nasmanager/state
chown -R nasmanager:nasmanager "$KEYS_DIR" /srv/nasmanager/state
chmod 700 "$KEYS_DIR" /srv/nasmanager/state

echo "==> Preparing the admin settings directory..."
# /Admin/Settings writes /etc/nasmanager/settings.json through the helper; the site only reads it.
mkdir -p /etc/nasmanager
chown root:root /etc/nasmanager
chmod 755 /etc/nasmanager

echo "==> Writing sudoers..."
cat > /etc/sudoers.d/nasmanager <<'EOF'
Defaults:nasmanager env_reset
Defaults:nasmanager secure_path=/usr/sbin:/usr/bin:/sbin:/bin
nasmanager ALL=(root) NOPASSWD: /srv/nasmanager/helper/helper.bin
EOF
chmod 440 /etc/sudoers.d/nasmanager

echo "==> Writing systemd service..."
cat > /etc/systemd/system/nasmanager.service <<'EOF'
[Unit]
Description=NASManager Samba Portal
After=network.target smbd.service

[Service]
User=nasmanager
Group=nasmanager
WorkingDirectory=/srv/nasmanager/web
ExecStart=/usr/bin/dotnet /srv/nasmanager/web/NASManager.dll
Environment=ASPNETCORE_ENVIRONMENT=Production
Environment=ASPNETCORE_URLS=http://127.0.0.1:5027
Restart=on-failure
RestartSec=5
UMask=0077

[Install]
WantedBy=multi-user.target
EOF

echo "==> Enabling & restarting service..."
systemctl daemon-reload
systemctl enable --now nasmanager
systemctl restart nasmanager

echo
echo "=============================="
echo "  Installation complete!"
echo "=============================="
echo
echo "  Config:               /srv/nasmanager/web/appsettings.json"
echo "  Logs:                 journalctl -u nasmanager -f"
echo "  Status:               systemctl status nasmanager"
echo "  Helper logs:          journalctl | grep nasmanager-helper"
echo