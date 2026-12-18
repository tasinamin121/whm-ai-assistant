#!/bin/bash
# Run as root on the WHM server, from inside the cloned repo (recommended: /opt/whm-ai-assistant).
set -e
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
APP=/opt/whm-ai-assistant
CGI=/usr/local/cpanel/whostmgr/docroot/cgi/ai_assistant

mkdir -p "$APP" "$CGI"
if [ "$SRC_DIR" != "$APP" ]; then
  cp -r "$SRC_DIR/backend" "$SRC_DIR/plugin" "$SRC_DIR/install.sh" "$SRC_DIR/update.sh" "$APP/"
fi

python3 -m venv "$APP/venv"
"$APP/venv/bin/pip" install -r "$APP/backend/requirements.txt"

if [ ! -f "$APP/backend/.env" ]; then
  cp "$APP/backend/.env.example" "$APP/backend/.env"
  sed -i "s/long-random-string/$(openssl rand -hex 24)/" "$APP/backend/.env"
fi
chmod 600 "$APP/backend/.env"

grep '^BACKEND_TOKEN=' "$APP/backend/.env" | cut -d= -f2 > "$CGI/token"
chmod 600 "$CGI/token"

# Create dedicated local SSH key for the assistant if missing
if [ ! -f /root/.ssh/whm_assistant ]; then
  mkdir -p /root/.ssh && chmod 700 /root/.ssh
  ssh-keygen -t ed25519 -N "" -f /root/.ssh/whm_assistant >/dev/null
  cat /root/.ssh/whm_assistant.pub >> /root/.ssh/authorized_keys
  chmod 600 /root/.ssh/authorized_keys
  ssh-keyscan -H 127.0.0.1 >> /root/.ssh/known_hosts 2>/dev/null
fi

cp "$APP/plugin/ai_assistant.cgi" "$APP/plugin/ui.html" "$CGI/"
PY3=$(command -v python3 || echo /usr/bin/python3)
sed -i 's/\r$//' "$CGI/ai_assistant.cgi"
sed -i "1s|^#!.*|#!$PY3|" "$CGI/ai_assistant.cgi"
chmod 700 "$CGI/ai_assistant.cgi"

cat > /etc/systemd/system/whm-ai-assistant.service <<EOF
[Unit]
Description=WHM AI Assistant
After=network.target
[Service]
WorkingDirectory=$APP/backend
ExecStart=$APP/venv/bin/uvicorn app:app --host 127.0.0.1 --port 8765
Restart=always
[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload && systemctl enable --now whm-ai-assistant
/usr/local/cpanel/bin/register_appconfig "$APP/plugin/ai_assistant.conf"
echo "Installed! Open WHM > Plugins > AI Server Assistant and set your Gemini API key in Settings."
