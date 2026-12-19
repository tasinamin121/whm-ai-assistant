#!/bin/bash
# Pull latest updates from GitHub, update dependencies and plugin files, and restart service.
set -e
APP=/opt/whm-ai-assistant
CGI=/usr/local/cpanel/whostmgr/docroot/cgi/ai_assistant
CONF_DIR=/etc/whm-ai-assistant

mkdir -p "$CONF_DIR" && chmod 700 "$CONF_DIR"
if [ -f "$APP/backend/.env" ]; then
  cp -f "$APP/backend/.env" "$CONF_DIR/env.bak"
  chmod 600 "$CONF_DIR/env.bak"
  # Migrate existing API key/model to persistent settings.env if not yet saved there
  if [ ! -f "$CONF_DIR/settings.env" ]; then
    grep -E '^(GEMINI_API_KEY|GEMINI_MODEL)=' "$APP/backend/.env" > "$CONF_DIR/settings.env" || true
    chmod 600 "$CONF_DIR/settings.env"
  fi
fi

cd "$APP"
git fetch origin
git reset --hard "origin/$(git rev-parse --abbrev-ref HEAD)"

if [ ! -f "$APP/backend/.env" ] && [ -f "$CONF_DIR/env.bak" ]; then
  cp -f "$CONF_DIR/env.bak" "$APP/backend/.env"
  chmod 600 "$APP/backend/.env"
fi
"$APP/venv/bin/pip" install -q -r "$APP/backend/requirements.txt"
cp "$APP/plugin/ai_assistant.cgi" "$APP/plugin/ui.html" "$CGI/"
PY3=$(command -v python3 || echo /usr/bin/python3)
sed -i 's/\r$//' "$CGI/ai_assistant.cgi"
sed -i "1s|^#!.*|#!$PY3|" "$CGI/ai_assistant.cgi"
chmod 700 "$CGI/ai_assistant.cgi"
cp -f "$APP/plugin/ai_assistant.conf" "$CGI/ai_assistant.conf"
/usr/local/cpanel/bin/register_appconfig "$APP/plugin/ai_assistant.conf" >/dev/null 2>&1 || true

if [ "$1" != "--no-restart" ]; then
  systemctl restart whm-ai-assistant
fi
echo "Updated successfully."
