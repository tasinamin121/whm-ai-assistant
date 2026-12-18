#!/bin/bash
# Pull latest updates from GitHub, update dependencies and plugin files, and restart service.
set -e
APP=/opt/whm-ai-assistant
CGI=/usr/local/cpanel/whostmgr/docroot/cgi/ai_assistant

cd "$APP"
git fetch origin
git reset --hard "origin/$(git rev-parse --abbrev-ref HEAD)"
"$APP/venv/bin/pip" install -q -r "$APP/backend/requirements.txt"
cp "$APP/plugin/ai_assistant.cgi" "$APP/plugin/ui.html" "$CGI/"
PY3=$(command -v python3 || echo /usr/bin/python3)
sed -i 's/\r$//' "$CGI/ai_assistant.cgi"
sed -i "1s|^#!.*|#!$PY3|" "$CGI/ai_assistant.cgi"
chmod 700 "$CGI/ai_assistant.cgi"

if [ "$1" != "--no-restart" ]; then
  systemctl restart whm-ai-assistant
fi
echo "Updated successfully."
