#!/usr/bin/env python3
# WHM plugin entry. WHM already authenticates root/ACL users before running this CGI.
# GET (no api) -> chat UI.  ?api=chat|confirm|settings|update -> proxied to local backend.
import os, sys, json, urllib.request, urllib.error, urllib.parse

BACKEND = "http://127.0.0.1:8765"
TOKEN = open("/usr/local/cpanel/whostmgr/docroot/cgi/ai_assistant/token").read().strip()

remote_user = os.environ.get("REMOTE_USER", "").strip()
if remote_user and remote_user != "root":
    print("Status: 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nAccess denied: root only.")
    sys.exit()

qs = urllib.parse.parse_qs(os.environ.get("QUERY_STRING", ""))
api = qs.get("api", [""])[0]

if api:
    if api not in ("chat", "confirm", "chat_stream", "confirm_stream", "transcribe", "explain", "models", "chats", "chats_save", "chats_delete", "settings", "update"):
        print("Status: 400\r\n\r\n"); sys.exit()
    method = os.environ.get("REQUEST_METHOD", "GET")
    body = None
    headers = {"X-Token": TOKEN}
    if method == "POST":
        length = int(os.environ.get("CONTENT_LENGTH", 0) or 0)
        body = sys.stdin.read(length).encode() if length else b"{}"
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{BACKEND}/{api}", data=body, headers=headers, method=method)

    if api in ("chat_stream", "confirm_stream"):
        sys.stdout.write("Content-Type: application/x-ndjson\r\nX-Accel-Buffering: no\r\nCache-Control: no-cache\r\n\r\n")
        sys.stdout.flush()
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                while True:
                    line = resp.readline()
                    if not line:
                        break
                    sys.stdout.write(line.decode(errors="replace"))
                    sys.stdout.flush()
        except urllib.error.HTTPError as e:
            err_body = e.read().decode(errors="replace")
            try:
                detail = json.loads(err_body).get("detail", err_body)
            except Exception:
                detail = err_body
            sys.stdout.write(json.dumps({"type": "done", "reply": f"Error ({e.code}): {detail}", "pending": []}) + "\n")
            sys.stdout.flush()
        except Exception as e:
            sys.stdout.write(json.dumps({"type": "done", "reply": f"Backend error: {e}", "pending": []}) + "\n")
            sys.stdout.flush()
        sys.exit()

    try:
        data = urllib.request.urlopen(req, timeout=120).read().decode()
    except urllib.error.HTTPError as e:
        err_body = e.read().decode(errors="replace")
        try:
            detail = json.loads(err_body).get("detail", err_body)
        except Exception:
            detail = err_body
        data = json.dumps({"reply": f"Error ({e.code}): {detail}", "error": detail, "pending": []})
    except Exception as e:
        data = json.dumps({"reply": f"Backend error: {e}", "error": str(e), "pending": []})
    print("Content-Type: application/json\r\n\r\n" + data)
    sys.exit()

print("Content-Type: text/html; charset=utf-8\r\n\r\n")
print(open(os.path.join(os.path.dirname(__file__), "ui.html")).read())
