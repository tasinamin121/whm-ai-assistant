#!/usr/local/cpanel/3rdparty/bin/python3
# WHM plugin entry. WHM already authenticates root/ACL users before running this CGI.
# GET (no api) -> chat UI.  ?api=chat|confirm|settings|update -> proxied to local backend.
import os, sys, json, urllib.request, urllib.error, urllib.parse

BACKEND = "http://127.0.0.1:8765"
TOKEN = open("/usr/local/cpanel/whostmgr/docroot/cgi/ai_assistant/token").read().strip()

qs = urllib.parse.parse_qs(os.environ.get("QUERY_STRING", ""))
api = qs.get("api", [""])[0]

if api:
    if api not in ("chat", "confirm", "settings", "update"):
        print("Status: 400\r\n\r\n"); sys.exit()
    method = os.environ.get("REQUEST_METHOD", "GET")
    body = None
    headers = {"X-Token": TOKEN}
    if method == "POST":
        length = int(os.environ.get("CONTENT_LENGTH", 0) or 0)
        body = sys.stdin.read(length).encode() if length else b"{}"
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{BACKEND}/{api}", data=body, headers=headers, method=method)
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

print("Content-Type: text/html\r\n\r\n")
print(open(os.path.join(os.path.dirname(__file__), "ui.html")).read())
