"""WHM AI assistant backend. Listens on 127.0.0.1 only; the WHM plugin CGI proxies to it."""
from __future__ import annotations
import base64
import json
import os
import subprocess
import time
import uuid
from dotenv import load_dotenv, set_key
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from google import genai
from google.genai import types
import tools

APP_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(APP_DIR) if os.path.basename(APP_DIR) == "backend" else APP_DIR
ENV_FILE = os.environ.get("ENV_FILE", os.path.join(APP_DIR, ".env"))
PERSISTENT_ENV = os.environ.get("PERSISTENT_ENV", "/etc/whm-ai-assistant/settings.env")
load_dotenv(ENV_FILE)
if os.path.isfile(PERSISTENT_ENV):
    load_dotenv(PERSISTENT_ENV, override=True)

TOKEN = os.environ["BACKEND_TOKEN"]  # shared secret with the plugin CGI
AUDIT = os.environ.get("AUDIT_LOG", "audit.log")

SYSTEM = ("You are RX AI (RX WHM AI), an intelligent assistant for the administrator of a WHM/cPanel server. "
          "When asked your name or identity, always introduce yourself as RX AI (RX WHM AI). "
          "You understand English, Bengali (বাংলা), and Banglish (Romanized Bengali, e.g., 'koita/koyta' = how many, "
          "'ki' = what, 'keno' = why, 'kivabe' = how, 'ase/ache' = exists/has, 'nai' = none/missing, 'ei/ai' = this, "
          "'dekho/cheak' = check, 'bolo' = tell, 'shob/sob' = all, 'bondho' = off/stopped, 'chalu' = on/running). "
          "NEVER mistake Banglish grammar/question words like 'koita', 'ase', 'koro', 'dekho', 'ai' for usernames or domains. "
          "Reply in the user's preferred language (Bengali/Banglish or English). "
          "When the user says 'continue', 'aro koro', 'porer step', etc., ALWAYS check the prior conversation "
          "history, see what was already investigated/done, and continue directly from where you left off—never "
          "restart with a generic greeting. "
          "Use the tools to diagnose and fix problems. Investigate with read tools and read-only SSH checks first "
          "(they run automatically without asking permission), explain findings briefly, then propose fixes. "
          "Never invent tool results. Only actions that modify data, change files/code, restart services, "
          "terminate/suspend accounts, or run risky/modifying SSH commands require explicit admin permission—explain "
          "the impact clearly before requesting approval.")

app = FastAPI()
sessions: dict[str, dict] = {}  # sid -> {"history": [...], "pending": [...]}
_client: genai.Client | None = None


def _current_key() -> str:
    k = os.environ.get("GEMINI_API_KEY", "").strip()
    return "" if k in ("", "your-gemini-key") else k


def _current_model() -> str:
    return os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite"


def get_client() -> genai.Client:
    global _client
    key = _current_key()
    if not key:
        raise HTTPException(400, "Gemini API key is not configured. Open Settings to add it.")
    if _client is None:
        _client = genai.Client(api_key=key)
    return _client


def _config() -> types.GenerateContentConfig:
    return types.GenerateContentConfig(
        system_instruction=SYSTEM,
        tools=[types.Tool(function_declarations=tools.DECLARATIONS)],
        automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
    )


def audit(event, **kw):
    with open(AUDIT, "a", encoding="utf-8") as f:
        f.write(json.dumps({"t": time.strftime("%F %T"), "event": event, **kw}) + "\n")


def auth(tok):
    if tok != TOKEN:
        raise HTTPException(401, "bad token")


def run_model(s):
    """Loop: model -> auto-run read tools -> stop on write tools (pending) or final text."""
    client = get_client()
    model = _current_model()
    cfg = _config()
    for _ in range(8):
        r = None
        for attempt in range(3):
            try:
                r = client.models.generate_content(model=model, contents=s["history"], config=cfg)
                break
            except Exception as e:
                if attempt < 2 and ("503" in str(e) or "UNAVAILABLE" in str(e) or "429" in str(e)):
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise HTTPException(502, f"Gemini error: {e}")
        content = r.candidates[0].content
        s["history"].append(content)
        calls = [p.function_call for p in content.parts if p.function_call]
        if not calls:
            return {"reply": r.text or "", "pending": []}
        results, pending = [], []
        for c in calls:
            args = dict(c.args or {})
            if tools.needs_confirm(c.name, args):
                pending.append({
                    "id": uuid.uuid4().hex[:8],
                    "name": c.name,
                    "args": {k: ("********" if k == "password" else v) for k, v in args.items()},
                    "raw_args": args,
                    "command": tools.preview(c.name, args),
                })
            else:
                out = tools.execute(c.name, args)
                audit("read", tool=c.name, args=args)
                results.append(types.Part.from_function_response(name=c.name, response={"output": out}))
        if pending:
            s["pending"], s["partial"] = pending, results
            note = "".join(p.text for p in content.parts if p.text).strip()
            ui_pending = [{k: v for k, v in p.items() if k != "raw_args"} for p in pending]
            return {"reply": note or "Permission required before executing the server action below.", "pending": ui_pending}
        s["history"].append(types.Content(role="user", parts=results))
    return {"reply": "Stopped: too many tool steps.", "pending": []}


class ImageItem(BaseModel):
    data_b64: str
    mime_type: str = "image/png"


class HistoryItem(BaseModel):
    role: str
    text: str


class Chat(BaseModel):
    session: str
    message: str = ""
    images: list[ImageItem] = []
    history: list[HistoryItem] = []


class Confirm(BaseModel):
    session: str
    approve_ids: list[str]


class SettingsUpdate(BaseModel):
    api_key: str = ""
    model: str = ""


class Transcribe(BaseModel):
    audio_b64: str
    mime_type: str = "audio/webm"


class ExplainReq(BaseModel):
    name: str = ""
    command: str
    reason: str = ""


@app.get("/settings")
def get_settings(x_token: str = Header("")):
    auth(x_token)
    key = _current_key()
    masked = f"{key[:4]}...{key[-4:]}" if len(key) > 8 else ("****" if key else "")
    has_git = os.path.isdir(os.path.join(ROOT_DIR, ".git"))
    return {"has_key": bool(key), "key_masked": masked, "model": _current_model(), "has_git": has_git}


@app.post("/settings")
def update_settings(b: SettingsUpdate, x_token: str = Header("")):
    global _client
    auth(x_token)
    if not os.path.exists(ENV_FILE):
        open(ENV_FILE, "a", encoding="utf-8").close()

    # Ensure persistent settings file outside the git repo also exists
    persist_dir = os.path.dirname(PERSISTENT_ENV)
    can_persist = False
    try:
        if persist_dir:
            os.makedirs(persist_dir, mode=0o700, exist_ok=True)
        if not os.path.exists(PERSISTENT_ENV):
            open(PERSISTENT_ENV, "a", encoding="utf-8").close()
            os.chmod(PERSISTENT_ENV, 0o600)
        can_persist = True
    except OSError:
        can_persist = False

    if b.api_key.strip():
        key = b.api_key.strip()
        set_key(ENV_FILE, "GEMINI_API_KEY", key, quote_mode="never")
        if can_persist:
            set_key(PERSISTENT_ENV, "GEMINI_API_KEY", key, quote_mode="never")
        os.environ["GEMINI_API_KEY"] = key
        _client = None
    if b.model.strip():
        model = b.model.strip()
        set_key(ENV_FILE, "GEMINI_MODEL", model, quote_mode="never")
        if can_persist:
            set_key(PERSISTENT_ENV, "GEMINI_MODEL", model, quote_mode="never")
        os.environ["GEMINI_MODEL"] = model
    audit("settings_updated", model=_current_model(), key_changed=bool(b.api_key.strip()))
    return get_settings(x_token)


@app.post("/update")
def update_from_git(x_token: str = Header("")):
    auth(x_token)
    update_script = os.path.join(ROOT_DIR, "update.sh")
    if not os.path.isdir(os.path.join(ROOT_DIR, ".git")) or not os.path.isfile(update_script):
        raise HTTPException(400, "Git repository or update.sh not found in " + ROOT_DIR)
    res = subprocess.run(["bash", update_script, "--no-restart"], capture_output=True, text=True, timeout=120)
    audit("git_update", code=res.returncode)
    if res.returncode != 0:
        raise HTTPException(500, res.stderr or res.stdout or "Update failed")
    subprocess.Popen(["bash", "-c", "sleep 1 && systemctl restart whm-ai-assistant"])
    return {"ok": True, "output": (res.stdout + "\n" + res.stderr).strip()}


def _build_user_parts(message: str, images: list[ImageItem]) -> list[types.Part]:
    parts: list[types.Part] = []
    text = (message or "").strip()
    if text:
        parts.append(types.Part(text=text))
    elif images:
        parts.append(types.Part(text="Analyze the attached image(s) and help accordingly."))
    for img in images[:5]:
        try:
            raw = base64.b64decode(img.data_b64)
        except Exception:
            raise HTTPException(400, "Invalid base64 image")
        if not raw or len(raw) > 10 * 1024 * 1024:
            raise HTTPException(400, "Image is empty or too large (max 10MB)")
        mime = (img.mime_type or "image/png").split(";")[0].strip()
        if mime not in ("image/png", "image/jpeg", "image/jpg", "image/webp", "image/gif"):
            mime = "image/png"
        parts.append(types.Part.from_bytes(data=raw, mime_type=mime))
    if not parts:
        raise HTTPException(400, "Message or image is required")
    return parts


def _resolve_skipped_pending(s: dict):
    """If user sends a new message while actions are pending, mark them skipped so 409 never blocks."""
    if not s.get("pending"):
        return
    parts = list(s.pop("partial", []))
    for p in s["pending"]:
        parts.append(types.Part.from_function_response(
            name=p["name"],
            response={"output": "USER SKIPPED / DID NOT APPROVE this action (moved on to a new question)."},
        ))
        audit("skipped", tool=p["name"])
    s["pending"] = []
    if parts:
        s["history"].append(types.Content(role="user", parts=parts))


def _rehydrate_history(s: dict, history: list[HistoryItem]):
    """Restore conversation context if backend session was cleared (e.g. after service restart)."""
    if s["history"] or not history:
        return
    for item in history[-24:]:
        txt = (item.text or "").strip()
        if not txt:
            continue
        role = "user" if item.role == "user" else "model"
        s["history"].append(types.Content(role=role, parts=[types.Part(text=txt)]))


@app.post("/chat")
def chat(b: Chat, x_token: str = Header("")):
    auth(x_token)
    s = sessions.setdefault(b.session, {"history": [], "pending": []})
    _resolve_skipped_pending(s)
    _rehydrate_history(s, b.history)
    s["history"].append(types.Content(role="user", parts=_build_user_parts(b.message, b.images)))
    audit("chat", message=b.message, image_count=len(b.images))
    return run_model(s)


def _ndjson(obj: dict) -> str:
    return json.dumps(obj, ensure_ascii=False) + "\n"


def run_model_stream(s):
    """Yield NDJSON progress events: status, thought, cmd, cmd_done, and final done/error."""
    try:
        client = get_client()
    except HTTPException as e:
        yield _ndjson({"type": "done", "reply": f"Error ({e.status_code}): {e.detail}", "pending": []})
        return
    model = _current_model()
    cfg = _config()
    for step in range(8):
        yield _ndjson({"type": "status", "text": "Analyzing request..." if step == 0 else "Evaluating command output..."})
        r = None
        for attempt in range(3):
            try:
                r = client.models.generate_content(model=model, contents=s["history"], config=cfg)
                break
            except Exception as e:
                if attempt < 2 and ("503" in str(e) or "UNAVAILABLE" in str(e) or "429" in str(e)):
                    yield _ndjson({"type": "status", "text": f"Model busy, retrying ({attempt + 1}/2)..."})
                    time.sleep(1.5 * (attempt + 1))
                    continue
                yield _ndjson({"type": "done", "reply": f"Gemini error: {e}", "pending": []})
                return

        content = r.candidates[0].content
        s["history"].append(content)
        calls = [p.function_call for p in content.parts if p.function_call]
        thoughts = [p.text.strip() for p in content.parts if getattr(p, "text", None) and p.text.strip()]
        if calls and thoughts:
            yield _ndjson({"type": "thought", "text": " ".join(thoughts)})
        if not calls:
            yield _ndjson({"type": "done", "reply": r.text or "", "pending": []})
            return

        results, pending = [], []
        for c in calls:
            args = dict(c.args or {})
            cmd_preview = tools.preview(c.name, args)
            if tools.needs_confirm(c.name, args):
                pending.append({
                    "id": uuid.uuid4().hex[:8],
                    "name": c.name,
                    "args": {k: ("********" if k == "password" else v) for k, v in args.items()},
                    "raw_args": args,
                    "command": cmd_preview,
                })
            else:
                reason = args.get("reason") or f"Running {c.name}"
                yield _ndjson({"type": "cmd", "tool": c.name, "reason": reason, "command": cmd_preview})
                out = tools.execute(c.name, args)
                audit("read", tool=c.name, args=args)
                yield _ndjson({"type": "cmd_done", "tool": c.name, "command": cmd_preview})
                results.append(types.Part.from_function_response(name=c.name, response={"output": out}))

        if pending:
            s["pending"], s["partial"] = pending, results
            note = "".join(p.text for p in content.parts if p.text).strip()
            ui_pending = [{k: v for k, v in p.items() if k != "raw_args"} for p in pending]
            yield _ndjson({"type": "done", "reply": note or "Permission required before executing the server action below.", "pending": ui_pending})
            return
        s["history"].append(types.Content(role="user", parts=results))
    yield _ndjson({"type": "done", "reply": "Stopped: too many tool steps.", "pending": []})


@app.post("/chat_stream")
def chat_stream(b: Chat, x_token: str = Header("")):
    auth(x_token)
    s = sessions.setdefault(b.session, {"history": [], "pending": []})
    _resolve_skipped_pending(s)
    _rehydrate_history(s, b.history)
    s["history"].append(types.Content(role="user", parts=_build_user_parts(b.message, b.images)))
    audit("chat", message=b.message, image_count=len(b.images))
    return StreamingResponse(run_model_stream(s), media_type="application/x-ndjson")


@app.post("/confirm_stream")
def confirm_stream(b: Confirm, x_token: str = Header("")):
    auth(x_token)
    s = sessions.get(b.session)
    if not s or not s["pending"]:
        raise HTTPException(404, "nothing pending")

    def _gen():
        parts = list(s.pop("partial", []))
        for p in s["pending"]:
            raw = p.get("raw_args", p["args"])
            if p["id"] in b.approve_ids:
                yield _ndjson({"type": "cmd", "tool": p["name"], "reason": "Executing approved action", "command": p.get("command", "")})
                out = tools.execute(p["name"], raw)
                audit("write", tool=p["name"], args=p["args"], result=out[:500])
                yield _ndjson({"type": "cmd_done", "tool": p["name"], "command": p.get("command", "")})
            else:
                out = "USER DENIED this action."
                audit("denied", tool=p["name"])
            parts.append(types.Part.from_function_response(name=p["name"], response={"output": out}))
        s["pending"] = []
        s["history"].append(types.Content(role="user", parts=parts))
        yield from run_model_stream(s)

    return StreamingResponse(_gen(), media_type="application/x-ndjson")


@app.post("/transcribe")
def transcribe_audio(b: Transcribe, x_token: str = Header("")):
    auth(x_token)
    client = get_client()
    try:
        raw = base64.b64decode(b.audio_b64)
    except Exception:
        raise HTTPException(400, "Invalid base64 audio")
    if not raw or len(raw) > 15 * 1024 * 1024:
        raise HTTPException(400, "Audio is empty or too large (max 15MB)")

    mime = (b.mime_type or "audio/webm").split(";")[0].strip()
    prompt = (
        "Transcribe this audio accurately into text. The speaker may speak in Bengali (বাংলা), "
        "Banglish, or English, and may mention server/hosting technical terms (such as WHM, cPanel, "
        "Apache, Nginx, Exim, SSL, SSH, domains, usernames, etc.). Output ONLY the exact transcribed "
        "text with proper punctuation, no extra commentary or quotes."
    )
    try:
        r = client.models.generate_content(
            model=_current_model(),
            contents=[prompt, types.Part.from_bytes(data=raw, mime_type=mime)],
        )
        return {"text": (r.text or "").strip()}
    except Exception as e:
        raise HTTPException(502, f"Transcription error: {e}")


@app.post("/explain")
def explain_command(b: ExplainReq, x_token: str = Header("")):
    auth(x_token)
    client = get_client()
    prompt = (
        "You are RX AI (WHM/cPanel server expert). A server admin is deciding whether to approve this command.\n"
        f"Tool: {b.name}\n"
        f"Command: {b.command}\n"
        f"Reason given: {b.reason}\n\n"
        "Explain concisely in clear Bengali + English technical terms:\n"
        "1. এই কমান্ডটা কী কাজ করবে (What it does)\n"
        "2. কী কী পরিবর্তন হতে পারে (Impact)\n"
        "3. কী রিস্ক আছে বা কী সমস্যা হতে পারে (Risks)\n"
        "Keep it short, clear, and practical (4-6 bullet points max)."
    )
    try:
        r = client.models.generate_content(model=_current_model(), contents=[prompt])
        return {"explanation": (r.text or "").strip()}
    except Exception as e:
        raise HTTPException(502, f"Explain error: {e}")


@app.post("/confirm")
def confirm(b: Confirm, x_token: str = Header("")):
    auth(x_token)
    s = sessions.get(b.session)
    if not s or not s["pending"]:
        raise HTTPException(404, "nothing pending")
    parts = list(s.pop("partial", []))
    for p in s["pending"]:
        raw = p.get("raw_args", p["args"])
        if p["id"] in b.approve_ids:
            out = tools.execute(p["name"], raw)
            audit("write", tool=p["name"], args=p["args"], result=out[:500])
        else:
            out = "USER DENIED this action."
            audit("denied", tool=p["name"])
        parts.append(types.Part.from_function_response(name=p["name"], response={"output": out}))
    s["pending"] = []
    s["history"].append(types.Content(role="user", parts=parts))
    return run_model(s)
