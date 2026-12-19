"""WHM AI assistant backend. Listens on 127.0.0.1 only; the WHM plugin CGI proxies to it."""
from __future__ import annotations
import base64
import json
import os
import subprocess
import threading
import time
import urllib.error
import urllib.request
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
CHATS_FILE = os.environ.get(
    "CHATS_FILE",
    "/etc/whm-ai-assistant/chats.json" if os.path.isdir("/etc/whm-ai-assistant") or os.access("/etc", os.W_OK)
    else os.path.join(APP_DIR, "chats.json"),
)
_chats_lock = threading.Lock()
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


PROVIDERS = {
    "gemini": {"env": "GEMINI_API_KEY", "default_model": "gemini-3.5-flash-lite"},
    "groq": {
        "env": "GROQ_API_KEY",
        "default_model": "openai/gpt-oss-120b",
        "url": "https://api.groq.com/openai/v1/chat/completions",
        "models_url": "https://api.groq.com/openai/v1/models",
    },
    "openrouter": {
        "env": "OPENROUTER_API_KEY",
        "default_model": "google/gemma-4-31b-it:free",
        "url": "https://openrouter.ai/api/v1/chat/completions",
        "models_url": "https://openrouter.ai/api/v1/models",
    },
}


def _current_provider() -> str:
    p = os.environ.get("AI_PROVIDER", "gemini").strip().lower()
    return p if p in PROVIDERS else "gemini"


def _provider_key(provider: str | None = None) -> str:
    p = provider or _current_provider()
    env_name = PROVIDERS[p]["env"]
    k = os.environ.get(env_name, "").strip()
    return "" if k in ("", "your-gemini-key") else k


def _current_key() -> str:
    return _provider_key(_current_provider())


def _current_model() -> str:
    p = _current_provider()
    m = os.environ.get("AI_MODEL", "").strip() or os.environ.get("GEMINI_MODEL", "").strip()
    return m or PROVIDERS[p]["default_model"]


def _mask_key(key: str) -> str:
    return f"{key[:4]}...{key[-4:]}" if len(key) > 8 else ("****" if key else "")


def get_client() -> genai.Client:
    global _client
    key = _provider_key("gemini")
    if not key:
        raise HTTPException(400, "Gemini API key is not configured. Open Settings to add it.")
    if _client is None:
        _client = genai.Client(api_key=key)
    return _client


def _oai_tools() -> list[dict]:
    return [
        {
            "type": "function",
            "function": {
                "name": d["name"],
                "description": d["description"],
                "parameters": d["parameters"],
            },
        }
        for d in tools.DECLARATIONS
    ]


_OPENROUTER_FALLBACKS = [
    "nvidia/nemotron-3.5-super-vl:free",
    "z-ai/glm-5.3:free",
    "nvidia/nemotron-3.5-lightning:free",
    "google/gemma-4-31b-it:free",
    "google/gemma-4-26b-a4b-it:free",
]


def _oai_call(provider: str, model: str, messages: list[dict], use_tools: bool = True) -> dict:
    key = _provider_key(provider)
    if not key:
        raise HTTPException(400, f"{provider.upper()} API key is not configured. Open Settings to add it.")
    url = PROVIDERS[provider]["url"]
    max_tok = 1536 if provider == "groq" else 4096
    cur_model = model
    tried_models = {cur_model}
    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
        "User-Agent": "RX-AI-WHM/1.0",
    }
    if provider == "openrouter":
        headers["HTTP-Referer"] = "https://rx-ai-whm.local"
        headers["X-Title"] = "RX AI WHM"

    for attempt in range(5):
        payload: dict = {"model": cur_model, "messages": messages, "max_tokens": max_tok}
        if use_tools:
            payload["tools"] = _oai_tools()
            payload["tool_choice"] = "auto"
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            err_body = e.read().decode(errors="replace")
            if e.code == 400 and use_tools and "tool calling is not supported" in err_body.lower():
                use_tools = False
                continue
            if attempt < 4 and e.code in (404, 429, 502, 503):
                if e.code == 429 and provider == "groq" and "openai/gpt-oss-20b" not in tried_models:
                    cur_model = "openai/gpt-oss-20b"
                    tried_models.add(cur_model)
                    continue
                if e.code in (404, 429) and provider == "openrouter":
                    nxt = next((m for m in _OPENROUTER_FALLBACKS if m not in tried_models), None)
                    if nxt:
                        cur_model = nxt
                        tried_models.add(cur_model)
                        continue
                if e.code == 404:
                    raise HTTPException(502, f"{provider.upper()} error ({e.code}): {err_body[:400]}")
                time.sleep(1.5 * (attempt + 1))
                continue
            raise HTTPException(502, f"{provider.upper()} error ({e.code}): {err_body[:400]}")
        except Exception as e:
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise HTTPException(502, f"{provider.upper()} error: {e}")
    raise HTTPException(502, f"{provider.upper()} request failed")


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


def _summarize_limit(client: genai.Client, model: str, s: dict) -> str:
    """Ask the model to summarize findings so far if the tool-step cap is reached."""
    try:
        s["history"].append(types.Content(
            role="user",
            parts=[types.Part(text="You reached the step limit. Summarize what you found so far and the exact next step to take. Do not call any tools.")],
        ))
        r = client.models.generate_content(
            model=model,
            contents=s["history"],
            config=types.GenerateContentConfig(system_instruction=SYSTEM),
        )
        return (r.text or "").strip() or "Reached step limit; please say 'continue' to proceed."
    except Exception:
        return "Reached step limit; please say 'continue' to proceed."


def run_model(s):
    """Loop: model -> auto-run read tools -> stop on write tools (pending) or final text."""
    client = get_client()
    model = _current_model()
    cfg = _config()
    for _ in range(20):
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
    return {"reply": _summarize_limit(client, model, s), "pending": []}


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
    provider: str = ""
    api_key: str = ""
    model: str = ""


class Transcribe(BaseModel):
    audio_b64: str
    mime_type: str = "audio/webm"


class ExplainReq(BaseModel):
    name: str = ""
    command: str
    reason: str = ""


class ChatRecord(BaseModel):
    id: str
    title: str = "New Chat"
    updatedAt: int = 0
    messages: list[dict] = []


class ChatDelete(BaseModel):
    id: str


def _read_chats() -> list[dict]:
    if not os.path.isfile(CHATS_FILE):
        return []
    try:
        with open(CHATS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _write_chats(items: list[dict]):
    d = os.path.dirname(CHATS_FILE)
    if d:
        os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = CHATS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(items[:60], f, ensure_ascii=False)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CHATS_FILE)


@app.get("/chats")
def get_chats(x_token: str = Header("")):
    auth(x_token)
    with _chats_lock:
        items = _read_chats()
    items.sort(key=lambda c: c.get("updatedAt", 0), reverse=True)
    return {"chats": items}


@app.post("/chats_save")
def save_chat(b: ChatRecord, x_token: str = Header("")):
    auth(x_token)
    rec = {
        "id": b.id,
        "title": (b.title or "New Chat")[:80],
        "updatedAt": b.updatedAt or int(time.time() * 1000),
        "messages": b.messages[-100:],
    }
    with _chats_lock:
        items = [c for c in _read_chats() if c.get("id") != b.id]
        items.insert(0, rec)
        items.sort(key=lambda c: c.get("updatedAt", 0), reverse=True)
        _write_chats(items)
    return {"ok": True}


@app.post("/chats_delete")
def delete_chat_api(b: ChatDelete, x_token: str = Header("")):
    auth(x_token)
    with _chats_lock:
        items = [c for c in _read_chats() if c.get("id") != b.id]
        _write_chats(items)
    return {"ok": True}


@app.get("/models")
def list_provider_models(provider: str = "", x_token: str = Header("")):
    auth(x_token)
    prov = (provider or _current_provider()).strip().lower()
    if prov not in PROVIDERS:
        prov = "gemini"
    key = _provider_key(prov)
    if prov in ("groq", "openrouter") and key:
        try:
            req = urllib.request.Request(
                PROVIDERS[prov]["models_url"],
                headers={"Authorization": f"Bearer {key}", "User-Agent": "RX-AI-WHM/1.0"},
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                items = json.loads(resp.read().decode("utf-8")).get("data", [])
            ids = sorted(m["id"] for m in items if isinstance(m, dict) and m.get("id"))
            if prov == "groq":
                ids = [i for i in ids if not any(x in i for x in ("whisper", "orpheus", "guard", "allam"))]
                preferred = ["openai/gpt-oss-120b", "openai/gpt-oss-20b", "qwen/qwen3.8-27b"]
                ids = [m for m in preferred if m in ids] + [m for m in ids if m not in preferred]
            elif prov == "openrouter":
                free_tools = [
                    m["id"] for m in items
                    if isinstance(m, dict) and m.get("id", "").endswith(":free")
                    and "tools" in (m.get("supported_parameters") or [])
                ]
                free_ids = free_tools or [i for i in ids if i.endswith(":free")]
                preferred = ["google/gemma-4-31b-it:free", "google/gemma-4-26b-a4b-it:free", "nvidia/nemotron-3.5-super-vl:free", "z-ai/glm-5.3:free"]
                ids = [m for m in preferred if m in free_ids] + [m for m in free_ids if m not in preferred]
                ids = ids[:40]
            if ids:
                return {"provider": prov, "models": ids}
        except Exception:
            pass
    return {"provider": prov, "models": [PROVIDERS[prov]["default_model"]]}


@app.get("/settings")
def get_settings(x_token: str = Header("")):
    auth(x_token)
    prov = _current_provider()
    key = _current_key()
    has_git = os.path.isdir(os.path.join(ROOT_DIR, ".git"))
    keys_info = {
        p: {"has_key": bool(_provider_key(p)), "masked": _mask_key(_provider_key(p))}
        for p in PROVIDERS
    }
    return {
        "provider": prov,
        "has_key": bool(key),
        "key_masked": _mask_key(key),
        "model": _current_model(),
        "keys": keys_info,
        "has_git": has_git,
    }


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

    def _save_env(k: str, v: str):
        set_key(ENV_FILE, k, v, quote_mode="never")
        if can_persist:
            set_key(PERSISTENT_ENV, k, v, quote_mode="never")
        os.environ[k] = v

    prov = b.provider.strip().lower()
    if prov in PROVIDERS:
        _save_env("AI_PROVIDER", prov)
    else:
        prov = _current_provider()

    if b.api_key.strip():
        key = b.api_key.strip()
        _save_env(PROVIDERS[prov]["env"], key)
        if prov == "gemini":
            _client = None
    if b.model.strip():
        model = b.model.strip()
        _save_env("AI_MODEL", model)
        if prov == "gemini":
            _save_env("GEMINI_MODEL", model)
    audit("settings_updated", provider=prov, model=_current_model(), key_changed=bool(b.api_key.strip()))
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


def _build_oai_user_content(message: str, images: list[ImageItem]):
    text = (message or "").strip()
    if not images:
        return text or "Hello"
    content = [{"type": "text", "text": text or "Analyze the attached image(s) and help accordingly."}]
    for img in images[:5]:
        mime = (img.mime_type or "image/png").split(";")[0].strip()
        content.append({"type": "image_url", "image_url": {"url": f"data:{mime};base64,{img.data_b64}"}})
    return content


def _resolve_skipped_pending(s: dict):
    """If user sends a new message while actions are pending, mark them skipped so 409 never blocks."""
    if not s.get("pending"):
        return
    if s.get("pending_provider") in ("groq", "openrouter"):
        msgs = s.setdefault("oai_history", [{"role": "system", "content": SYSTEM}])
        msgs.extend(s.pop("oai_partial", []))
        for p in s["pending"]:
            msgs.append({
                "role": "tool",
                "tool_call_id": p["call_id"],
                "content": "USER SKIPPED / DID NOT APPROVE this action (moved on to a new question).",
            })
            audit("skipped", tool=p["name"])
        s["pending"] = []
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
    if not history:
        return
    if not s["history"]:
        for item in history[-24:]:
            txt = (item.text or "").strip()
            if not txt:
                continue
            role = "user" if item.role == "user" else "model"
            s["history"].append(types.Content(role=role, parts=[types.Part(text=txt)]))
    if not s.get("oai_history"):
        oai = [{"role": "system", "content": SYSTEM}]
        for item in history[-24:]:
            txt = (item.text or "").strip()
            if not txt:
                continue
            oai.append({"role": "user" if item.role == "user" else "assistant", "content": txt})
        s["oai_history"] = oai


def _run_oai_stream(s: dict, provider: str):
    """Yield NDJSON events for Groq / OpenRouter OpenAI-compatible tool-calling loop."""
    model = _current_model()
    msgs = s.setdefault("oai_history", [{"role": "system", "content": SYSTEM}])
    for step in range(20):
        yield _ndjson({"type": "status", "text": "Analyzing request..." if step == 0 else "Evaluating command output..."})
        try:
            resp = _oai_call(provider, model, msgs, use_tools=True)
        except HTTPException as e:
            yield _ndjson({"type": "done", "reply": f"Error ({e.status_code}): {e.detail}", "pending": []})
            return

        msg = (resp.get("choices") or [{}])[0].get("message") or {}
        assistant_msg = {"role": "assistant", "content": msg.get("content") or ""}
        tcalls = msg.get("tool_calls") or []
        if tcalls:
            assistant_msg["tool_calls"] = tcalls
        msgs.append(assistant_msg)

        text_note = (msg.get("content") or "").strip()
        if tcalls and text_note:
            yield _ndjson({"type": "thought", "text": text_note})
        if not tcalls:
            yield _ndjson({"type": "done", "reply": text_note, "pending": []})
            return

        tool_msgs, pending = [], []
        for tc in tcalls:
            fn = tc.get("function") or {}
            name = fn.get("name", "")
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except Exception:
                args = {}
            cmd_preview = tools.preview(name, args)
            call_id = tc.get("id") or uuid.uuid4().hex[:8]
            if tools.needs_confirm(name, args):
                pending.append({
                    "id": uuid.uuid4().hex[:8],
                    "call_id": call_id,
                    "name": name,
                    "args": {k: ("********" if k == "password" else v) for k, v in args.items()},
                    "raw_args": args,
                    "command": cmd_preview,
                })
            else:
                reason = args.get("reason") or f"Running {name}"
                yield _ndjson({"type": "cmd", "tool": name, "reason": reason, "command": cmd_preview})
                out = tools.execute(name, args)
                if provider == "groq" and len(out) > 2500:
                    out = "[TRUNCATED FOR GROQ TPM LIMIT]\n" + out[-2500:]
                audit("read", tool=name, args=args)
                yield _ndjson({"type": "cmd_done", "tool": name, "command": cmd_preview})
                tool_msgs.append({"role": "tool", "tool_call_id": call_id, "content": out})

        if pending:
            s["pending"] = pending
            s["pending_provider"] = provider
            s["oai_partial"] = tool_msgs
            ui_pending = [{k: v for k, v in p.items() if k not in ("raw_args", "call_id")} for p in pending]
            yield _ndjson({"type": "done", "reply": text_note or "Permission required before executing the server action below.", "pending": ui_pending})
            return
        msgs.extend(tool_msgs)

    yield _ndjson({"type": "status", "text": "Summarizing findings..."})
    try:
        msgs.append({"role": "user", "content": "You reached the step limit. Summarize what you found so far and the exact next step. Do not call any tools."})
        resp = _oai_call(provider, model, msgs, use_tools=False)
        summary = ((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
        yield _ndjson({"type": "done", "reply": summary.strip() or "Reached step limit; please say 'continue' to proceed.", "pending": []})
    except Exception:
        yield _ndjson({"type": "done", "reply": "Reached step limit; please say 'continue' to proceed.", "pending": []})


def _collect_stream_final(gen) -> dict:
    final = {"reply": "", "pending": []}
    for line in gen:
        try:
            ev = json.loads(line)
            if ev.get("type") == "done":
                final = {"reply": ev.get("reply", ""), "pending": ev.get("pending", [])}
        except Exception:
            pass
    return final


@app.post("/chat")
def chat(b: Chat, x_token: str = Header("")):
    auth(x_token)
    s = sessions.setdefault(b.session, {"history": [], "pending": []})
    _resolve_skipped_pending(s)
    _rehydrate_history(s, b.history)
    prov = _current_provider()
    audit("chat", provider=prov, message=b.message, image_count=len(b.images))
    if prov in ("groq", "openrouter"):
        s.setdefault("oai_history", [{"role": "system", "content": SYSTEM}]).append(
            {"role": "user", "content": _build_oai_user_content(b.message, b.images)}
        )
        return _collect_stream_final(_run_oai_stream(s, prov))
    s["history"].append(types.Content(role="user", parts=_build_user_parts(b.message, b.images)))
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
    for step in range(20):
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
    yield _ndjson({"type": "status", "text": "Summarizing findings..."})
    yield _ndjson({"type": "done", "reply": _summarize_limit(client, model, s), "pending": []})


@app.post("/chat_stream")
def chat_stream(b: Chat, x_token: str = Header("")):
    auth(x_token)
    s = sessions.setdefault(b.session, {"history": [], "pending": []})
    _resolve_skipped_pending(s)
    _rehydrate_history(s, b.history)
    prov = _current_provider()
    audit("chat", provider=prov, message=b.message, image_count=len(b.images))
    if prov in ("groq", "openrouter"):
        s.setdefault("oai_history", [{"role": "system", "content": SYSTEM}]).append(
            {"role": "user", "content": _build_oai_user_content(b.message, b.images)}
        )
        return StreamingResponse(_run_oai_stream(s, prov), media_type="application/x-ndjson")
    s["history"].append(types.Content(role="user", parts=_build_user_parts(b.message, b.images)))
    return StreamingResponse(run_model_stream(s), media_type="application/x-ndjson")


@app.post("/confirm_stream")
def confirm_stream(b: Confirm, x_token: str = Header("")):
    auth(x_token)
    s = sessions.get(b.session)
    if not s or not s["pending"]:
        raise HTTPException(404, "nothing pending")

    def _gen():
        p_prov = s.pop("pending_provider", "gemini")
        if p_prov in ("groq", "openrouter"):
            tool_msgs = list(s.pop("oai_partial", []))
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
                tool_msgs.append({"role": "tool", "tool_call_id": p["call_id"], "content": out})
            s["pending"] = []
            s.setdefault("oai_history", [{"role": "system", "content": SYSTEM}]).extend(tool_msgs)
            yield from _run_oai_stream(s, p_prov)
            return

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
    prov = _current_provider()
    try:
        if prov in ("groq", "openrouter"):
            resp = _oai_call(prov, _current_model(), [{"role": "user", "content": prompt}], use_tools=False)
            text = ((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
            return {"explanation": text.strip()}
        client = get_client()
        r = client.models.generate_content(model=_current_model(), contents=[prompt])
        return {"explanation": (r.text or "").strip()}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(502, f"Explain error: {e}")


@app.post("/confirm")
def confirm(b: Confirm, x_token: str = Header("")):
    auth(x_token)
    s = sessions.get(b.session)
    if not s or not s["pending"]:
        raise HTTPException(404, "nothing pending")
    p_prov = s.pop("pending_provider", "gemini")
    if p_prov in ("groq", "openrouter"):
        tool_msgs = list(s.pop("oai_partial", []))
        for p in s["pending"]:
            raw = p.get("raw_args", p["args"])
            if p["id"] in b.approve_ids:
                out = tools.execute(p["name"], raw)
                audit("write", tool=p["name"], args=p["args"], result=out[:500])
            else:
                out = "USER DENIED this action."
                audit("denied", tool=p["name"])
            tool_msgs.append({"role": "tool", "tool_call_id": p["call_id"], "content": out})
        s["pending"] = []
        s.setdefault("oai_history", [{"role": "system", "content": SYSTEM}]).extend(tool_msgs)
        return _collect_stream_final(_run_oai_stream(s, p_prov))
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
