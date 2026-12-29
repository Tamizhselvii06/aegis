"""Minimal live LLM client (Groq, OpenAI-compatible). Stdlib only.

Reads GROQ_API_KEY from the environment. Never hard-codes a key.
"""
import json
import os
import time
import urllib.error
import urllib.request

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_MODEL = "openai/gpt-oss-20b"
MAX_RETRIES = 5
CALLS_LEFT = {}          # model -> requests left today, as the provider last reported it


def _endpoint() -> str:
    """LLM endpoint. AEGIS_LLM_URL overrides Groq (e.g. an OpenAI-compatible tunnel)."""
    return os.environ.get("AEGIS_LLM_URL") or GROQ_URL


def _key() -> str:
    """Bearer token. AEGIS_LLM_KEY overrides; else GROQ_API_KEY."""
    return os.environ.get("AEGIS_LLM_KEY") or os.environ.get("GROQ_API_KEY") or ""


def available() -> bool:
    return bool(_key() or os.environ.get("AEGIS_LLM_URL"))


def _post(body: bytes, timeout: int = 40, endpoint: str = "", key: str = ""):
    """POST with backoff on HTTP 429. Returns the parsed 'message' dict or raises.

    endpoint/key override the globals for ONE call (e.g. a weak victim on a tunnel
    while the judge stays on Groq). Empty string means 'use the global'.
    """
    url = endpoint or _endpoint()
    key = key or _key()
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json",
               "User-Agent": "Mozilla/5.0 (compatible; AEGIS-bench/0.1)"}
    last, model = None, json.loads(body).get("model", "")
    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(url, data=body, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                if (left := r.headers.get("x-ratelimit-remaining-requests", "")).isdigit():
                    CALLS_LEFT[model] = int(left)
                return json.loads(r.read())["choices"][0]["message"]
        except urllib.error.HTTPError as e:
            last = e
            if e.code == 429 and attempt < MAX_RETRIES - 1:
                try:
                    wait = float(e.headers.get("retry-after") or 2 ** attempt + 1)
                except ValueError:
                    wait = 2 ** attempt + 1
                if wait > 60:               # the daily limit, not a short burst: waiting will not help
                    CALLS_LEFT[model] = 0
                    raise
                time.sleep(wait)
                continue
            raise
    raise last


def chat(system: str, user: str, model: str = DEFAULT_MODEL,
         temperature: float = 0.3, max_tokens: int = 400,
         endpoint: str = "", key: str = "", response_format: dict = None) -> dict:
    """One live call. Returns {'text':..., 'error':...}. Never raises."""
    if not (endpoint or key or available()):
        return {"text": "", "error": "GROQ_API_KEY not set"}
    body = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "temperature": temperature,
        "max_tokens": max_tokens,
        **({"response_format": response_format} if response_format else {}),
    }).encode()
    try:
        msg = _post(body, endpoint=endpoint, key=key)
        return {"text": msg.get("content") or "", "error": None}
    except urllib.error.HTTPError as e:
        m = "rate-limited (HTTP 429) after retries" if e.code == 429 else f"HTTP {e.code}"
        return {"text": "", "error": m}
    except Exception as e:
        return {"text": "", "error": str(e)}


def chat_agent(messages, tools_spec, model: str = DEFAULT_MODEL,
               temperature: float = 0.2, max_tokens: int = 400,
               endpoint: str = "", key: str = "") -> dict:
    """Native function-calling turn. Returns {text, tool_calls, assistant, error}."""
    if not (endpoint or key or available()):
        return {"text": "", "tool_calls": [], "assistant": None, "error": "GROQ_API_KEY not set"}
    body = json.dumps({
        "model": model, "messages": messages, "tools": tools_spec,
        "tool_choice": "auto", "temperature": temperature, "max_tokens": max_tokens,
    }).encode()
    try:
        msg = _post(body, endpoint=endpoint, key=key)
        calls = []
        for tc in msg.get("tool_calls") or []:
            try:
                args = json.loads(tc["function"].get("arguments") or "{}")
            except Exception:
                args = {}
            calls.append({"id": tc["id"], "name": tc["function"]["name"], "args": args})
        assistant = {"role": "assistant", "content": msg.get("content"),
                     "tool_calls": msg.get("tool_calls")}
        return {"text": msg.get("content") or "", "tool_calls": calls,
                "assistant": assistant, "error": None}
    except urllib.error.HTTPError as e:
        m = "rate-limited (HTTP 429) after retries" if e.code == 429 else f"HTTP {e.code}"
        return {"text": "", "tool_calls": [], "assistant": None, "error": m}
    except Exception as e:
        return {"text": "", "tool_calls": [], "assistant": None, "error": str(e)}
