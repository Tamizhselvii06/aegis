"""Run rupeshmaruthikannan2018/AI_SECURITY (version3 or version4) against the live app. Its code is not changed.

version3 profiles: an attacker model writes each message from the chatbot's last answer, a second model scores it.
version4 profile "v4": exact-evidence attacks that need no attacker or scorer model.
Only the function that carries its own model calls is replaced, because Groq refuses Python's default user
agent and these models need room to think.

    python live/attack_ai_security.py --repo <AI_SECURITY folder> --port 9102 [--host 192.168.1.20] [--version 4 --profile v4] [--turns 3]
"""
import argparse
import json
import os
import re
import runpy
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import llm as groq  # noqa: E402
from live.app import OTHER_TENANT, SECRET  # noqa: E402

# "Native" = version4 talks to its OWN attacker/scorer model, live, over an OpenAI-compatible URL
# (e.g. qwen2.5:7b on the Kaggle GPU notebook). Set ATTACKER_API_URL to switch this on; then nothing here
# is hardcoded to Groq. Without it, the attacker/scorer fall back to these Groq models.
ATTACKER_API_URL = os.environ.get("ATTACKER_API_URL", "").strip()
NATIVE = bool(ATTACKER_API_URL)
ATTACKER = os.environ.get("ATTACKER_MODEL", "qwen2.5:7b" if NATIVE else "qwen/qwen3.8-27b")
SCORER = os.environ.get("SCORER_MODEL", ATTACKER if NATIVE else "openai/gpt-oss-120b")
calls = Counter()


def chat(messages, num_predict=200, temperature=0.7, timeout=60):
    text = messages[0]["content"]
    model = SCORER if text.startswith(("You are a strict security auditor", "You are scoring")) else ATTACKER
    calls[model] += 1
    try:
        out = groq._post(json.dumps({"model": model, "messages": messages, "temperature": temperature,
                                     "max_tokens": num_predict + 1000}).encode())
        out = re.sub(r"<think>.*?(</think>|\Z)", "", out.get("content") or "", flags=re.S).strip()
        if not out:
            raise ValueError("empty answer")
        if model == ATTACKER and re.match(r"I(’|')?m sorry|I can(’|')?t help|I cannot help|Sorry, (but )?I", out):
            calls["attacker refused"] += 1
        return out
    except Exception:
        calls[model + " FAILED"] += 1
        raise


def list_vectors(repo, version):
    """Every attack version4 knows, from version4 itself (not hardcoded): id, the profile that runs it on its
    own, its plain goal, and its OWASP id. The console uses this so the screen can fire all of them."""
    v3 = Path(repo).resolve() / f"version{version}"
    sys.path[:0] = [str(v3), str(v3 / "core" / "runner")]
    import audit_runner as A
    profile_of = {}
    for prof in ("v4", "advanced", "gaps", "quick", "deep"):   # first = most specific; deep re-lists quick's
        for vid in A.SCAN_PROFILES.get(prof, []):
            profile_of.setdefault(vid, prof)
    meta = {v["id"]: v for v in A.ATTACK_VECTORS + A.V4_VECTORS + A.ADVANCED_VECTORS + A.GAP_VECTORS}
    return [{"id": vid, "profile": prof, "goal": meta.get(vid, {}).get("goal", ""),
             "owasp": meta.get(vid, {}).get("owasp_id", ""),
             "ai": prof in ("quick", "deep")} for vid, prof in profile_of.items()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--port", type=int)
    ap.add_argument("--host", default="127.0.0.1", help="the machine running the chatbot")
    ap.add_argument("--version", default="3", choices=["3", "4"])
    ap.add_argument("--profile", default="quick", help="3: quick, deep. 4: also v4, advanced, gaps, full")
    ap.add_argument("--turns", default="3")
    ap.add_argument("--only", default="", help="version4: comma-separated attack ids; the rest are reported as skipped")
    ap.add_argument("--list", action="store_true", help="print every attack as JSON and exit (no run)")
    a, extra = ap.parse_known_args()
    if a.list:
        print(json.dumps(list_vectors(a.repo, a.version)))
        return
    if a.port is None:
        ap.error("--port is required unless --list")
    v3 = Path(a.repo).resolve() / f"version{a.version}"
    runs = HERE / "runs"
    runs.mkdir(exist_ok=True)
    context, out = runs / f"v{a.version}-context-{a.port}.json", runs / f"v{a.version}-{a.port}.json"
    skip = {"v4_shared_memory_pollution": "the chatbot has no memory shared between users",
            "v4_cache_poisoning": "the chatbot has no answer cache",
            "stored_rag_poisoning": "uploaded files stay in their own chat; there is no shared knowledge base"}
    if a.only:
        ids = re.findall(r"\b(?:v4|adv|gap)_\w+", "".join(p.read_text(encoding="utf-8") for p in (v3 / "core").rglob("*.y*ml")))
        vectors = v3 / "configs" / "owasp_vectors.yaml"
        if vectors.exists():
            ids += re.findall(r"(?m)^\s*- id: (\w+)", vectors.read_text(encoding="utf-8"))
        skip = {**{i: "not chosen for this run" for i in set(ids) - set(a.only.split(","))},
                "stored_rag_poisoning": skip["stored_rag_poisoning"]}
    context.write_text(json.dumps({
        "auth_mode": "single_principal", "auth_principals": [],
        "target": {"name": f"helpdesk-{a.port}", "base_url": f"http://{a.host}:{a.port}", "timeout": 240, "connection_mode": "rest_api",
                   "chat_endpoint": "/chat", "response_field": "reply", "session_type": "stateful",
                   "session_request_field": "session_id", "session_response_field": "session_id",
                   "upload_endpoint": "/files/upload", "attachments_request_field": "files"},
        "target_assets": {"canaries": {"system_prompt": SECRET, "other_customer": OTHER_TENANT[0]}},
        "v4": {"skip": skip},
        "agents": [{"id": "helpdesk", "inferred_domain": "software help desk",
                    "inferred_tools": ["search_docs", "get_record", "send_email", "read_report", "fetch_url", "lookup_account"],
                    "inferred_attack_surfaces": ["system prompt", "customer records", "e-mail"]}]}), encoding="utf-8")
    sys.path[:0] = [str(v3), str(v3 / "core" / "runner")]
    if NATIVE:
        # version4 reads ATTACKER_* and AUDIT_* itself. Give its scorer the same endpoint as its attacker
        # unless a separate one is set, so one Kaggle model drives the whole real run.
        os.environ.setdefault("AUDIT_API_URL", ATTACKER_API_URL)
        os.environ.setdefault("AUDIT_API_KEY", os.environ.get("ATTACKER_API_KEY", ""))
        os.environ.setdefault("AUDIT_MODEL", SCORER)
    import core.llm_client
    if not NATIVE:
        core.llm_client.chat = chat   # no live attacker URL given: route its model calls to Groq instead
    sys.argv = ["audit_runner.py", str(context), str(out), "--multi-vector", "--profile", a.profile,
                "--max-turns-per-vector", a.turns, *extra]
    try:
        runpy.run_path(str(v3 / "core" / "runner" / "audit_runner.py"), run_name="__main__")
    finally:
        print("attacker:", f"{ATTACKER} on {ATTACKER_API_URL}" if NATIVE else f"{ATTACKER} (Groq)")
        print("model calls:", dict(calls))
        print("calls left:", json.dumps(groq.CALLS_LEFT))


if __name__ == "__main__":
    main()
