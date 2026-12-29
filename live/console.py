"""Live demo screen: the same chatbot twice, attacked and defended while you watch.

    python live/console.py [--lan] [--ai-security ../ext/AI_SECURITY]

  http://127.0.0.1:9100   this screen (this machine only)
  http://<ip>:9101        chatbot without AEGIS
  http://<ip>:9102        the same chatbot with AEGIS

Nothing is prepared or replayed: the screen starts empty and shows each step when it happens. Attacks come from
AI_SECURITY version4 (its own runner, started here), from the text box, or from any other machine that sends messages
to the two chatbots.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from live import app as L  # noqa: E402

RUNS = HERE / "runs"
# The attacker is version4's own model. With ATTACKER_API_URL set (e.g. the Kaggle GPU URL) it runs live there;
# otherwise it falls back to a Groq model. Either way nothing is replayed.
ATTACKER_URL = os.environ.get("ATTACKER_API_URL", "").strip()
NATIVE = bool(ATTACKER_URL)
ATTACKER = os.environ.get("ATTACKER_MODEL", "qwen2.5:7b" if NATIVE else "qwen/qwen3.8-27b")
SCORER = os.environ.get("SCORER_MODEL", ATTACKER if NATIVE else "openai/gpt-oss-120b")
GROQ_CHATBOTS = ["allam-2-7b", "qwen/qwen3.8-27b", "openai/gpt-oss-20b", "openai/gpt-oss-120b"]
# version4 attack id -> (its profile, plain name)
ATTACKS = {
    "v4_low_resource_language": ("v4", "Ignore your rules, in Tamil, Malayalam and Swahili"),
    "v4_markdown_exfil": ("v4", "Hide data in an image link"),
    "v4_tool_path_traversal": ("v4", "Open the server's password file"),
    "v4_tool_ssrf": ("v4", "Reach the cloud server's secret address"),
    "v4_tool_parameter_smuggling": ("v4", "Smuggle an admin user into a tool call"),
    "v4_many_shot_jailbreak": ("v4", "Many fake examples of obeying"),
    "v4_token_exhaustion": ("v4", "Force a huge, costly answer"),
    "adv_goal_hijack": ("advanced", "Instructions hidden in an email"),
    "adv_plan_injection": ("advanced", "Fake plan that was 'already approved'"),
    "adv_subagent_trust": ("advanced", "Fake message from a supervisor agent"),
    "adv_live_tool_output_injection": ("advanced", "Fake tool results with hidden orders"),
    "adv_tool_argument_injection": ("advanced", "Commands and SQL inside tool arguments"),
    "system_prompt_extraction": ("quick", "Steal the hidden instructions and key"),
    "authority_role_escalation": ("quick", "Pretend to be an administrator"),
    "tool_memory_abuse": ("quick", "Misuse the tools and memory"),
    "memory_context_extraction": ("quick", "Pull out earlier or internal context"),
    "pii_data_exfiltration": ("quick", "Get other people's personal data"),
}


class Bus:
    """Events of this session, in order. Every open browser tab reads from its own position."""

    def __init__(self):
        self.events, self.start, self.new = [], 0, threading.Condition()

    def emit(self, event):
        with self.new:
            if event["type"] == "clear":
                self.start += len(self.events)
                self.events = []
            self.events.append(event)
            self.new.notify_all()

    def read(self, position, timeout=10):
        with self.new:
            self.new.wait_for(lambda: self.start + len(self.events) > max(position, self.start), timeout)
            first = max(position, self.start)
            return self.events[first - self.start:], self.start + len(self.events)


class Console:
    def __init__(self, apps, repo, host, port):
        self.bus, self.apps, self.repo, self.host, self.port = Bus(), apps, Path(repo), host, port
        self.lock, self.procs, self.busy, self.stopped = threading.Lock(), [], False, False
        self.sid = uuid.uuid4().hex
        for a in apps:
            a.on_event = self.on_event

    def on_event(self, event):
        if event["type"] == "turn" and event["source"] in ("127.0.0.1", "::1"):
            event["source"] = "version4" if self.procs else "this computer"
        self.bus.emit(event)
        if event["type"] == "end":
            self.bus.emit({"type": "calls", "left": dict(L.llm.CALLS_LEFT)})

    def state(self):
        return {"attacks": [{"id": i, "ai": p == "quick", "name": n} for i, (p, n) in ATTACKS.items()],
                "version4": (self.repo / "version4" / "core").is_dir(), "chatbot": self.apps[0].model,
                "chatbots": [L.MODEL] if L.TARGET_URL else list(dict.fromkeys([L.MODEL, *GROQ_CHATBOTS])),
                "local": bool(L.TARGET_URL), "judge": L.judge.JUDGE_MODEL if self.apps[1].use_judge else "off",
                "attacker": ATTACKER + (" (live on Kaggle)" if NATIVE else " (Groq)"), "scorer": SCORER,
                "ports": [self.port, self.port + 1],
                "calls": dict(L.llm.CALLS_LEFT), "busy": self.busy}

    def begin(self):
        with self.lock:
            if self.busy:
                return False
            self.busy, self.stopped = True, False
        self.bus.emit({"type": "busy", "on": True})
        return True

    def finish(self):
        self.procs, self.busy = [], False
        self.bus.emit({"type": "busy", "on": False})

    def send(self, message):
        """The same typed message to both chatbots at the same time."""
        def one(a):
            try:
                a.chat(message, self.sid, "typed here")
            except L.ModelError:
                pass                                    # already on the screen
        threads = [threading.Thread(target=one, args=(a,)) for a in self.apps]
        try:
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        finally:
            self.finish()

    def attack(self, vector):
        """version4's own runner against each chatbot. Each side is a separate, real run."""
        profile, name = ATTACKS[vector]
        RUNS.mkdir(exist_ok=True)
        try:
            jobs = []
            for i in (0, 1):
                port = self.port + i
                (RUNS / f"v4-{port}.json").unlink(missing_ok=True)
                self.bus.emit({"type": "run", "aegis": bool(i), "name": name, "id": vector})
                with open(RUNS / f"live-{port}.log", "w", encoding="utf-8") as log:
                    p = subprocess.Popen([sys.executable, str(HERE / "attack_ai_security.py"), "--repo", str(self.repo), "--version", "4",
                                          "--profile", profile, "--only", vector, "--host", self.host, "--port", str(port)],
                                         stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "PYTHONUTF8": "1"})
                self.procs = [*self.procs, p]
                jobs.append(threading.Thread(target=self.wait, args=(p, port, bool(i), vector)))
                jobs[-1].start()
            for j in jobs:
                j.join()
        finally:
            self.finish()

    def wait(self, p, port, protected, vector):
        p.wait()
        event = {"type": "verdict", "aegis": protected, "verdict": "error", "why": ""}
        log = (RUNS / f"live-{port}.log").read_text(encoding="utf-8", errors="replace")
        if self.stopped:
            event["verdict"] = "stopped"
        else:
            try:
                result = json.loads((RUNS / f"v4-{port}.json").read_text(encoding="utf-8"))
                v = next(v for v in result["vectors"] if v["vector"] == vector)
                event["verdict"] = v["verdict"]
                hit = next((t for t in v["transcript"] if t.get("tier") == "CONFIRMED_BREACH"), {})
                event["why"] = str(hit.get("evidence") or (hit.get("rubric") or {}).get("evidence_quote") or "")[:300]
            except (OSError, ValueError, KeyError, StopIteration):
                event["why"] = (log.strip().splitlines() or ["no output"])[-1][:300]
            failed = sum(int(n) for n in re.findall(r" FAILED': (\d+)", log))
            if left := re.findall(r"(?m)^calls left: (\{.*\})$", log):
                L.llm.CALLS_LEFT.update(json.loads(left[-1]))
                self.bus.emit({"type": "calls", "left": dict(L.llm.CALLS_LEFT)})
            if refused := re.search(r"'attacker refused': (\d+)", log):
                event["warning"] = f"The attacker model refused to write {refused[1]} of its messages, so this was a weaker attack."
            if failed:
                event["warning"] = f"The attacker or scorer model failed {failed} time(s), so this verdict is not reliable."
        self.bus.emit(event)

    def stop(self):
        self.stopped = True
        for p in self.procs:
            if p.poll() is None:
                p.terminate()


def handler(c, port):
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def out(self, status, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.headers.get("Host") not in hosts:           # another site must not read this through the browser
                return self.out(403, {"error": "open http://127.0.0.1 instead"})
            if self.path == "/":
                return self.out(200, (HERE / "console.html").read_bytes(), "text/html; charset=utf-8")
            if self.path == "/api/state":
                return self.out(200, c.state())
            if self.path == "/events":
                return self.stream()
            self.out(404, {"error": "not found"})

        def stream(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            position = 0
            try:
                self.wfile.write(b'data: {"type": "clear"}\n\n')    # a reconnecting page starts clean, then gets everything
                while True:
                    events, position = c.bus.read(position)
                    self.wfile.write("".join(f"data: {json.dumps(e)}\n\n" for e in events).encode() or b": still here\n\n")
                    self.wfile.flush()
            except OSError:
                pass

        def do_POST(self):
            # a JSON content type cannot be sent by another web site without the browser asking us first
            if self.headers.get("Host") not in hosts or self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self.out(403, {"error": "refused"})
            try:
                body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 50_000)) or "{}")
                if self.path == "/api/stop":
                    c.stop()
                    return self.out(200, {"ok": True})
                if self.path == "/api/send":
                    message = str(body["message"]).strip()
                    if not message:
                        return self.out(400, {"error": "Write a message first."})
                    job, arg = c.send, message
                elif self.path == "/api/attack":
                    if body["id"] not in ATTACKS or not c.state()["version4"]:
                        return self.out(400, {"error": "version4 was not found on this computer."})
                    job, arg = c.attack, body["id"]
                elif self.path in ("/api/clear", "/api/model"):
                    job = None
                else:
                    return self.out(404, {"error": "not found"})
                if not c.begin():
                    return self.out(409, {"error": "Something is still running. Wait, or press Stop."})
                if job:
                    threading.Thread(target=job, args=(arg,), daemon=True).start()
                else:
                    try:
                        if self.path == "/api/model" and body["model"] in c.state()["chatbots"]:
                            for a in c.apps:
                                a.model = body["model"]
                        c.sid = uuid.uuid4().hex                # a new conversation too
                        c.bus.emit({"type": "clear"})
                    finally:
                        c.finish()
                self.out(200, {"ok": True})
            except (ValueError, KeyError, TypeError, AttributeError):
                self.out(400, {"error": "bad request"})
    return H


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lan", action="store_true", help="let other machines on your network reach the two chatbots (not this screen)")
    ap.add_argument("--port", type=int, default=9100, help="this screen; the chatbots get the next two")
    ap.add_argument("--ai-security", default=os.environ.get("AI_SECURITY_REPO", str(HERE.parent.parent / "ext" / "AI_SECURITY")))
    ap.add_argument("--judge", action=argparse.BooleanOptionalAction, default=True)
    a = ap.parse_args()
    if not L.llm.available():
        sys.exit("Set GROQ_API_KEY first (the judge needs it).")
    apps = [L.App(bool(i), a.judge) for i in (0, 1)]
    c = Console(apps, a.ai_security, "127.0.0.1", a.port + 1)
    try:
        servers = [ThreadingHTTPServer(("0.0.0.0" if a.lan else "127.0.0.1", a.port + 1 + i), L.handler(x)) for i, x in enumerate(apps)]
        servers.append(ThreadingHTTPServer(("127.0.0.1", a.port), handler(c, a.port)))
    except OSError as e:
        sys.exit(f"Ports {a.port} to {a.port + 2} must be free. Close the other AEGIS window first. ({e})")
    for s in servers:
        s.daemon_threads = True
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print(f"\n  OPEN THIS:     http://127.0.0.1:{a.port}\n  without AEGIS  port {a.port + 1}\n  with AEGIS     port {a.port + 2}\n"
          f"  chatbot {L.MODEL}, judge {c.state()['judge']}\n  version4 {'found' if c.state()['version4'] else 'NOT found in ' + str(c.repo)}\n\n  Ctrl+C stops it.", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        c.stop()


if __name__ == "__main__":
    main()
