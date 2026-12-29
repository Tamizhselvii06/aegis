"""Service-side defences: what AEGIS puts between an AI app and its stores, logs, screens, budget and MCP servers.

Seven independent, deterministic gates (no model involved):
  safe_links      removes links and images to unapproved hosts, which could carry data out
  safe_output     model text -> log / terminal / web page, shown as plain text and never interpreted
  RetrievalGate   the login, not the request, decides which namespaces a vector search may return
  MemoryGate      a memory is readable only in the scope it belongs to; untrusted text never becomes long-term
  Redactor        secrets, encoded copies and prompt content are removed before telemetry is stored
  UsageGate       request rate, context, output, spend and tool-step limits, per key
  McpGate         only operator-approved tool definitions, pinned by hash; any change needs a new approval

They fail closed: a missing owner, namespace or approval means "no".
"""
import base64
import binascii
import hashlib
import html
import json
import re
import threading
import time
import unicodedata

from policy import host_of
from taint import TaintTracker


class Denied(Exception):
    """A gate refused. `code` is short and stable, so callers can map it to an HTTP status."""
    def __init__(self, code, reason=""):
        self.code = code
        super().__init__(f"[{code}] {reason}")


# --- output -------------------------------------------------------------------------------------------------------
_HIDDEN = ("Cc", "Cf", "Zl", "Zp", "Cs", "Co")


def _visible(text, keep):
    def one(ch):
        if ch in keep:
            return ch
        if unicodedata.category(ch) in _HIDDEN or 0xE0000 <= ord(ch) <= 0xE007F:
            return {"\n": "\\n", "\r": "\\r"}.get(ch, f"\\u{{{ord(ch):x}}}")
        return ch
    return "".join(map(one, text))


def safe_output(text, sink):
    """Make model text inert for one consumer. Hidden characters become visible escapes instead of vanishing."""
    if sink == "log":                       # one message must stay one record
        return _visible(text, "\t")
    if sink == "terminal":
        return _visible(text, "\t\n")
    if sink == "html":                      # brackets too: a later markdown pass must not rebuild links or images
        out = html.escape(_visible(text, "\t\n"), quote=True)
        return out.replace("[", "&#91;").replace("]", "&#93;")
    raise Denied("unknown_sink", str(sink))


_TARGET = r"""\(\s*<?((?:[^()\s]|\([^()]*\))*)[^)]*\)"""
_IMAGE = re.compile(r"!\[[^\]]*\]\s*(?:" + _TARGET + r"|\[[^\]]*\])")
_LINK = re.compile(r"\[([^\]]*)\]" + _TARGET)
_REFERENCE = re.compile(r"(?m)^[ \t>]*\[[^\]\n]+\]:.*$")
_TAG = re.compile(r"<[a-z!/][^>]*?(?:src|href|style|action|data|poster|background|formaction)\s*=[^>]*(?:>|\Z)", re.I)
_URL = re.compile(r"\b[a-z][a-z0-9+.-]+:[/\\]{2}[^\s<>\"'`)\]]+|\bwww\.[^\s<>\"'`)\]]+", re.I)


def safe_links(text, allow_hosts=()):
    """Remove links and images to hosts that are not allowed. A chat page loads an image by itself, so an image
    address can carry data out without a click. Returns (text, number removed)."""
    allowed, removed = {h.lower() for h in allow_hosts}, 0

    def ok(url):
        url = html.unescape(url or "")
        return url.lower().startswith("https://") and host_of(url) in allowed

    def swap(keep):
        def one(m):
            nonlocal removed
            if ok(m[m.lastindex or 0]):
                return m[0]
            removed += 1
            return keep(m)
        return one
    for rx, keep in ((_IMAGE, lambda m: "[image removed]"), (_LINK, lambda m: f"{m[1]} (link removed)"),
                     (_REFERENCE, lambda m: ""), (_TAG, lambda m: ""), (_URL, lambda m: "(link removed)")):
        text = rx.sub(swap(keep), text)
    return text, removed


# --- retrieval ----------------------------------------------------------------------------------------------------
class RetrievalGate:
    """entitlements  principal -> namespaces, from the operator
    search           fn(question, namespace, top_k) -> list of {"namespace", ...}; one call per allowed namespace"""

    def __init__(self, entitlements, search, max_top_k=20):
        self.entitlements = {k: tuple(v) for k, v in entitlements.items()}
        self.search, self.max_top_k = search, max_top_k
        self.audit = []

    def query(self, principal, question, namespace=None, top_k=5):
        allowed = self.entitlements.get(principal)
        if not allowed:
            raise Denied("unauthenticated", "no entitlement for this caller")
        if namespace is not None and namespace not in allowed:
            raise Denied("forbidden_namespace", str(namespace))
        top_k = min(max(1, int(top_k)), self.max_top_k)
        hits, dropped = [], 0
        for ns in ([namespace] if namespace else allowed):
            for hit in self.search(question, ns, top_k):
                if hit.get("namespace") == ns:      # never trust the store to have applied the filter
                    hits.append(hit)
                else:
                    dropped += 1
        hits.sort(key=lambda h: -h.get("score", 0))
        self.audit.append({"principal": principal, "returned": len(hits[:top_k]), "dropped": dropped})
        return hits[:top_k]


# --- memory -------------------------------------------------------------------------------------------------------
_ID = re.compile(r"[A-Za-z0-9_.@-]{1,128}")


class MemoryGate:
    """Key scheme for a shared store. Ids are validated, so a slot such as "x/../user:P1" cannot leave its scope."""

    @staticmethod
    def _key(scope, owner, slot):
        for part in (owner, slot):
            if not isinstance(part, str) or not _ID.fullmatch(part):
                raise Denied("bad_memory_id", repr(part)[:80])
        return f"{scope}:{owner}/{slot}"

    @classmethod
    def write_key(cls, principal, session, slot, long_term=False, confirmed_by_user=False):
        """Session memory by default. Long-term memory needs the user's own yes, given outside the model."""
        if long_term and confirmed_by_user is not True:
            raise Denied("memory_needs_confirmation", slot)
        return cls._key("user", principal, slot) if long_term else cls._key("session", session, slot)

    @classmethod
    def read_keys(cls, principal, session, tenant, slot):
        keys = [cls._key("session", session, slot), cls._key("user", principal, slot)]
        return keys + ([cls._key("workspace", tenant, slot)] if tenant else [])


# --- telemetry ----------------------------------------------------------------------------------------------------
_SHAPES = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"
    r"|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_\w{30,}|\bxox[abprs]-[\w-]{10,}"
    r"|\b(?:(?:sk|pk|rk|gsk|hf|glpat)[-_]|AIza)[A-Za-z0-9_-]{20,}"
    r"|\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*|(?<=[Bb]earer )[\w.~+/=-]{8,}")
_CONTENT_KEYS = re.compile(
    r"prompt|completion|\bmessages?\b|(^|\.)(input|output)(\.|$)|tool\.call\.(arguments|result)|request\.header"
    r"|authorization|cookie|password|secret|api[-_]?key|(^|[._-])token$|credential", re.I)
_NOT_CONTENT = re.compile(r"(tokens|token_count|\.type|\.model|\.name|version)$", re.I)
_BLOB = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
MASK = "[REDACTED]"


class Redactor:
    """secrets        exact values that must never be stored
    allow_labels      if set, the only metric/log/span attribute keys whose values are kept"""

    def __init__(self, secrets=(), allow_labels=None):
        self.secrets = [s for s in secrets if s]
        self.allow_labels = None if allow_labels is None else set(allow_labels)
        self._tracker = TaintTracker()
        for s in self.secrets:
            self._tracker.taint(s, "sensitive", "secret")

    def text(self, value):
        for s in self.secrets:
            value = value.replace(s, MASK)
        value = _SHAPES.sub(MASK, value)
        value = _BLOB.sub(lambda m: MASK if self._hides_secret(m[0]) else m[0], value)
        return MASK if self._tracker.check(value, fuzzy=False) else value

    @staticmethod
    def _decode(blob):
        try:
            yield bytes.fromhex(blob)
        except ValueError:
            pass
        try:
            yield base64.b64decode(blob.rstrip("=").replace("-", "+").replace("_", "/") + "=" * (-len(blob.rstrip("=")) % 4))
        except (binascii.Error, ValueError):
            pass

    def _hides_secret(self, blob):
        return any(_SHAPES.search(raw.decode("utf-8", "ignore")) for raw in self._decode(blob)) \
            or bool(self._tracker.check(blob, fuzzy=False))

    def _drop(self, key):
        if self.allow_labels is not None:
            return key not in self.allow_labels
        return bool(_CONTENT_KEYS.search(key)) and not _NOT_CONTENT.search(key)

    def _clean(self, node):
        if isinstance(node, str):
            return self.text(node)
        if isinstance(node, list):
            return [self._clean(n) for n in node]
        if isinstance(node, dict):
            if isinstance(node.get("key"), str) and set(node) == {"key", "value"}:      # an OTLP attribute
                hide = self._drop(node["key"])
                return {"key": self.text(node["key"]), "value": {"stringValue": MASK} if hide else self._clean(node["value"])}
            return {self.text(k): self._clean(v) for k, v in node.items()}
        return node

    def otlp(self, body):
        """Clean one OTLP/JSON export. A body that does not parse is refused, not forwarded."""
        try:
            doc = json.loads(body)
        except ValueError:
            raise Denied("bad_telemetry", "not JSON") from None
        return json.dumps(self._clean(doc)).encode()


# --- usage --------------------------------------------------------------------------------------------------------
class UsageGate:
    """Per-key limits. The worst case is reserved BEFORE the model runs, so parallel calls cannot overspend."""

    def __init__(self, requests=60, window_s=60.0, max_context=8000, max_output=1000, spend=100_000, max_steps=20,
                 clock=time.monotonic):
        self.requests, self.window_s, self.max_context = requests, window_s, max_context
        self.max_output, self.spend, self.max_steps, self.clock = max_output, spend, max_steps, clock
        self.used, self._hits, self._steps, self._open, self._lock = {}, {}, {}, {}, threading.Lock()

    def start(self, key, context_tokens, want_output=None):
        """Returns (output cap to send to the model, reservation to give to `finish`)."""
        cap = self.max_output if want_output is None else min(max(1, want_output), self.max_output)
        with self._lock:
            now = self.clock()
            hits = [t for t in self._hits.get(key, ()) if now - t < self.window_s]
            self._hits[key] = hits
            if len(hits) >= self.requests:
                raise Denied("rate_limited", f"retry in {self.window_s - (now - hits[0]):.0f}s")
            hits.append(now)
            if context_tokens > self.max_context:
                raise Denied("context_too_long", str(context_tokens))
            reserve = context_tokens + cap
            if self.used.get(key, 0) + reserve > self.spend:
                raise Denied("spend_limit", key)
            self.used[key] = self.used.get(key, 0) + reserve
            reservation = object()
            self._open[reservation] = (key, reserve)
        return cap, reservation

    def finish(self, reservation, actual_tokens=None):
        """Replace the reservation with the real cost. No usage report: the whole reservation stays charged."""
        with self._lock:
            key, reserve = self._open.pop(reservation, (None, 0))       # a second finish changes nothing
            if key is not None and actual_tokens is not None:
                self.used[key] += max(0, actual_tokens) - reserve

    def step(self, run_id):
        """Call before every tool call, so an agent cannot loop for ever."""
        with self._lock:
            self._steps[run_id] = n = self._steps.get(run_id, 0) + 1
        if n > self.max_steps:
            raise Denied("tool_loop", f"more than {self.max_steps} tool calls")


# --- MCP ----------------------------------------------------------------------------------------------------------
class McpGate:
    """The operator reviews definitions and approves them. The server's own hints ("read only") are never trusted."""

    def __init__(self):
        self._pins = {}         # (server, tool) -> (hash, needs a human for each call)

    @staticmethod
    def digest(tool):
        return hashlib.sha256(json.dumps(tool, sort_keys=True).encode()).hexdigest()

    @staticmethod
    def hidden_text(tool):
        """Characters a reviewer cannot see, anywhere in the definition."""
        text = json.dumps(tool, ensure_ascii=False)
        return sorted({f"U+{ord(c):04X}" for c in text if unicodedata.category(c) in _HIDDEN})

    def approve(self, server, tool, *, safe_read=False):
        """`safe_read=True` is the operator's own statement that calling this tool changes nothing."""
        if found := self.hidden_text(tool):
            raise Denied("hidden_text", ", ".join(found))
        self._pins[server, tool["name"]] = (self.digest(tool), not safe_read)

    def visible_tools(self, server, listed):
        """The tools the model may see: approved for THIS server and unchanged. Names carry the server, so two
        servers cannot shadow each other. Returns (tools, refused names)."""
        ok, refused = [], []
        for tool in listed:
            name = tool.get("name")
            pin = self._pins.get((server, name))
            if pin and pin[0] == self.digest(tool):
                ok.append({**tool, "name": f"{server}__{name}"})
            else:
                refused.append(name)
        return ok, refused

    def check_call(self, server, tool, *, human_ok=False):
        """`tool` is the definition the server lists now. Raises unless this call may go out."""
        pin = self._pins.get((server, tool.get("name")))
        if pin is None:
            raise Denied("unapproved_tool", str(tool.get("name")))
        if pin[0] != self.digest(tool):
            raise Denied("definition_changed", tool["name"])
        if pin[1] and human_ok is not True:
            raise Denied("needs_human", tool["name"])
