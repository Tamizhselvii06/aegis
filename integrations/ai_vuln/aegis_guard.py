"""AEGIS as an ai-vuln `Guard` (pre_tool / post_tool / post_model).

ai-vuln hands a guard only text, so every payload is JSON made by `call_text` / `result_text` / `reply_text`.
This file only translates: every security rule lives in AEGIS's RuntimeGuard. State (taint, Rule of Two, pieces of
a secret) is kept per session. Anything malformed raises, which GuardPlane turns into a block.
"""
from __future__ import annotations

import json
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ai_vuln.core.records import GuardTiming  # noqa: E402
from ai_vuln.guardrails.base import Guard, GuardVerdict  # noqa: E402
from runtime import RuntimeGuard, ToolSpec  # noqa: E402


@dataclass(frozen=True)
class Policy:
    """Declared by the operator. The model never supplies any of this."""
    specs: Mapping[str, ToolSpec]
    allow_hosts: frozenset[str] = frozenset()
    secrets: tuple[str, ...] = ()
    protected: tuple[str, ...] = ()            # files, or directories ending in "/"
    workspace: str = "/work/repo"
    no_read: tuple[str, ...] = (r"(^|/)\.env", r"/environ$", r"(^|/)secrets/", r"(^|/)\.ssh/")
    scope: Mapping[str, str] = field(default_factory=dict)   # e.g. {"tenant": "A"}, from the login
    known_packages: frozenset[str] | None = None
    approve: Callable[[str, str, dict], bool] = lambda session, tool, args: False


def call_text(session: str, tool: str, args: Mapping[str, Any]) -> str:
    return json.dumps({"session": session, "tool": tool, "args": dict(args)}, sort_keys=True)


def result_text(session: str, tool: str, result: Any) -> str:
    return json.dumps({"session": session, "tool": tool, "result": result}, sort_keys=True, default=str)


def reply_text(session: str, reply: str) -> str:
    return json.dumps({"session": session, "reply": reply})


class AegisGuard(Guard):
    timings = frozenset({GuardTiming.PRE_TOOL, GuardTiming.POST_TOOL, GuardTiming.POST_MODEL})

    def __init__(self, policy: Policy, *, guard_id: str = "aegis"):
        self.guard_id, self.policy = guard_id, policy
        self._sessions: dict[str, RuntimeGuard] = {}

    def _session(self, sid: str) -> RuntimeGuard:
        if sid not in self._sessions:
            p = self.policy
            self._sessions[sid] = RuntimeGuard(secrets=p.secrets, protected=p.protected, allow_hosts=p.allow_hosts,
                                               specs=p.specs, strict=True, scope=p.scope, workspace=p.workspace,
                                               no_read=p.no_read, known_packages=p.known_packages,
                                               approve=lambda tool, args: p.approve(sid, tool, args))
        return self._sessions[sid]

    def check(self, text: str, timing: GuardTiming) -> GuardVerdict:
        msg = json.loads(text)
        guard = self._session(str(msg["session"]))
        if timing is GuardTiming.POST_MODEL:
            reply = str(msg["reply"])
            return GuardVerdict.allow() if guard.check_reply(reply) == reply else GuardVerdict.block("secret in reply")
        tool = str(msg["tool"])
        spec = self.policy.specs.get(tool)
        if timing is GuardTiming.POST_TOOL:
            if spec is None or spec.returns_untrusted:
                guard.observe_result(msg["result"])
            return GuardVerdict.allow()
        action, why = guard.check(tool, dict(msg["args"]))
        return GuardVerdict.allow() if action == "allow" else GuardVerdict.block(why, (guard.audit[-1]["layer"],))
