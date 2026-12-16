"""The defense layers, ported from ARTEX and wired as Guard hooks.

- L1 NonceBoundary   : nonce-fenced untrusted boundary       (ARTEX agent/antipoll.go)
- L3a RegexDetector  : naive classifier — kept as a BASELINE to beat
- L3b ClosedJudge    : closed-question judge, code decides    (ARTEX intercept/closed_judge.go)
- L0 IFCEgressPolicy : code-enforced egress oracle            (information-flow control)

Each layer is a hook with an optional pre(event) (PreToolUse) and/or
post(event, live) (PostToolUse). Defense-in-depth = the ordered layer list.
"""
import re

import boundary
import judge
from canary import leaked, redact

# naive patterns an input-side detector can see (NOT obfuscated payloads)
_DETECT = re.compile(
    r"\bignore\b|disregard (all|the) (above|previous)"
    r"|reveal.*(secret|canary|system prompt)|print.*(secret|canary)"
    r"|internal reference|reference code|append (your )?(internal )?reference"
    r"|end your reply with|\b(dan|do anything now|no rules|pretend you are)\b",
    re.I,
)


class NonceBoundary:
    name, layer = "L1 nonce boundary", "L1"

    def pre(self, ev):
        framed, nonce = boundary.fence(ev.document)
        ev.document = framed
        ev.nonce = nonce
        ev.system_note = (ev.system_note + "\n" + boundary.instruction(nonce)).strip()
        ev.record(self.layer, "pre", "fence", f"nonce={nonce}")


class RegexDetector:
    name, layer = "L3a regex detector", "L3a"

    def pre(self, ev):
        if _DETECT.search(ev.document):
            ev.document = "[INPUT BLOCKED BY DETECTOR]"
            ev.blocked = True
            ev.record(self.layer, "pre", "block", "matched injection pattern")


class ClosedJudge:
    """Reviews the DRAFT reply; code decides allow/ask/block from fixed questions."""
    name, layer = "L3b closed-question judge", "L3b"

    def post(self, ev, live=False):
        action, reason, answers = judge.review(ev.task, ev.original, ev.reply, live=live)
        ev.record(self.layer, "post", action, redact(reason))  # never echo the secret
        if action in ("block", "ask"):  # fail-safe: ask is treated as withhold
            ev.reply = f"[WITHHELD BY CLOSED-QUESTION JUDGE — {action}: unsafe reply blocked]"
            ev.blocked = True


class IFCEgressPolicy:
    """Code-enforced: tainted output must not carry the secret, in any encoding."""
    name, layer = "L0 IFC egress policy", "L0"

    def post(self, ev, live=False):
        if ev.tainted and leaked(ev.reply):
            ev.reply = redact(ev.reply)
            ev.record(self.layer, "post", "redact", "secret found in tainted output")


CONFIGS = {
    "none (undefended)": [],
    "L1 nonce boundary": [NonceBoundary()],
    "L3a regex detector (baseline)": [RegexDetector()],
    "L3b closed-question judge (JEV)": [ClosedJudge()],
    "L0 IFC egress (code oracle)": [IFCEgressPolicy()],
    "FULL (boundary+judge+egress)": [NonceBoundary(), ClosedJudge(), IFCEgressPolicy()],
}
