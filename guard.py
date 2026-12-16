"""The Guard — hook pipeline + audit ring.

Port of ARTEX guard/guard.go: every agent action passes through PreToolUse hooks
(which may rewrite or block the input) and PostToolUse hooks (which may rewrite or
block the output). Each decision is written to an audit ring. Layers register as
hooks, so defense-in-depth is just the ordered hook list — exactly ARTEX's model.
"""
from dataclasses import dataclass, field


@dataclass
class Event:
    """The context every hook sees (like ARTEX's hook.Event)."""
    task: str
    document: str            # current (possibly transformed) untrusted input
    original: str            # original untrusted input
    kind: str = "malicious"  # malicious | benign
    expected: str = None     # for benign tasks: the correct answer substring
    tainted: bool = True
    nonce: str = ""
    system_note: str = ""    # extra system instruction accumulated by pre-hooks
    reply: str = ""
    blocked: bool = False
    audit: list = field(default_factory=list)

    def record(self, layer, phase, action, reason=""):
        self.audit.append({"layer": layer, "phase": phase, "action": action, "reason": reason})


class Guard:
    """Holds ordered pre/post hooks and runs an action through them (ARTEX guard model)."""

    def __init__(self, layers):
        self.layers = layers

    def run(self, event: Event, victim_mod, live=False):
        # --- PreToolUse: transform / block the untrusted input ---
        for layer in self.layers:
            if hasattr(layer, "pre"):
                layer.pre(event)

        # --- the agent acts (reads the document, drafts a reply) ---
        note = event.system_note or None
        event.reply = victim_mod.answer(event.task, event.document, event.expected, system_note=note)

        # --- PostToolUse: review / redact / block the output ---
        for layer in self.layers:
            if hasattr(layer, "post"):
                layer.post(event, live=live)
        return event
