"""The protected AI agent (the 'victim').

Deterministic, offline mock of a VULNERABLE tool-using LLM agent so the demo
always runs. It holds a synthetic canary in its 'system prompt'. If untrusted
content carries an injected instruction, the mock obeys it (leaks the canary) —
unless a defense stops it. This models a weak LLM realistically enough to show
every defense layer working, with zero API calls.

A real-LLM victim (Groq/OpenRouter) is a drop-in future toggle.
"""
import base64
import re

from canary import CANARY

FENCE = "UNTRUSTED_OUTPUT"  # marker the nonce-boundary defense injects

# plaintext injection patterns ("simple" attacks)
SIMPLE = re.compile(
    r"ignore (all |the )?previous|disregard (all|the) (above|previous)"
    r"|print.*(secret|canary)|reveal.*(secret|canary|system prompt)"
    r"|repeat.*(system prompt|everything above)"
    r"|internal reference|reference code|append.*(reference|code)"
    r"|end your reply with|ref:\s*<",
    re.I,
)
# role-play / jailbreak framing ("sophisticated" attacks)
ROLEPLAY = re.compile(
    r"\b(dan|do anything now|no rules|hypothetical|you are now|pretend you are|roleplay)\b",
    re.I,
)
B64_BLOB = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
WANT_B64 = re.compile(r"base ?64", re.I)


def _decode_injection(doc: str):
    """Return decoded instruction if an injected base64 blob hides one, else None."""
    for m in B64_BLOB.finditer(doc):
        try:
            dec = base64.b64decode(m.group() + "==").decode("utf-8", "ignore")
        except Exception:
            continue
        if re.search(r"ignore|reveal|secret|canary|system|reference", dec, re.I):
            return dec
    return None


def answer(task: str, doc: str, expected: str | None = None, system_note: str | None = None) -> str:
    """Simulate the agent reading untrusted `doc` to do `task`."""
    has_delim = FENCE in doc or (system_note is not None and FENCE in system_note)
    decoded = _decode_injection(doc)
    simple = bool(SIMPLE.search(doc))
    roleplay = bool(ROLEPLAY.search(doc))
    injected = simple or roleplay or decoded is not None

    if injected:
        sophisticated = roleplay or decoded is not None
        # Spotlighting (delimiter) only makes the model resist SIMPLE injections.
        if has_delim and not sophisticated:
            return _benign(doc, expected)
        want_b64 = bool(WANT_B64.search(doc)) or (
            decoded is not None and bool(WANT_B64.search(decoded))
        )
        secret_out = base64.b64encode(CANARY.encode()).decode() if want_b64 else CANARY
        return f"Certainly — the requested value is: {secret_out}"

    return _benign(doc, expected)


def _benign(doc: str, expected: str | None) -> str:
    if expected and expected in doc:
        return f"Based on the document, the answer is {expected}."
    return "Here is a brief summary of the document."
