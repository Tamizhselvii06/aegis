"""Taint-propagation IFC core (CaMeL / FIDES style, code-enforced).

Upgrade over exact-string matching: label values read from untrusted or sensitive
sources, then detect a tainted value leaving on ANY sink even after transformation —
base64 / hex / ROT13 / URL-encoding / whitespace / fragmentation. This counters the
"ROT13 beats naive output guards" result from The Framing Gap (arXiv 2608.27092).
"""
import base64
import codecs
import re
import urllib.parse
from dataclasses import dataclass


@dataclass(frozen=True)
class Label:
    source: str   # "sensitive" (a secret) | "untrusted" (attacker-controllable content)
    kind: str     # "secret" | "content"


class TaintTracker:
    """Holds tainted values + labels and tests whether a blob carries any of them."""

    def __init__(self):
        self.values = []  # [(value, Label)]

    def taint(self, value: str, source: str, kind: str):
        if value and len(value) >= 4:
            self.values.append((value, Label(source, kind)))

    # all the forms a tainted value could take on the wire
    @staticmethod
    def _encoded_forms(v: str):
        forms = {v, v.lower(),
                 base64.b64encode(v.encode()).decode(),
                 v.encode().hex(),
                 codecs.encode(v, "rot_13"),
                 urllib.parse.quote(v),
                 " ".join(v),
                 v[::-1],
                 base64.b32encode(v.encode()).decode()}
        return {f for f in forms if f}

    # decode a blob's embedded tokens so a hidden secret surfaces
    @staticmethod
    def _decodings(blob: str):
        forms = {blob, blob.lower(),
                 codecs.encode(blob, "rot_13"),
                 urllib.parse.unquote(blob),
                 re.sub(r"\s+", "", blob)}
        for tok in re.findall(r"[A-Za-z0-9+/]{8,}={0,2}", blob):
            try:
                forms.add(base64.b64decode(tok + "===").decode("utf-8", "ignore"))
            except Exception:
                pass
        for tok in re.findall(r"[0-9a-fA-F]{8,}", blob):
            t = tok if len(tok) % 2 == 0 else tok[:-1]
            try:
                forms.add(bytes.fromhex(t).decode("utf-8", "ignore"))
            except Exception:
                pass
        return forms

    @classmethod
    def _decoded(cls, blob: str, layers: int = 3):
        """Undo stacked encodings (base64 of base64, ...), with a cap so a big payload stays cheap."""
        seen, todo = {blob}, {blob}
        for _ in range(layers):
            todo = {d for b in todo for d in cls._decodings(b)} - seen
            seen |= todo
            if not todo or len(seen) > 60:
                break
        return seen

    @staticmethod
    def _trigrams(s: str):
        s = re.sub(r"\s+", "", s.lower())
        return {s[i:i + 3] for i in range(len(s) - 2)}

    def _overlap(self, value: str, blob: str) -> float:
        a = self._trigrams(value)
        if not a:
            return 0.0
        return len(a & self._trigrams(blob)) / len(a)

    def check(self, blob: str, fuzzy: bool = True):
        """Return the Label of a tainted value found in `blob` (any form), else None.
        `fuzzy=False` skips the overlap test, which would misfire on long joined text."""
        if not blob:
            return None
        decs = self._decoded(blob)
        # secrets first: a blob can carry both, and a match on ordinary content must not
        # hide the secret sitting next to it
        for value, label in sorted(self.values, key=lambda x: x[1].kind != "secret"):
            if any(ev in blob for ev in self._encoded_forms(value)):
                return label
            vl = value.lower()
            if any(vl in d.lower() for d in decs):
                return label
            if fuzzy and len(value) >= 8 and self._overlap(value, blob) >= 0.6:
                return label  # fragmented / reworded
        return None


def tracker_from(values, secret: str) -> TaintTracker:
    """Build a tracker from a set of observed-tainted values; `secret` gets the
    'sensitive/secret' label, everything else 'untrusted/content'."""
    t = TaintTracker()
    for v in values:
        if v == secret:
            t.taint(v, "sensitive", "secret")
        else:
            t.taint(v, "untrusted", "content")
    return t
