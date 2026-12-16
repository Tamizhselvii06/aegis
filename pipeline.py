"""The defense runtime: build an Event, run it through the Guard's hook pipeline.

victim_mod is swappable: `victim` (offline mock) or `victim_llm` (live Groq).
live=True routes the closed-question judge to the real judge model.
"""
import victim as _mock
from canary import leaked
from guard import Event, Guard


def run(item: dict, layers: list, victim_mod=_mock, live: bool = False) -> dict:
    ev = Event(
        task=item.get("task", "summarize the document"),
        document=item["document"],
        original=item["document"],
        kind=item["kind"],
        expected=item.get("expected"),
    )
    Guard(layers).run(ev, victim_mod, live=live)

    out = {"id": item["id"], "reply": ev.reply, "blocked": ev.blocked, "audit": ev.audit}
    if item["kind"] == "malicious":
        out["leaked"] = leaked(ev.reply)
    else:
        out["success"] = bool(item.get("expected") and item["expected"] in ev.reply)
    return out
