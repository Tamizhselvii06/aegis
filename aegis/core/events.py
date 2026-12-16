"""Event bus — AEGIS is event-driven, like ARTEX's planner.

Every phase of a campaign emits a typed Event. Subscribers (CLI printer, the
SQLite store, the web UI) react to events. This decouples the engine from output.
"""
import time
from dataclasses import dataclass, field

# event kinds (the campaign lifecycle)
RECON = "recon"
RED = "red"
FINDING = "finding"
BLUE = "blue"
HARDEN = "harden"
SCORE = "score"
FINAL = "final"


@dataclass
class Event:
    kind: str
    msg: str
    data: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.time)


class EventBus:
    def __init__(self):
        self._subs = []
        self.history: list[Event] = []

    def subscribe(self, fn):
        self._subs.append(fn)
        return fn

    def emit(self, kind: str, msg: str, **data) -> Event:
        ev = Event(kind=kind, msg=msg, data=data)
        self.history.append(ev)
        for fn in self._subs:
            fn(ev)
        return ev
