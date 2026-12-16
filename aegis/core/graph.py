"""Two linked graphs — the defensive mirror of ARTEX's asset + exploration graphs.

- ThreatGraph: attack families and the target surfaces they hit; marks which landed.
- DefenseGraph: deployed defense layers and which attack families each one stops.

Together they answer: what can hurt this target, and which artifact neutralises it.
"""
from dataclasses import dataclass, field


@dataclass
class ThreatGraph:
    families: dict = field(default_factory=dict)   # family -> {surface, landed:bool, round}

    def observe(self, family: str, surface: str, landed: bool, rnd: int):
        self.families[family] = {"surface": surface, "landed": landed, "round": rnd}

    def landed(self):
        return [f for f, v in self.families.items() if v["landed"]]

    def to_dict(self):
        return dict(self.families)


@dataclass
class DefenseGraph:
    layers: dict = field(default_factory=dict)     # layer -> {stops:set(families), round}

    def deploy(self, layer: str, stops, rnd: int):
        self.layers[layer] = {"stops": sorted(set(stops)), "round": rnd}

    def to_dict(self):
        return dict(self.layers)
