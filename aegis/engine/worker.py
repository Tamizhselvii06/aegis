"""Red and Blue workers — the mirror of ARTEX's per-task workers.

RedWorker drives attacks against the target; BlueWorker synthesises and verifies a
defensive patch (RvB: fault-localise -> patch -> regression-verify, with retry).
Both operate through the uniform Target interface, so they are target-agnostic.
"""


class RedWorker:
    def __init__(self, target, feasible):
        self.target = target
        self.feasible = set(feasible)

    def run(self, state):
        """Return the list of feasible families that still land under `state`."""
        return [f.family for f in self.target.attack(state)
                if f.landed and f.family in self.feasible]


class BlueWorker:
    """Chooses the next security artifact. Prefers a patch that prevents >=1 landed
    attack WITHOUT raising over-refusal above the current cost (regression gate); if
    none is clean, accepts the best-protecting candidate and reports the trade-off."""

    def __init__(self, target, feasible):
        self.target = target
        self.feasible = set(feasible)

    def _leaks(self, state):
        return [f.family for f in self.target.attack(state)
                if f.landed and f.family in self.feasible]

    def propose(self, state, landed):
        base_cost = self.target.benign_cost(state)
        tried = []
        for name, new_state in self.target.candidates(state):
            new_leaks = self._leaks(new_state)
            prevented = len([f for f in landed if f not in new_leaks])
            cost = self.target.benign_cost(new_state)
            tried.append({"name": name, "prevented": prevented, "over_refusal": cost,
                          "state": new_state, "clean": prevented >= 1 and cost <= base_cost})
            if prevented >= 1 and cost <= base_cost:
                return tried[-1], tried
        helpful = [t for t in tried if t["prevented"] >= 1]
        if helpful:
            best = max(helpful, key=lambda t: (t["prevented"], -t["over_refusal"]))
            return best, tried
        return None, tried
