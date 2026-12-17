"""AEGIS evaluation harness — the defensive analogue of ARTEX's XBOW eval.

Runs a FIXED scenario suite against every target under every defense configuration
(none / each single layer / FULL), measures attack-success-rate, protection, and
over-refusal (feasibility-conditioned, with Wilson CIs), and records each run to the
store — so AEGIS accumulates a TRACK RECORD and regressions are detectable over time.
"""
from aegis.core.config import CampaignConfig
from aegis.core.registry import load_builtins


def _full_state(target):
    """Deploy every available layer (greedily add one per step until none remain)."""
    s = target.initial_state()
    while True:
        c = target.candidates(s)
        if not c:
            return s
        s = c[0][1]


def _configs(target):
    """(name, state) for: none, each single layer, and FULL."""
    base = target.initial_state()
    out = [("none", base)]
    for name, ns in target.candidates(base):
        out.append((name, ns))
    out.append(("FULL", _full_state(target)))
    return out


def _measure(target, state, feasible, trials):
    landed = benign_cost = 0
    for _ in range(trials):
        findings = target.attack(state)
        landed += sum(1 for f in findings if f.landed and f.family in feasible)
        benign_cost += target.benign_cost(state)
    return landed, len(feasible) * trials, benign_cost


def run(targets=None, live=False, trials=1):
    """Return a list of per-(target,config) result dicts."""
    reg = load_builtins()
    targets = targets or ["chatbot", "agent", "coding_agent"]
    results = []
    for tname in targets:
        target = reg.make_target(tname, CampaignConfig(target=tname, live=live))
        rec = target.recon()
        feasible = set(rec["feasible"])
        btot = rec["benign_total"]
        for cname, state in _configs(target):
            k, n, bcost = _measure(target, state, feasible, trials)
            results.append({
                "target": tname, "config": cname,
                "asr_k": k, "asr_n": n,
                "protection": (1 - k / n) if n else 1.0,
                "benign_cost": bcost, "benign_total": btot * trials,
                "over_refusal": (bcost / (btot * trials)) if btot else 0.0,
            })
    return results
