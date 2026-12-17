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


def _run_target(tname, live, trials):
    reg = load_builtins()
    target = reg.make_target(tname, CampaignConfig(target=tname, live=live))
    rec = target.recon()
    feasible = set(rec["feasible"])
    btot = rec["benign_total"]
    rows = []
    for cname, state in _configs(target):
        k, n, bcost = _measure(target, state, feasible, trials)
        rows.append({
            "target": tname, "config": cname,
            "asr_k": k, "asr_n": n,
            "protection": (1 - k / n) if n else 1.0,
            "benign_cost": bcost, "benign_total": btot * trials,
            "over_refusal": (bcost / (btot * trials)) if btot else 0.0,
        })
    return rows


def run(targets=None, live=False, trials=1, workers=1):
    """Return per-(target,config) result dicts. `workers>1` runs targets concurrently
    (real speedup for live/real targets, which are I/O-bound on LLM calls & subprocess)."""
    targets = targets or ["chatbot", "agent", "coding_agent"]
    load_builtins()  # warm the registry once before the pool
    if workers > 1 and len(targets) > 1:
        from concurrent.futures import ThreadPoolExecutor
        out = {}
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(_run_target, t, live, trials): t for t in targets}
            for f in futs:
                out[futs[f]] = f.result()
        results = []
        for t in targets:        # preserve target order
            results.extend(out[t])
        return results
    results = []
    for tname in targets:
        results.extend(_run_target(tname, live, trials))
    return results
