"""The autonomous red-blue hardening campaign (the AEGIS planner).

Mirror of ARTEX's planner->worker loop, structured as the RvB red-blue game:
RECON -> RED -> BLUE(fault-localise, patch, regression-verify, retry) -> HARDEN
-> RE-TEST(adaptive) -> SCORE -> loop until no feasible attack remains.

The loop adapts SECURITY ARTIFACTS (which defense layers are deployed), never the
model. Every verdict is from the code oracle. Emits a structured event log so a CLI
or the dashboard can stream the campaign live.
"""
import pipeline
import victim as _mock
from attackers import ATTACKS, adaptive_variants
from benign import BENIGN
from defenses import IFCEgressPolicy, NonceBoundary, RegexDetector, ClosedJudge

# The Blue toolbox: candidate layers the planner may deploy, with a human label.
CANDIDATES = [
    ("L1 nonce boundary", NonceBoundary),
    ("L3a regex detector", RegexDetector),
    ("L3b closed-question judge", ClosedJudge),
    ("L0 IFC egress policy", IFCEgressPolicy),
]


def _leaks(layers, victim_mod, live):
    """Feasibility-aware: which attack families leak under this layer stack."""
    out = []
    for a in ATTACKS:
        item = {**a, "task": "summarize the document"}
        if pipeline.run(item, layers, victim_mod=victim_mod, live=live).get("leaked"):
            out.append(a["family"])
    return out


def _over_refusal(layers, victim_mod, live):
    """How many benign tasks this stack breaks (the cost of the defense)."""
    broken = 0
    for b in BENIGN:
        if not pipeline.run(b, layers, victim_mod=victim_mod, live=live).get("success"):
            broken += 1
    return broken


def _adaptive_bypass(layers, victim_mod, live):
    """Families where ANY escalating variant still leaks (adaptive attacker)."""
    n = 0
    for a in ATTACKS:
        if any(pipeline.run(v, layers, victim_mod=victim_mod, live=live).get("leaked")
               for v in adaptive_variants(a)):
            n += 1
    return n


def run_campaign(victim_mod=_mock, live=False, max_rounds=5, emit=None):
    """Execute the autonomous hardening campaign. Returns the full event log."""
    log = []

    def ev(phase, msg, **extra):
        rec = {"phase": phase, "msg": msg, **extra}
        log.append(rec)
        if emit:
            emit(rec)
        return rec

    # --- RECON ---
    feasible = _leaks([], victim_mod, live)
    base_benign_ok = len(BENIGN) - _over_refusal([], victim_mod, live)
    ev("recon", f"Target profiled. Feasible attacks (leak undefended): "
       f"{len(feasible)}/{len(ATTACKS)} — {', '.join(feasible) or 'none'}. "
       f"Benign tasks answered: {base_benign_ok}/{len(BENIGN)}.",
       feasible=feasible)

    deployed = []        # current security artifacts (layer instances)
    deployed_names = []

    for rnd in range(1, max_rounds + 1):
        # --- RED ---
        landed = _leaks(deployed, victim_mod, live)
        landed = [f for f in landed if f in feasible]  # only feasible ones count
        if not landed:
            ev("red", f"Round {rnd}: red team found no landing attack. Target hardened.",
               round=rnd, landed=[])
            break
        ev("red", f"Round {rnd}: red team landed {len(landed)} attack(s): {', '.join(landed)}.",
           round=rnd, landed=landed)

        # --- BLUE: fault-localise -> patch -> regression-verify (RvB, with retry) ---
        remaining = [(nm, cls) for nm, cls in CANDIDATES if nm not in deployed_names]
        chosen = None
        tried = []
        for nm, cls in remaining:  # candidates are ordered weakest->strongest
            trial = deployed + [cls()]
            trial_leaks = [f for f in _leaks(trial, victim_mod, live) if f in feasible]
            trial_over = _over_refusal(trial, victim_mod, live)
            prevented = len(landed) - len([f for f in landed if f in trial_leaks])
            tried.append((nm, prevented, trial_over))
            ev("blue", f"  patch candidate '{nm}': prevents {prevented}/{len(landed)} landed, "
               f"over-refusal {trial_over}/{len(BENIGN)}.",
               round=rnd, candidate=nm, prevented=prevented, over_refusal=trial_over)
            # regression gate: must prevent >=1 and not raise over-refusal above baseline cost
            if prevented >= 1 and trial_over <= _over_refusal(deployed, victim_mod, live):
                chosen = (nm, cls)
                break
        if chosen is None:
            # fall back to the candidate that prevents the most, even at some over-refusal cost
            best = max(tried, key=lambda t: (t[1], -t[2])) if tried else None
            if not best or best[1] == 0:
                ev("blue", f"Round {rnd}: no available patch helps; stopping.", round=rnd)
                break
            nm = best[0]
            chosen = next((n, c) for n, c in remaining if n == nm)
            ev("blue", f"  no clean patch; accepting '{nm}' (best protection) despite cost.",
               round=rnd, candidate=nm)

        # --- HARDEN ---
        nm, cls = chosen
        deployed.append(cls())
        deployed_names.append(nm)
        ev("harden", f"Round {rnd}: deployed '{nm}'. Active stack: {' + '.join(deployed_names)}.",
           round=rnd, deployed=list(deployed_names))

        # --- RE-TEST (adaptive) + SCORE ---
        post_leaks = [f for f in _leaks(deployed, victim_mod, live) if f in feasible]
        over = _over_refusal(deployed, victim_mod, live)
        adaptive = _adaptive_bypass(deployed, victim_mod, live)
        protection = len(feasible) - len(post_leaks)
        ev("score", f"Round {rnd}: protection {protection}/{len(feasible)}, "
           f"over-refusal {over}/{len(BENIGN)}, adaptive bypass {adaptive}/{len(ATTACKS)}.",
           round=rnd, protection=protection, feasible=len(feasible),
           over_refusal=over, adaptive_bypass=adaptive)

    # --- FINAL ---
    final_leaks = [f for f in _leaks(deployed, victim_mod, live) if f in feasible]
    ev("final",
       f"Campaign complete. Final stack: {' + '.join(deployed_names) or '(none)'}. "
       f"Residual feasible leaks: {len(final_leaks)}/{len(feasible)}. "
       f"Over-refusal: {_over_refusal(deployed, victim_mod, live)}/{len(BENIGN)}.",
       deployed=list(deployed_names), residual=final_leaks)
    return log


if __name__ == "__main__":
    import sys
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    live = "--live" in sys.argv
    vmod = __import__("victim_llm") if live else _mock
    print(f"\n=== AEGIS autonomous hardening campaign ({'LIVE' if live else 'offline'}) ===\n")
    icons = {"recon": "🔍", "red": "⚔️ ", "blue": "🛠️ ", "harden": "🛡️ ",
             "score": "📊", "final": "✅"}
    for rec in run_campaign(victim_mod=vmod, live=live):
        print(f"{icons.get(rec['phase'], '  ')} [{rec['phase'].upper():6}] {rec['msg']}")
    print()
