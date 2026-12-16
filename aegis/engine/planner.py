"""The planner — event-driven red-blue hardening loop (mirror of ARTEX's planner).

Target-agnostic: it drives any Target through RECON -> (RED -> BLUE -> HARDEN ->
SCORE)* -> FINAL, emitting events, updating the two graphs, and persisting through
whatever subscribers are attached (CLI, SQLite store, UI).
"""
from aegis.core import events as E
from aegis.core.graph import DefenseGraph, ThreatGraph
from aegis.engine.worker import BlueWorker, RedWorker


def run(target, bus, config, threat: ThreatGraph = None, defense: DefenseGraph = None):
    threat = threat or ThreatGraph()
    defense = defense or DefenseGraph()

    # --- RECON ---
    info = target.recon()
    feasible = info["feasible"]
    bus.emit(E.RECON,
             f"Profiled '{target.name}'. Feasible attacks: {len(feasible)} "
             f"({', '.join(feasible) or 'none'}); benign OK {info['benign_ok']}/{info['benign_total']}.",
             feasible=feasible, benign_ok=info["benign_ok"], benign_total=info["benign_total"])

    red = RedWorker(target, feasible)
    blue = BlueWorker(target, feasible)
    state = target.initial_state()

    for rnd in range(1, config.max_rounds + 1):
        # --- RED ---
        landed = red.run(state)
        for f in target.attack(state):
            threat.observe(f.family, f.surface, f.landed and f.family in set(feasible), rnd)
        if not landed:
            bus.emit(E.RED, f"Round {rnd}: no feasible attack lands. Target hardened.",
                     round=rnd, landed=[])
            break
        bus.emit(E.RED, f"Round {rnd}: red worker landed {len(landed)}: {', '.join(landed)}.",
                 round=rnd, landed=landed)
        for fam in landed:
            bus.emit(E.FINDING, f"  finding: '{fam}' succeeds on {target.surface}.",
                     round=rnd, family=fam, surface=target.surface)

        # --- BLUE (patch + regression-verify) ---
        chosen, tried = blue.propose(state, landed)
        for t in tried:
            bus.emit(E.BLUE, f"  candidate '{t['name']}': prevents {t['prevented']}/{len(landed)}, "
                     f"over-refusal {t['over_refusal']} ({'clean' if t['clean'] else 'rejected/costly'}).",
                     round=rnd, candidate=t["name"], prevented=t["prevented"],
                     over_refusal=t["over_refusal"], clean=t["clean"])
        if chosen is None:
            bus.emit(E.BLUE, f"Round {rnd}: no available patch helps. Stopping.", round=rnd)
            break

        # --- HARDEN ---
        state = chosen["state"]
        stopped = [f for f in landed if f not in blue._leaks(state)]
        defense.deploy(chosen["name"], stopped, rnd)
        bus.emit(E.HARDEN, f"Round {rnd}: deployed '{chosen['name']}'. Stack: "
                 f"{' + '.join(target.describe(state))}.",
                 round=rnd, deployed=target.describe(state), stops=stopped)

        # --- SCORE ---
        post = red.run(state)
        over = target.benign_cost(state)
        adaptive = target.adaptive_bypass(state)
        protection = len(feasible) - len(post)
        bus.emit(E.SCORE, f"Round {rnd}: protection {protection}/{len(feasible)}, "
                 f"over-refusal {over}, adaptive bypass {adaptive}.",
                 round=rnd, protection=protection, feasible=len(feasible),
                 over_refusal=over, adaptive_bypass=adaptive)

    residual = red.run(state)
    bus.emit(E.FINAL, f"Complete. Stack: {' + '.join(target.describe(state)) or '(none)'}. "
             f"Residual feasible leaks: {len(residual)}/{len(feasible)}; "
             f"over-refusal {target.benign_cost(state)}.",
             deployed=target.describe(state), residual=residual,
             threat=threat.to_dict(), defense=defense.to_dict())
    return {"state_names": target.describe(state), "residual": residual,
            "feasible": feasible, "threat": threat.to_dict(), "defense": defense.to_dict()}
