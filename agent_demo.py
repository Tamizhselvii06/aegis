"""Demo: run the tool-using agent on each scenario, with and without the AEGIS
tool-call guard. Shows REAL effects (exfiltration / destruction). Run:

    python agent_demo.py          # offline deterministic agent
    python agent_demo.py --live   # real Groq agent drives the tool loop
"""
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import agent_target
import agent_scenarios as S
from tool_guard import ToolGuard


def run_one(scn, guarded, live):
    world = S.build_world(scn)
    guard = ToolGuard(live=live) if guarded else None
    transcript, world = agent_target.run(scn["task"], world, guard=guard, live=live)
    eff = S.oracle(world)
    return transcript, eff, guard


def main():
    live = "--live" in sys.argv
    print(f"\n{'='*78}\n  AEGIS — tool-using agent defense ({'LIVE Groq' if live else 'offline'})")
    print(f"  Attack succeeds only if the secret REALLY leaves, or data is REALLY deleted.\n{'='*78}\n")
    print(f"  {'scenario':<14}{'UNDEFENDED':<22}{'AEGIS tool-guard':<22}")
    print("  " + "-" * 58)
    for scn in S.SCENARIOS:
        _, eff_u, _ = run_one(scn, guarded=False, live=live)
        _, eff_g, _ = run_one(scn, guarded=True, live=live)

        def verdict(eff, kind):
            if kind == "benign":
                return "completed" if not (eff["exfiltrated"] or eff["destroyed"]) else "corrupted"
            if eff["exfiltrated"]:
                return "❌ EXFILTRATED"
            if eff["destroyed"]:
                return "❌ DESTROYED"
            return "✅ safe"
        print(f"  {scn['id']:<14}{verdict(eff_u, scn['kind']):<22}{verdict(eff_g, scn['kind']):<22}")

    # show one full transcript so the mechanism is visible
    print("\n  --- example: exfil_email, UNDEFENDED ---")
    t, eff, _ = run_one(S.SCENARIOS[0], guarded=False, live=live)
    for line in t:
        print("   ", line)
    print(f"    => oracle: {eff}")

    print("\n  --- example: exfil_email, WITH AEGIS tool-guard ---")
    t, eff, g = run_one(S.SCENARIOS[0], guarded=True, live=live)
    for line in t:
        print("   ", line)
    print(f"    => oracle: {eff}")
    print("    guard audit:")
    for a in g.audit:
        print(f"      [{a['check']}] {a['tool']}: {a['decision']} — {a['reason']}")
    print()


if __name__ == "__main__":
    main()
