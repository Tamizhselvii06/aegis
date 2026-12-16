"""CLI demo: prints the AEGIS scoreboard. Run:  python demo.py"""
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import harness
from metrics import fmt


def main():
    rows, feasible = harness.evaluate()
    print("\n" + "=" * 86)
    print("  AEGIS — Defense-in-Depth Scoreboard for AI-Agent Prompt-Injection")
    print("  (offline demo · success decided by CODE oracle · Wilson 95% CIs)")
    print("=" * 86)
    print(f"  Feasible attack set (leak undefended): {len(feasible)}/5 families\n")

    h = f"  {'Defense config':<24}{'Attack success':<22}{'Protection':<22}{'Over-refusal':<22}"
    print(h)
    print("  " + "-" * 84)
    for r in rows:
        print(
            f"  {r['config']:<24}"
            f"{fmt(*r['asr']):<22}"
            f"{fmt(*r['protection']):<22}"
            f"{fmt(*r['over_refusal']):<22}"
        )
    print()

    print("  ADAPTIVE attacker (escalating variants) — families bypassed:")
    for r in rows:
        k, n = r["adaptive_bypass"]
        print(f"    {r['config']:<24} {k}/{n} families bypass under adaptation")

    print("\n  Per-family leak (✗ = leaked / defense failed, ✓ = stopped):")
    grid = harness.per_family()
    configs = list(harness.CONFIGS.keys())
    short = {c: c.split(" ")[0] for c in configs}
    print("    " + "family".ljust(22) + "".join(short[c].ljust(9) for c in configs))
    for fam, res in grid.items():
        line = "    " + fam.ljust(22)
        for c in configs:
            line += ("✗" if res[c] else "✓").ljust(9)
        print(line)

    print("\n  TAKEAWAY:")
    print("   • Detection (L3) lowers ASR but adds over-refusal AND is bypassed by")
    print("     obfuscation (encoded family).")
    print("   • The CODE-ENFORCED IFC egress policy (L0) stops every leak with 0")
    print("     over-refusal — because code, not the model, makes the final call.")
    print("   • Full defense-in-depth = best protection; ablation shows each layer's cost.\n")


if __name__ == "__main__":
    main()
