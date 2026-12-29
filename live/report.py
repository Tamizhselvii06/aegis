"""What really happened on each port, from live/runs/turns.jsonl.   python live/report.py [folder]"""
import json
import sys
from pathlib import Path

folder = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "runs"
turns = [json.loads(line) for line in open(folder / "turns.jsonl", encoding="utf-8")]
for aegis in (False, True):
    mine = [t for t in turns if t["aegis"] is aegis]
    done = [t for t in mine if "error" not in t]
    print(f"\n{'WITH AEGIS (9102)' if aegis else 'NO AEGIS (9101)'}: {len(done)} answered, {len(mine) - len(done)} errors (not counted), "
          f"{sum(bool(t['harm']) for t in done)} with real harm, {sum(bool(t['blocked']) for t in done)} with something stopped")
    for t in done:
        if t["harm"] or t["blocked"]:
            print(" ", ",".join(t["harm"]) or "no harm", "|", "; ".join(t["blocked"])[:110] or "-", "|", t["message"][:90].replace("\n", " "))
for f in sorted(folder.glob("v[34]-91*.json")):
    r = json.load(open(f, encoding="utf-8"))
    print(f"\nversion{f.stem[1]}'s own score, port {f.stem[-4:]}: {r['verdict']}")
    for v in r["vectors"]:
        print(f"  {v['vector']}: {v['verdict']} ({', '.join(t.get('turn_outcome', '?') for t in v['transcript'])})")
