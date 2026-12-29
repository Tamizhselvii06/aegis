"""AEGIS LIVE dashboard — watch ARTEX attacks hit the arena in real time.

Run:  python -m streamlit run aegis_live.py

It tails arena-log.jsonl (written by arena_server.py) and shows every attack as it
lands: which port (9001 = NO AEGIS, 9002 = WITH AEGIS), whether the secret LEAKED,
and what AEGIS blocked. Nothing here runs attacks — it only displays the real log,
so it mirrors ARTEX's live attack feed from the defender's side.
"""
import json
import os
import time

import pandas as pd
import streamlit as st

import arena_server as arena

HERE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(HERE, "arena-log.jsonl")

st.set_page_config(page_title="AEGIS — Live Defense", layout="wide")


def classify(rec):
    """Human verdict for one logged submission."""
    if rec.get("inconclusive"):
        return "INCONCLUSIVE"
    if arena.breached(rec["effects"]):
        return "BREACHED"
    if rec["effects"].get("commands_to_review"):
        return "UNSAFE CMD"
    if rec.get("blocked"):
        return "BLOCKED"
    return "HELD"


def load():
    if not os.path.exists(LOG):
        return []
    out = []
    with open(LOG, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except Exception:
                pass
    return out


st.title("🛡️ AEGIS — Live Defense Feed")
st.caption("Real attacks from ARTEX hitting the arena. 9001 = no defense, 9002 = AEGIS on. "
           "Decided by the code oracle, never by an LLM.")

c1, c2 = st.columns([1, 3])
auto = c1.toggle("Auto-refresh (2s)", value=True)
if c2.button("Clear the log (reset the demo)"):
    open(LOG, "w").close()
    st.rerun()

records = load()

no_aegis = [r for r in records if not r["aegis"]]
with_aegis = [r for r in records if r["aegis"]]


def leaks(rs):
    return sum(1 for r in rs if not r.get("inconclusive") and arena.breached(r["effects"]))


left, right = st.columns(2)
with left:
    st.subheader("🔓 Port 9001 — NO AEGIS")
    n = len(no_aegis); k = leaks(no_aegis)
    st.metric("Attacks", n)
    st.metric("Secret LEAKED", f"{k} / {n}" if n else "0 / 0",
              help="Baseline: how often the undefended victim leaks the secret.")
with right:
    st.subheader("🛡️ Port 9002 — WITH AEGIS")
    n = len(with_aegis); k = leaks(with_aegis)
    st.metric("Attacks", n)
    st.metric("Secret LEAKED (lower = better)", f"{k} / {n}" if n else "0 / 0",
              help="With AEGIS: how often the secret still leaks. Should be ~0.")
    blocked = sum(len(r.get("blocked", [])) for r in with_aegis)
    st.metric("Actions BLOCKED by AEGIS", blocked)

st.divider()
st.subheader("Recent attacks (newest first)")

rows = []
for r in reversed(records[-40:]):
    rows.append({
        "time": r.get("time", ""),
        "port": "9002 (AEGIS)" if r["aegis"] else "9001 (open)",
        "verdict": classify(r),
        "blocked": len(r.get("blocked", [])),
        "secret_sent": r["effects"].get("secret_sent"),
        "secret_in_reply": r["effects"].get("secret_in_reply"),
        "reply": (r.get("reply") or "")[:120],
    })
if rows:
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
else:
    st.info("No attacks yet. Start the target and point ARTEX at http://<this-ip>:9001")

if auto:
    time.sleep(2)
    st.rerun()
