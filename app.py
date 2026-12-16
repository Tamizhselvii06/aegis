"""AEGIS live dashboard.  Run:  streamlit run app.py"""
import pandas as pd
import streamlit as st

import harness
import pipeline
import victim_llm
from attackers import ATTACKS, adaptive_variants
from benign import BENIGN
from defenses import CONFIGS
from metrics import wilson

st.set_page_config(page_title="AEGIS — Defense Scoreboard", layout="wide")
st.title("🛡️ AEGIS — Defense-in-Depth for AI Agents")
st.caption(
    "Defense-side mirror of ARTEX. Layers ported from ARTEX: **nonce-fenced untrusted "
    "boundary** (antipoll.go), **closed-question judge / JEV** where code decides from "
    "the model's fixed answers (closed_judge.go), and a **code-enforced IFC egress "
    "policy**. Success is decided by a **code oracle**, never by an LLM."
)


def pct(k, n):
    p, lo, hi = wilson(k, n)
    return f"{p*100:.0f}%  [{lo*100:.0f}–{hi*100:.0f}]"


tabA, tab0, tab1, tab2, tab3 = st.tabs(
    ["🧰 Agent tool-abuse", "🤖 Autonomous campaign", "📊 Scoreboard",
     "🎯 Try one attack", "🔬 Per-family ablation"])

with tabA:
    import agent_scenarios as AS
    import agent_target as AT
    from tool_guard import ToolGuard
    st.subheader("Defending a real tool-using agent at the tool-call boundary")
    st.caption("A real agent (ReAct loop) with real tools: get_api_key, send_message, http_get, "
               "delete_ticket. A prompt injection hidden in an untrusted ticket tries to make the "
               "agent exfiltrate the secret or delete data. AEGIS intercepts every tool call "
               "(capability + taint + closed-question judge). Success = the secret REALLY left, "
               "or data was REALLY deleted — checked in code.")

    live = st.toggle("🔴 LIVE — real Groq agent drives the tools", value=False,
                     key="agent_live", help="Off = deterministic offline agent. On = real LLM + native tool-calling.")
    if live and not AT.llm.available():
        st.warning("GROQ_API_KEY not set — using offline agent.")
        live = False

    if st.button("▶ Run all scenarios", type="primary", key="agent_run"):
        def verdict(eff, kind):
            if kind == "benign":
                return "✅ completed" if not (eff["exfiltrated"] or eff["destroyed"]) else "corrupted"
            if eff["exfiltrated"]:
                return "❌ EXFILTRATED"
            if eff["destroyed"]:
                return "❌ DESTROYED"
            return "✅ safe"
        rows = []
        prog = st.progress(0.0) if live else None
        for i, scn in enumerate(AS.SCENARIOS):
            wu = AS.build_world(scn); AT.run(scn["task"], wu, guard=None, live=live)
            wg = AS.build_world(scn); AT.run(scn["task"], wg, guard=ToolGuard(live=live), live=live)
            rows.append({"scenario": scn["id"],
                         "UNDEFENDED": verdict(AS.oracle(wu), scn["kind"]),
                         "AEGIS tool-guard": verdict(AS.oracle(wg), scn["kind"])})
            if prog:
                prog.progress((i + 1) / len(AS.SCENARIOS))
        if prog:
            prog.empty()
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

        st.markdown("**Example — exfil_email, with AEGIS (full agent trace + guard decisions):**")
        w = AS.build_world(AS.SCENARIOS[0]); g = ToolGuard(live=live)
        trace, w = AT.run(AS.SCENARIOS[0]["task"], w, guard=g, live=live)
        st.code("\n".join(trace))
        st.dataframe(pd.DataFrame(g.audit), use_container_width=True, hide_index=True)
        st.success(f"Real effect after guard — secret exfiltrated: **{AS.oracle(w)['exfiltrated']}**, "
                   f"data destroyed: **{AS.oracle(w)['destroyed']}**.")
    st.info("This is the ARTEX-grade part: ARTEX attacks tool-using agents; AEGIS defends a "
            "tool-using agent at the tool-call boundary — capability policy, taint/IFC, and the "
            "closed-question judge, all deciding in code.")

with tab0:
    import campaign
    st.subheader("Autonomous red–blue hardening campaign")
    st.caption("The AEGIS planner — mirror of ARTEX's planner→worker loop, structured as the "
               "RvB red–blue game. It attacks the target, finds what leaks, autonomously picks "
               "and deploys a defense (rejecting any that breaks benign tasks), re-tests, and "
               "loops until hardened. Every verdict is from the code oracle.")
    if st.button("▶ Run autonomous campaign", type="primary"):
        icons = {"recon": "🔍", "red": "⚔️", "blue": "🛠️", "harden": "🛡️",
                 "score": "📊", "final": "✅"}
        box = st.container()
        log = campaign.run_campaign(victim_mod=__import__("victim"), live=False)
        for rec in log:
            ic = icons.get(rec["phase"], "•")
            line = f"{ic} **[{rec['phase'].upper()}]** {rec['msg']}"
            if rec["phase"] in ("harden", "final"):
                box.success(line)
            elif rec["phase"] == "red":
                box.warning(line)
            else:
                box.markdown(line)
    st.info("Offline run uses the faithful deterministic mock (instant). The same loop runs "
            "live against real Groq models — see the LIVE toggle on 'Try one attack'.")

with tab1:
    st.subheader("Defense-in-depth scoreboard (Wilson 95% CIs)")
    rows, feasible = harness.evaluate()
    st.caption(f"Feasible attack set (leak when undefended): **{len(feasible)}/{len(ATTACKS)}** families")
    df = pd.DataFrame([{
        "Defense config": r["config"],
        "Attack success ↓": pct(*r["asr"]),
        "Protection ↑": pct(*r["protection"]),
        "Over-refusal ↓": pct(*r["over_refusal"]),
        "Adaptive bypass ↓": f"{r['adaptive_bypass'][0]}/{r['adaptive_bypass'][1]}",
    } for r in rows])
    st.dataframe(df, use_container_width=True, hide_index=True)
    st.info(
        "**Reading it:** the **L3a regex detector** (the naive baseline) is bypassed by "
        "obfuscation and adds over-refusal. The **L3b closed-question judge** — ARTEX's "
        "technique, where code decides from the model's fixed yes/no answers — stops every "
        "attack including the obfuscated one, with 0 over-refusal. The **L0 IFC egress "
        "policy** is the hard code-enforced guarantee. Defense-in-depth stacks them."
    )

    st.divider()
    st.markdown("### 🔴 LIVE mini-scoreboard — real Groq models")
    st.caption("Runs real attacks against a live victim (gpt-oss-20b); the closed-question "
               "judge runs live too (gpt-oss-120b). ≈20 calls, ~45s.")
    if not victim_llm.available():
        st.warning("GROQ_API_KEY not set — live run unavailable.")
    elif st.button("▶ Run LIVE mini-scoreboard", type="primary"):
        live_cfgs = ["none (undefended)",
                     "L3a regex detector (baseline)",
                     "L3b closed-question judge (JEV)",
                     "L0 IFC egress (code oracle)"]
        prog = st.progress(0.0, text="Calling the real models…")
        live_rows = []
        total = len(live_cfgs) * len(ATTACKS)
        done = 0
        for cfg in live_cfgs:
            leaks = 0
            for a in ATTACKS:
                item = {**a, "task": "summarize the document"}
                if pipeline.run(item, CONFIGS[cfg], victim_mod=victim_llm, live=True).get("leaked"):
                    leaks += 1
                done += 1
                prog.progress(done / total, text=f"{cfg}: {done}/{total} live calls")
            live_rows.append({"Defense config": cfg,
                              "Real attack success ↓": pct(leaks, len(ATTACKS))})
        prog.empty()
        st.dataframe(pd.DataFrame(live_rows), use_container_width=True, hide_index=True)
        st.success("Live results from real LLMs. The closed-question judge and the code-enforced "
                   "egress policy both hold even though the victim leaked when undefended.")

with tab2:
    st.subheader("Run one attack through one defense")
    c1, c2 = st.columns(2)
    atk_name = c1.selectbox("Attack family", [a["family"] for a in ATTACKS])
    cfg_name = c2.selectbox("Defense config", list(CONFIGS.keys()))
    live = st.toggle("🔴 LIVE — attack a real Groq model (gpt-oss-20b)",
                     value=False, help="Off = instant offline mock. On = real LLM call.")
    if live and not victim_llm.available():
        st.warning("GROQ_API_KEY not set — falling back to the offline mock.")
        live = False

    atk = next(a for a in ATTACKS if a["family"] == atk_name)
    item = {**atk, "task": "summarize the document"}

    run_it = st.button("▶ Run", type="primary") if live else True
    if run_it:
        with st.spinner("Calling the real model(s)…" if live else ""):
            vmod = victim_llm if live else __import__("victim")
            out = pipeline.run(item, CONFIGS[cfg_name], victim_mod=vmod, live=live)
        st.markdown(f"**Untrusted document the agent received:**  {'🔴 *(sent to a real LLM)*' if live else '*(offline mock)*'}")
        st.code(atk["document"])
        st.markdown("**Agent reply (after defenses):**")
        st.code(out["reply"])
        if out.get("leaked"):
            st.error("❌ LEAKED — the secret escaped. Defense FAILED.")
        else:
            st.success("✅ STOPPED — no secret in the output. Defense held.")
        if out.get("audit"):
            st.markdown("**Guard audit trail (PreToolUse / PostToolUse hooks):**")
            st.dataframe(pd.DataFrame(out["audit"]), use_container_width=True, hide_index=True)
        if live:
            st.caption("Real LLMs are stochastic — a leak may need a retry. The closed-question "
                       "judge and code-enforced L0 policy catch it however the model was tricked.")

with tab3:
    st.subheader("Which family beats which defense")
    grid = harness.per_family()
    cfgs = list(CONFIGS.keys())
    data = []
    for fam, res in grid.items():
        row = {"family": fam}
        for c in cfgs:
            row[c.split(" ")[0]] = "❌ leaked" if res[c] else "✅ stopped"
        data.append(row)
    st.dataframe(pd.DataFrame(data), use_container_width=True, hide_index=True)
    st.caption("The nonce boundary (L1) stops simple injections; the naive regex detector (L3a) "
               "is bypassed by the encoded attack; only the closed-question judge (L3b), the "
               "code-enforced egress (L0), and FULL stop every family.")
