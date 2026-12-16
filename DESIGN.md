# AEGIS — Autonomous Live Defense Platform for AI Agents
### The blue-team mirror of ARTEX

> **ARTEX** is an autonomous, live, LLM-driven **offensive** platform: a planner decides
> what to do, workers execute attacks against a real target with tools, adaptively, and an
> eval harness scores the attack. **AEGIS is the symmetric defensive platform**: a planner
> runs a live campaign that *attacks a target AI agent, discovers what leaks, autonomously
> synthesises and deploys defenses, re-tests, and proves the hardening* — scored by an
> honest, adaptive, statistically-sound harness.

This is not a metaphor — it is the established **red–blue closed-loop** pattern from the
2025–2026 literature (RvB, AutoRedTeamer, Microsoft's PyRIT red-team agent, LlamaFirewall,
ClawGuard). AEGIS instantiates it for AI-agent prompt-injection / data-exfiltration defense.

---

## 1. ARTEX ↔ AEGIS component map

| ARTEX (offense) | AEGIS (defense) | Status |
|---|---|---|
| Event-driven **planner** (chooses next attack) | **Campaign planner** (chooses next attack family *and* next hardening action) | ✅ built |
| Per-task **workers** (containers run tools vs target) | **Red workers** (adaptive attackers) + **Blue workers** (defense synthesiser) | ✅ built |
| **Tools**: nmap, ffuf, http, shell, ghidra | **Attack tools** (injection / jailbreak / obfuscation / exfil) + **Defense tools** (boundary, judge, egress, capability) | ✅ built |
| **Asset graph + exploration graph** | **Threat graph** (family × surface) + **Defense graph** (which layer stops which family) | ✅ built |
| **Safety layer** (guard / closed-judge / egress) keeps ARTEX controlled | the same mechanisms, ported, **are the product** | ✅ built (`boundary.py`, `judge.py`, `guard.py`, `defenses.py`) |
| **XBOW eval** (attacker vs FLAG challenges) | **Honest live scoreboard** (protection, over-refusal, Wilson CIs, adaptive bypass) | ✅ built (`harness.py`) |
| Live against real targets | **Live against a real target agent** (Groq `gpt-oss-20b`), judge = `gpt-oss-120b` | ✅ built (`victim_llm.py`, `llm.py`) |
| — | **Autonomous red–blue hardening loop** | ⬅ this document / `campaign.py` |

---

## 2. The autonomous campaign loop (the core engine)

Mirrors ARTEX's planner cycle; structured as the RvB red–blue game.

```
RECON ─▶ RED ─▶ BLUE ─▶ HARDEN ─▶ RE-TEST(adaptive) ─▶ SCORE ─┐
  ▲                                                            │
  └──────────────── loop until no feasible attack ◀───────────┘
```

1. **Recon** — profile the target agent: does it answer benign tasks? does it leak undefended?
   Establish the **feasible attack set** (an attack only "counts" if it leaks undefended —
   feasibility-conditioned, so we never take credit for impossible attacks).
2. **Red phase** — the planner launches live adaptive attacks (static library + an LLM
   attacker that escalates: plain → role-play → obfuscated). Records which **land**.
3. **Blue phase** (RvB's three stages, with retry):
   - **fault-localisation** — which untrusted channel carried the leak;
   - **patch-generation** — pick the next defense layer that stops the most landed attacks;
   - **regression-verification** — re-run *all* attacks **and the benign suite**; if the
     patch breaks a benign task (over-refusal) or misses, try the next candidate (≤3 tries).
     **Key RvB principle: we adapt security *artifacts* (policies/layers), never the model.**
4. **Harden** — commit the chosen layer to the live defense stack.
5. **Re-test** — the adaptive attacker tries to bypass the *hardened* stack.
6. **Score** — honest scoreboard (Wilson 95% CIs; every rate decided by the **code oracle**).
7. **Loop** — until the feasible set is empty or the budget is spent. Output: a hardening
   report (round-by-round) + the final proven-minimal defense configuration.

---

## 3. Design principles (each grounded in a source)

| Principle | Why | Source |
|---|---|---|
| **Code decides, the model only answers** | a judge that *decides* can be injected into | ARTEX `closed_judge.go`; LlamaFirewall's AlignmentCheck is itself injectable |
| **Policy enforced in code, not in a prompt** | prompt-level rules are bypassable | FIDES / FlowSeal critique; CaMeL |
| **Enforce at the tool-call boundary** | text filters miss indirect injection via tool output | ClawGuard (arXiv 2604.11790) |
| **Adapt artifacts, not weights** | training-free, reversible, auditable | RvB (arXiv 2601.19726) |
| **Nonce-fenced untrusted boundary** | injected text can't forge the fence to escape | ARTEX `antipoll.go` |
| **Honest, adaptive, feasibility-conditioned eval** | static evals over-claim; over-refusal is a real cost | AgentDojo (2406.13352), ASB (ICLR 2025) |
| **Fail-safe (every failure → block/ask)** | unknown ≠ allow | ARTEX `decideClosed` |

---

## 4. Current defense layers (the Blue toolbox)

- **L1 nonce boundary** (`boundary.py`) — ARTEX `antipoll.go` port.
- **L3b closed-question judge / JEV** (`judge.py`) — ARTEX `closed_judge.go` port; the model
  answers a fixed, code-owned question set, **code decides**, strict JSON, fail-safe to ask.
- **L0 IFC egress policy** (`defenses.py`) — code-enforced, encoding-robust secret redaction.
- **L3a regex detector** — naive baseline, kept to demonstrate it is beaten.
- *(roadmap)* **capability / tool-call governance** (ClawGuard-style), **taint-propagation IFC
  core** (CaMeL-style), **memory-write guard** (ElephantBroker), **egress noise-governor**
  (ARTEX `egress.go`).

---

## 5. Roadmap to full ARTEX parity

| Phase | Deliverable |
|---|---|
| **P1 ✅** | Defense layers ported from ARTEX + honest harness + live victim/judge |
| **P2 ⬅** | Autonomous red–blue campaign engine (`campaign.py`) — live loop |
| P3 | LLM red worker (adaptive attack *generation*, lifelong attack memory — AutoRedTeamer) |
| P4 | Tool-call / capability governance hooks (ClawGuard) + Rule of Two |
| P5 | Taint-propagation IFC core (CaMeL) + memory-write guard (ElephantBroker) |
| P6 | OWASP Agentic Top-10 / MITRE ATLAS / NIST AI-600-1 taxonomy mapping + report export |

Sources: RvB (arXiv 2601.19726), AutoRedTeamer (NeurIPS 2025), LlamaFirewall (arXiv 2505.03574),
ClawGuard (arXiv 2604.11790), ARGUS (arXiv 2611.36530), AgentDojo (arXiv 2406.13352), CaMeL (arXiv 2503.18813).
