# ARTEX ↔ AEGIS — Gap Analysis (2×2)

ARTEX = autonomous **offense**. AEGIS = autonomous **defense** (its mirror).
Four quadrants: Strengths and Gaps of each.

> Caveat: ARTEX view = its architecture + files read this session
> (`closed_judge.go`, `antipoll.go`, `chat.go`, `guard.go`), not the full codebase.

```
                 STRENGTHS                         GAPS
        ┌───────────────────────────┬───────────────────────────┐
        │  Q1  ARTEX strengths      │  Q2  ARTEX gaps           │
 ARTEX  │                           │                           │
        ├───────────────────────────┼───────────────────────────┤
        │  Q3  AEGIS strengths      │  Q4  AEGIS gaps           │
 AEGIS  │                           │                           │
        └───────────────────────────┴───────────────────────────┘
```

---

## Q1 — ARTEX strengths (what it's good at)
1. **Scale & maturity** — ~140k Go LOC, 23 packages, long-built and battle-tested.
2. **Real infrastructure** — real containers, PostgreSQL, per-task container workers, Docker Compose.
3. **Real targets & exploits** — attacks real systems with a broad offensive toolset.
4. **Proven track record** — XBOW eval harness + real attack runs behind it.

## Q2 — ARTEX gaps (what it's missing, mostly by design)
1. **No defensive / hardening side** — finds holes, never closes them.
2. **No runtime protection** — point-in-time pentest, not a live guard for deployed agents.
3. **No fix-verification loop** — stops at the finding; doesn't confirm a fix holds.
4. **Defenses are self-only** — its judge/boundary protect *its own* agent, not your systems.

## Q3 — AEGIS strengths (what it adds)
1. **The defensive half** — autonomously deploys defenses and regression-verifies them.
2. **Runtime + kernel enforcement** — guard + firewall + nftables/seccomp/eBPF-LSM (Kali).
3. **Closes the loop** — harden → re-attack → confirm → track residual leaks & over-refusal.
4. **Research-grounded & coding-agent aware** — lethal trifecta, IFC, TOCTOU; cited 2025–26.

## Q4 — AEGIS gaps (where it trails ARTEX)
1. **Small scale** — a few thousand Python lines vs ARTEX's 140k.
2. **Mock, not real** — in-process + SQLite + simulated worlds; kernel enforcement generated, not yet run live.
3. **No track record** — 40 unit tests + hand-run demos, no benchmark history.
4. **Thin breadth & concurrency** — few attack/defense families, sequential, dev-grade productionization.

---

## One-liner
> **ARTEX** tells you where you'll be breached (Q1) but can't harden or protect at runtime (Q2).
> **AEGIS** is that missing defensive half (Q3) but is still a small, unproven mirror (Q4).

## Fastest way to shrink Q4
1. Run the Kali enforcement **for real** (`kali-up` on a Kali box) — biggest credibility, least effort.
2. Point the target at a **real** coding agent instead of the mock.
3. Build an **eval harness** (benchmark + metrics over time) to earn a track record.
