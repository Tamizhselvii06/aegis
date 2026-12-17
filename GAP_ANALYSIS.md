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

## Q4 — AEGIS gaps (where it trails ARTEX) — progress
1. **Small scale** — grows as 2–4 are addressed (real substance, not padded lines). ◑ in progress
2. **Mock, not real** — ✅ **app layer done**: `coding_agent_real` runs a real temp repo +
   real subprocess + real socket sink, real-filesystem oracle. Kernel half = run the
   Kali backends (Phases 1–3) on a box.
3. **No track record** — ✅ **done**: `bench`/`bench-history` — fixed suite, Wilson CIs,
   persisted runs, regression detection.
4. **Thin breadth & concurrency** — ✅ **done**: encoding-robust oracle + encoded-exfil
   family (only the IFC taint catches it); benchmark runs targets concurrently (`--workers`).

**Combined-program gap #1 (ARTEX→AEGIS pipeline) — ✅ done**: `bridge.py` + `aegis.cli
ingest` turn ARTEX findings into AEGIS scenarios and autonomously harden against the exact
attacks ARTEX found (demo: 4 findings ingested → 0 residual).

---

## One-liner
> **ARTEX** tells you where you'll be breached (Q1) but can't harden or protect at runtime (Q2).
> **AEGIS** is that missing defensive half (Q3) but is still a small, unproven mirror (Q4).

## Fastest way to shrink Q4
1. Run the Kali enforcement **for real** (`kali-up` on a Kali box) — biggest credibility, least effort.
2. Point the target at a **real** coding agent instead of the mock.
3. Build an **eval harness** (benchmark + metrics over time) to earn a track record.
