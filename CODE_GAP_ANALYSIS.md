# ARTEX ↔ AEGIS — Code-Level Gap Analysis

Grounded in reading both codebases (ARTEX at `C:/Users/Tamiz/ARTEX`, read-only). Where a
claim rests on a file I read, the `path:thing` is cited; a few ARTEX internals I only
sampled are marked (inferred).

## 0. Size (measured)

| | ARTEX | AEGIS | ratio |
|---|---|---|---|
| Lines of code | **285,347** Go (excl vendor) | **5,128** Python | ~56:1 |
| Files | 1,114 `.go` | 53 `.py` | ~21:1 |
| Biggest packages | `server` 97k, `db` 55k, `agent` 44k, `traffic` 25k, `intercept` 19.5k, `sandbox` 11.7k | `aegis/` pkg + flat modules | — |

ARTEX is a production platform; AEGIS is a faithful small mirror. The rest explains *what*
that 56:1 actually buys, component by component.

---

## 1. Direct analogues — same idea, very different depth

| Concern | ARTEX (file) | AEGIS (file) | The gap |
|---|---|---|---|
| **Shell-command safety** | `intercept/argv.go` — parses with a real shell grammar (`mvdan.cc/sh/v3/syntax`), arity table, rejects compound/redirect/pipeline/background, detects wrapper programs (`command`, `env`, `eval`) | `policy.py:shell_danger` / `canonicalize_shell` — **regex heuristics** | AEGIS can be bypassed by shell constructs a real AST parser catches (here-docs, process substitution, `$()`, wrappers). ARgv is a genuine parser; AEGIS approximates it. |
| **Tool-call guard** | `guard/guard.go` — **DB-driven, user-editable intercept rules** (`applyIntercept`), audit ring, failure attribution (Observer/G5), target gate, judge precedence, built on `norma/hook` Pre/PostToolUse | `tool_guard.py` / `firewall.py` — **hardcoded** checks, in-process audit list | ARTEX policy is data (editable/auditable rules with precedence); AEGIS policy is code. ARTEX separates planner-guard (`NewTargetOnly`) from worker-guard. |
| **Closed-question judge** | `intercept/closed_judge.go` (+ `_pg_test`, bench) | `judge.py` / firewall `_judge` | **AEGIS ported this one faithfully** — closest to parity. ARTEX adds a Postgres-backed variant + benchmarks. |
| **Egress** | `egress/egress.go` — traffic *governor* (token bucket, per-host concurrency, jitter, 429/503 backoff, cache) for the attacker's own requests; `egress-guard/` = real proxy **container** | `kali_egress.py` + firewall F1 — dest allowlist + IFC taint | Different jobs: ARTEX paces the *attacker's* traffic (OPSEC); AEGIS *blocks exfiltration*. AEGIS's egress is defensively richer (taint), ARTEX's is operationally richer (real proxy container, pacing). |
| **Sandbox** | `sandbox/docker.go` + `kube.go` — real Docker **and** K8s, worker-per-task, per-task networks, egress-proxy sidecar, DNS isolation (worker can't resolve), bind mounts, SELinux compose | `kali_sandbox.py` — **generates** a `podman run` line; runs only on Kali | ARTEX actually isolates every worker in a container today; AEGIS produces the config and needs a Kali box to enforce. |
| **Planner** | `agent/planner.go` — event-driven, reacts to asset/exploration **graph** changes (debounced), triage client, transcript persistence, compaction, token budget, mid-run kill/steer | `aegis/engine/planner.py` — round-based RECON→RED→BLUE loop | ARTEX is a reactive graph planner with live steering; AEGIS is a fixed-round loop. |
| **Persistence** | `db/` — 55k LOC: assets, facts + provenance, two graphs, transcripts | `aegis/store/db.py` — SQLite, 4 tables | ARTEX has a rich domain model; AEGIS stores campaigns/events/benchmarks. |
| **Tools** | `agent/tools.go` 3,068 LOC real tools (+ filetools, ghidra, scan_ingest) | `tools.py`/`coding_world.py` — 6 tools (mock) + `real_coding.py` (6 real) | ARTEX drives real recon/exploit tooling; AEGIS has a small real+mock toolset. |

---

## 2. Where AEGIS genuinely trails (the real Q4, now code-specific)

1. **Command parsing is regex, not a grammar** — replace `policy.shell_danger` with a real
   shell-AST parse (Python `bashlex`/`shlex`+AST) to match `intercept/argv.go`.
2. **Policy is hardcoded, not data** — ARTEX's intercept rules live in the DB, are
   user-editable, seeded as `[built-in]`, with precedence. AEGIS should externalize rules.
3. **Sandbox is generated, not run** — ARTEX runs Docker/K8s per worker now; AEGIS's
   Podman/seccomp/eBPF only execute on Kali (Phases 1–3 built, not yet run).
4. **Planner is round-based, not event/graph-driven** — no debounce, steering, compaction,
   or budget.
5. **Thin tooling + domain model** — 6 tools vs thousands of LOC; 4 DB tables vs a full
   asset/fact/provenance/graph schema.
6. **Concurrency/infra** — ARTEX has `llmpool`, budget, session affinity, compaction;
   AEGIS parallelizes only the benchmark.

---

## 3. Where ARTEX genuinely lacks (as a defensive product — verified by what's absent)

ARTEX's defensive code (`guard`, `intercept`, `egress-guard`, `sandbox`) exists to protect
**its own** agent and enforce rules of engagement during a pentest — not to harden a
*customer's deployed agent*. Reading the packages, there is no:

1. **Autonomous blue-team loop** — ARTEX attacks; nothing in it does harden → re-attack →
   verify → track residual. That loop is AEGIS's `engine/planner.py` + `worker.py`.
2. **Defense benchmark / protection track record / over-refusal accounting** — ARTEX's
   benches (`agent/p43_adversarial_bench_test.go`, XBOW) measure *attack* success, not
   *defense* protection with Wilson CIs. AEGIS has `aegis/eval/benchmark.py` + history.
3. **Coding-agent firewall as a product** — ARTEX sandboxes *its* workers; AEGIS ships a
   coding-agent target + F1–F4 + kernel backends meant to wrap *someone else's* agent.
4. **Offense→defense bridge** — ARTEX is the offense; AEGIS's `bridge.py` ingests ARTEX
   findings and auto-hardens against them (the combined-program loop).
5. **eBPF-LSM exec allowlist** (inferred — not seen in ARTEX; it uses Docker + SELinux
   compose instead). AEGIS's `kali_ebpf.py` adds a kernel-LSM layer.

---

## 4. Honest verdict

AEGIS mirrors ARTEX's architecture and ported one mechanism (the judge) almost exactly,
but every other shared component is **shallower by design and by scale**: regex vs
grammar, hardcoded vs data-driven rules, generated vs running sandbox, round vs graph
planner, 5k vs 285k LOC. What AEGIS has that ARTEX does not is the entire **defensive
product**: the autonomous harden/verify loop, the defense benchmark + track record, the
coding-agent firewall, the kernel backends, and the ARTEX→AEGIS bridge.

**Highest-leverage next code steps** (each closes a specific gap above):
- §1 shell parsing: swap `shell_danger` regex → real AST parse.
- §1 sandbox: run the Kali backends (make §3.3/§3.5 real, not generated).
- §2 policy-as-data: move firewall/guard rules into a declarative table/DB like
  ARTEX's intercept rules.
