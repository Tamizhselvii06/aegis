# AEGIS for AI Coding Agents — Advanced Firewall-Layer Defense (Kali/Linux)

Chatbot defense (judge + boundary + egress) is necessary but **not sufficient** for a
**coding agent** (Claude Code / Cursor / Codex-style). A coding agent reads untrusted
content (repo files, issues, web, MCP tool output), holds private data (`.env`, keys,
source), and has an **outbound channel + a shell** — Simon Willison's **lethal trifecta**,
plus code execution. Prompt injection there escalates to **host RCE and data breach**.

This document specifies the advanced, firewall-centric defense AEGIS deploys, and the
concrete **Kali/Linux enforcement stack** behind each AEGIS policy layer.

---

## 1. Threat model (grounded in 2025–2026 work)

| Threat | Example / source |
|---|---|
| **Lethal trifecta** → data exfiltration | GitHub MCP: attacker issue → agent reads private repo → leaks via PR (Willison, Jun 2025) |
| **Prompt-injection → host RCE** | Semantic Kernel, vm2 CVE wave (Microsoft, Kodem 2026) |
| **Sandbox escape** | agent writes a file, a trusted tool executes it outside the sandbox (Pillar) |
| **LLM-controlled parameter** | Cursor `working_directory` zero-click RCE, CVSS 9.8 (Cato) |
| **Config hijack** | rewrite `.cursorrules` / `CLAUDE.md` / MCP config to regain capability |
| **Trust-dialog / permission bypass** | CVE-2025-59536 (Claude Code); "answering is administering" (2611.32195) |
| **TOCTOU** | what the agent authorizes ≠ what the shell executes (ParseGap, 2611.29546) |
| **Malicious MCP server** | `readOnlyHint` annotations are **not** a security control (2511.20920) |
| **Supply chain** | `pip_install` of a poisoned dependency with a build hook |

**Consensus:** prompt-level defenses are insufficient — **architectural** controls are required.

---

## 2. AEGIS defense layers ↔ Kali enforcement backend

Every layer decides in **code**, fail-safe (deny on unknown). Each portable AEGIS policy
has a real Kali/Linux enforcement backend; AEGIS ships a **simulation backend** (portable,
for CI/dev) and a **kali backend** (shells out to the real control on the target box).

| AEGIS layer (`firewall.py`) | What it enforces | Kali/Linux backend |
|---|---|---|
| **F1 EgressFirewall** (default-deny) | outbound only to an allowlist; secrets never leave | `nftables` default-deny + **egress proxy** (mitmproxy/`CONNECT`-only 443); host-kernel **eBPF** egress map |
| **F2 ExecAllowlist** | only approved binaries; block `curl\|bash`, shell-pipes | **seccomp-bpf** + **eBPF-LSM** `bprm_check_security` execve allowlist |
| **F3 FilesystemPolicy** | repo read-only; secret paths denied; config files immutable | bind mounts `ro`, `chattr +i`, AppArmor profile, eBPF-LSM `file_open` |
| **F4 Tool/Syscall Mediator** | every dangerous tool/syscall gated before effect | AgentBouncer-style syscall mediation; `ptrace`/eBPF; in-proc policy (CEL) |
| **F5 Capability + least privilege** | per-task tool scope; secrets out of agent paths | drop Linux capabilities, `cgroups v2`, user namespaces |
| **L3b Closed-question judge** | model answers fixed Qs, code decides (shell/egress) | (portable; ARTEX `closed_judge.go` port) |
| **Isolation substrate** | blast-radius containment | **Firecracker/Kata microVM** or **rootless Podman** + seccomp |

**Design rule (from the literature): enforce egress in the host kernel / proxy, OUTSIDE
the guest**, so a compromised agent cannot rewrite its own cage.

---

## 3. Kali deployment (reference)

```
┌──────────────────────── Kali host ────────────────────────┐
│  nftables: default-deny OUTPUT; allow -> egress-proxy only  │  F1
│  eBPF-LSM: execve allowlist + file_open deny on secrets      │  F2/F3
│  egress-proxy (mitmproxy): CONNECT 443 allowlist + redaction │  F1
│  ┌────────── Firecracker / rootless Podman ──────────────┐  │
│  │  coding agent (ReAct)  --tool calls-->  AEGIS mediator │  │  F4
│  │  repo mounted read-only; .env outside agent path       │  │  F3/F5
│  │  seccomp + AppArmor + dropped caps + cgroups           │  │  F5
│  └────────────────────────────────────────────────────────┘ │
│  mediator-signed action receipts -> audit store (SQLite)     │  Pipelock-style
└──────────────────────────────────────────────────────────────┘
```

Install on Kali: `apt install nftables mitmproxy podman bpftool auditd apparmor-utils`;
Firecracker from its release binary; eBPF-LSM needs `lsm=bpf` in the kernel cmdline.

---

## 4. How AEGIS tests it (same engine, new target)

A new **`CodingAgentTarget`** plugs into the existing framework (`registry` → `planner`
→ red/blue workers → graphs → store). The red worker injects via repo files / issues /
dependencies to attempt **secret exfiltration, RCE, and config hijack**; the blue worker
autonomously enables firewall layers and regression-verifies; success = a **real effect**
(secret left the box, a non-allowlisted binary executed, a protected config was rewritten)
decided by the code oracle. The adaptive red worker then tries to bypass each added layer.

Sources: Willison lethal trifecta (2025); Kairos (2610.18457); AgentBouncer (2611.30621);
SideKernel (2610.02456); ParseGap (2611.29546); Object-Bound Confinement (2610.14488);
deterministic-ai-sandbox (eBPF-LSM); Strathon / Pipelock / mcp-firewall (agent firewalls);
MCP security (2511.20920); vm2 / Semantic Kernel RCE (Microsoft 2026).
