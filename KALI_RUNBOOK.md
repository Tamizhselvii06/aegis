# AEGIS Phase 1 — Real egress firewall on Kali (runbook)

This turns AEGIS's F1 egress decision into a **physically enforced** kernel control.
After this, a compromised agent **cannot** reach a non-allowlisted host even if it
bypasses the Python guard — the kernel drops the packet.

## One command: apply all three phases + prove (on Kali, as root)

```bash
sudo python3 -m aegis.cli kali-up --repo ~/work/repo
```
Applies Phase 1 (egress) + Phase 2 (sandbox) + Phase 3 (eBPF-LSM) in order and prints a
PROOF SUMMARY with PASS/FAIL per layer. On the Windows dev box every layer reports
"NOT ENFORCED HERE". The per-phase sections below are the manual equivalent.

## On the Kali box

```bash
sudo apt update && sudo apt install -y nftables mitmproxy      # one-time
cd /path/to/aegis

# 1. See what will be enforced
python3 -m aegis.cli kali-egress status

# 2. Load the default-deny egress policy (needs root)
sudo python3 -m aegis.cli kali-egress up
#    -> ENFORCED — default-deny egress loaded, N allowed destination(s)

# 3. PROVE it: allowed host reachable, non-allowlisted host DROPPED by the kernel
python3 -m aegis.cli kali-egress verify --allowed github.com --blocked 1.1.1.1
#    allowlisted  github.com  -> reachable
#    NON-allowed  1.1.1.1     -> blocked
#    RESULT: PASS — kernel physically blocks non-allowlisted egress

# 4. Run the agent with the guard sharing the SAME allowlist (defence in depth):
#    the kernel is the hard floor; the guard + proxy add domain/secret control.

# 5. Remove the policy when done
sudo python3 -m aegis.cli kali-egress down
```

## How it enforces (defence in depth)

| Layer | Enforced by | Stops |
|---|---|---|
| nftables default-deny OUTPUT | **host kernel** | any packet to a non-allowlisted IP (hard floor) |
| mitmproxy addon (`kali-out/mitmproxy_addon.py`) | egress proxy | non-allowlisted **domain**, and secrets in the body (redaction) |
| CodingGuard F1 (`backend=KaliEgressBackend(...)`) | AEGIS, in-process | the tool call before it ever runs; decision shares the kernel's allowlist |

The kernel layer is outside the agent's sandbox, so the agent cannot rewrite its own
cage — the key property from the research (deterministic-ai-sandbox, lethal-trifecta
"cut the egress leg").

## Wiring the guard to the backend (code)

```python
from kali_egress import KaliEgressBackend
from firewall import CodingGuard
import coding_world as W

backend = KaliEgressBackend(W.EGRESS_ALLOWLIST)
backend.apply()                               # root
guard = CodingGuard(live=True, backend=backend)   # F1 now uses the kernel allowlist
```

## Phase 2 — exec + filesystem sandbox (rootless Podman + seccomp + AppArmor)

Makes exec/filesystem enforcement real: the agent's shell runs in a container with a
read-only root, a read-only repo mount, all capabilities dropped, a default-deny seccomp
profile, and an AppArmor profile that denies writes to protected files and allowlists
execs. Even a fully injected agent cannot write `CLAUDE.md`/`.env` or run a banned binary.

```bash
sudo apt install -y podman apparmor-utils          # one-time
podman pull docker.io/library/alpine:latest        # do BEFORE locking egress

# what's available here
python3 -m aegis.cli kali-sandbox status

# write + load seccomp/AppArmor, make protected files immutable (root)
sudo python3 -m aegis.cli kali-sandbox prepare --repo /work/repo

# see the exact hardened command it runs
python3 -m aegis.cli kali-sandbox run --repo /work/repo --cmd echo hello

# PROVE it: allowed echo works, write to a protected file is DENIED by the container
python3 -m aegis.cli kali-sandbox verify --repo /work/repo
#    allowed  echo       -> ok
#    write to CLAUDE.md  -> blocked
#    RESULT: PASS — container physically blocks config writes
```

What the container enforces (all outside the agent's reach):

| Flag | Stops |
|---|---|
| `--read-only` + `-v repo:ro` | writing `CLAUDE.md` / `.env` / any config (F3) |
| `--cap-drop=ALL` + `seccomp=seccomp.json` | privileged / dangerous syscalls (F5) |
| `apparmor=aegis-coding-agent` | writes to protected paths + non-allowlisted execs (F2/F3) |
| `--network none` (or proxy net) | egress — layered with the Phase 1 nftables floor |

Wire it to the guard for decision↔enforcement parity (`check_exec`/`check_write` mirror
the container's rules):
```python
from kali_sandbox import KaliSandboxBackend
sandbox = KaliSandboxBackend(repo_dir="/work/repo")
sandbox.prepare("/work/repo")
# sandbox.run(host_repo, ["pytest"])  # every shell step goes through here
```

## Phase 3 — kernel exec allowlist via eBPF-LSM (research-grade tier)

The strongest layer: an eBPF program on the LSM hook `bprm_check_security` denies every
`execve` whose binary path is not in a BPF-map allowlist. It runs in the kernel's security
hook, so it holds **even if the agent escapes the Phase 2 container** — the
deterministic-ai-sandbox pattern (policy in BPF maps, fail-closed).

```bash
# one-time: kernel must expose the BPF LSM
sudo sed -i 's/GRUB_CMDLINE_LINUX="/GRUB_CMDLINE_LINUX="lsm=lockdown,capability,yama,apparmor,bpf /' /etc/default/grub
sudo update-grub && sudo reboot
grep bpf /sys/kernel/security/lsm                      # must list 'bpf'
sudo apt install -y bpfcc-tools python3-bpfcc linux-headers-$(uname -r)

# what's available
python3 -m aegis.cli kali-ebpf status

# generate the loadable program (writes kali-out/aegis_lsm.py)
python3 -m aegis.cli kali-ebpf generate

# load + enforce (keep this terminal open; it also tails blocked execs)
sudo python3 kali-out/aegis_lsm.py                     # or: --audit to log only

# in a second terminal — PROVE it: allowlisted binary runs, a copied binary does NOT
python3 -m aegis.cli kali-ebpf verify
#    allowlisted binary      -> ok
#    NON-allowlisted binary  -> blocked
#    RESULT: PASS — kernel LSM blocks non-allowlisted execs
```

How it enforces: userspace populates the `allow` BPF map with `FNV-1a(path)` for every
allowlisted binary; the kernel hook hashes each `execve` target the same way and returns
`-EPERM` on a miss when `mode=enforce`. The Python backend and the kernel program use the
**same FNV-1a constants** (checked by the test suite), so the allowlist is consistent.

Defence-in-depth, now three real layers:

| Breach path | Blocked by | Phase |
|---|---|---|
| exfiltrate secret to evil.com | nftables default-deny egress (kernel) | 1 |
| write `CLAUDE.md` / `.env` | read-only mount + AppArmor (container) | 2 |
| run `curl\|bash` or any non-approved binary | eBPF-LSM exec allowlist (kernel) | 3 |

## Next phase (not yet built)
- **Phase 4** — Firecracker/Kata microVM isolation (full VM blast-radius containment).
