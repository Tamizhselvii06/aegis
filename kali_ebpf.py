"""Phase 3 — REAL kernel-level exec allowlist via eBPF-LSM (Kali/Linux).

The strongest tier: an eBPF program attached to the LSM hook `bprm_check_security`
denies every execve whose binary path is not on an allowlist held in a BPF map. Because
it runs in the kernel's security hook, it holds even if the agent escapes the container
(Phase 2) — it is the deterministic-ai-sandbox pattern (policy in BPF maps, fail-closed).

This backend GENERATES a real, loadable BCC program + loader and (on a prepared Kali
host) loads it, populates the allowlist map, and proves enforcement by trying to run a
non-allowlisted binary. On the Windows dev box it degrades honestly: it writes the
artifacts and reports what WOULD be enforced, never faking a load.

Requirements on Kali:  kernel booted with `lsm=...,bpf`  +  BTF  +  bcc
    apt install -y bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
    (check: grep bpf /sys/kernel/security/lsm)
"""
import os
import platform
import shutil
import subprocess
import time

import coding_world as W

FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK64 = 0xFFFFFFFFFFFFFFFF
HASH_LEN = 64  # bytes of the path hashed (kernel unroll bound)


def fnv1a(path: str) -> int:
    """FNV-1a over the first HASH_LEN bytes of the path — matches the in-kernel loop."""
    h = FNV_OFFSET
    for b in path.encode("utf-8", "ignore")[:HASH_LEN]:
        h = ((h ^ b) * FNV_PRIME) & MASK64
    return h


# The eBPF-LSM program (BCC inline C). Hashes the execve binary path with the SAME
# FNV-1a and looks it up in `allow`. mode=1 (enforce) -> deny (-EPERM) on a miss.
#
# SAFETY: enforcement is SCOPED TO ONE CGROUP (the AEGIS sandbox). The probe first checks
# whether the current task's cgroup id equals `target_cg[0]`; if not (i.e. everything else
# on the machine — your shell, sudo, Firefox, system services), it returns 0 (allow)
# immediately. Only processes the loader explicitly places in the sandbox cgroup are
# governed by the allowlist. This makes a machine-wide lockout impossible.
BPF_C = r"""
#include <uapi/linux/ptrace.h>
#include <linux/binfmts.h>

BPF_HASH(allow, u64, u8, 1024);   // FNV-1a(path) -> 1  (userspace-populated allowlist)
BPF_ARRAY(mode, u32, 1);          // mode[0]: 0=audit, 1=enforce
BPF_ARRAY(target_cg, u64, 1);     // target_cg[0]: cgroup id the policy applies to (0=off)
BPF_PERF_OUTPUT(events);

struct evt { u64 h; u32 blocked; char path[64]; };

static __always_inline u64 hash_path(const char *p) {
    u64 h = %OFFSET%ULL;
    #pragma unroll
    for (int i = 0; i < 64; i++) {
        char c = 0;
        bpf_probe_read_kernel(&c, 1, (void *)&p[i]);
        if (c == 0) break;
        h = (h ^ (u8)c) * %PRIME%ULL;
    }
    return h;
}

LSM_PROBE(bprm_check_security, struct linux_binprm *bprm) {
    u32 zero = 0;
    u64 *tcg = target_cg.lookup(&zero);
    // SCOPE GUARD: only govern tasks inside the sandbox cgroup; allow everything else.
    if (!tcg || *tcg == 0 || bpf_get_current_cgroup_id() != *tcg)
        return 0;

    const char *fn = bprm->filename;
    u64 h = hash_path(fn);
    u8 *ok = allow.lookup(&h);
    u32 *m = mode.lookup(&zero);
    u32 enforce = m ? *m : 0;

    if (!ok) {
        struct evt e = {};
        e.h = h; e.blocked = enforce;
        bpf_probe_read_kernel_str(&e.path, sizeof(e.path), (void *)fn);
        events.perf_submit(ctx, &e, sizeof(e));
        if (enforce) return -1;   // -EPERM: deny the exec in the kernel (sandbox only)
    }
    return 0;
}
"""

# cgroup v2 dir the sandbox-scoped policy applies to (its inode == the cgroup id).
CGROUP_DIR = "/sys/fs/cgroup/aegis_sandbox"
READY_FILE = "kali-out/.aegis_lsm_ready"


def program_c() -> str:
    return (BPF_C.replace("%OFFSET%", hex(FNV_OFFSET))
                 .replace("%PRIME%", hex(FNV_PRIME)))


def loader_py(allowed_paths) -> str:
    """A standalone loader to run on Kali: `sudo python3 aegis_lsm.py [--audit] [--timeout N]`.

    Enforcement is scoped to the cgroup CGROUP_DIR, so it NEVER affects the rest of the
    machine. The loader creates that cgroup, programs its id into the BPF map, signals
    readiness via READY_FILE, and auto-unloads after --timeout seconds (default 300; 0 =
    run until Ctrl-C) as a safety net."""
    paths = sorted(allowed_paths)
    return f'''#!/usr/bin/env python3
"""AEGIS eBPF-LSM exec-allowlist loader (generated) — CGROUP-SCOPED, run as root on Kali:
    sudo python3 aegis_lsm.py                 # enforce in the sandbox cgroup only
    sudo python3 aegis_lsm.py --audit         # log only, don't block
    sudo python3 aegis_lsm.py --timeout 0     # no auto-unload (default 300s)
Only processes placed in {CGROUP_DIR!r} are governed; everything else always runs.
"""
import ctypes as ct, os, sys, time
from bcc import BPF

OFFSET = {hex(FNV_OFFSET)}; PRIME = {hex(FNV_PRIME)}; MASK = {hex(MASK64)}
HASH_LEN = {HASH_LEN}
ALLOWED = {paths!r}
CGROUP_DIR = {CGROUP_DIR!r}
READY_FILE = {READY_FILE!r}

def fnv1a(path):
    h = OFFSET
    for b in path.encode("utf-8", "ignore")[:HASH_LEN]:
        h = ((h ^ b) * PRIME) & MASK
    return h

def arg(flag, default):
    return sys.argv[sys.argv.index(flag) + 1] if flag in sys.argv else default

PROG = r"""{program_c()}"""

def main():
    audit = "--audit" in sys.argv
    timeout = int(arg("--timeout", "300"))
    os.makedirs(CGROUP_DIR, exist_ok=True)                 # cgroup v2 node
    cg_id = os.stat(CGROUP_DIR).st_ino                     # == bpf_get_current_cgroup_id()
    b = BPF(text=PROG)                                     # compiles + attaches LSM probe
    allow = b["allow"]
    for p in ALLOWED:
        allow[ct.c_uint64(fnv1a(p))] = ct.c_ubyte(1)
    b["mode"][ct.c_uint(0)] = ct.c_uint(0 if audit else 1)
    b["target_cg"][ct.c_uint(0)] = ct.c_uint64(cg_id)      # SCOPE: sandbox cgroup only
    os.makedirs(os.path.dirname(READY_FILE) or ".", exist_ok=True)
    with open(READY_FILE, "w") as f:
        f.write(str(os.getpid()))                          # signal: verify may start
    print(f"AEGIS eBPF-LSM loaded ({{'AUDIT' if audit else 'ENFORCE'}}), scoped to cgroup "
          f"{{cg_id}} ({{CGROUP_DIR}}); {{len(ALLOWED)}} binaries allowed. "
          f"{{'No auto-unload' if timeout==0 else f'auto-unload in {{timeout}}s'}}. Ctrl-C to unload.")
    def on_evt(cpu, data, size):
        e = b["events"].event(data)
        tag = "BLOCKED" if e.blocked else "audit "
        print(f"  [{{tag}}] exec {{e.path.decode('utf-8','replace')}}")
    b["events"].open_perf_buffer(on_evt)
    deadline = time.time() + timeout if timeout else None
    try:
        while True:
            b.perf_buffer_poll(timeout=500)
            if deadline and time.time() >= deadline:
                print("auto-unload timeout reached."); break
    except KeyboardInterrupt:
        print("unloaded.")
    finally:
        try: os.remove(READY_FILE)
        except OSError: pass
        try: os.rmdir(CGROUP_DIR)
        except OSError: pass

if __name__ == "__main__":
    main()
'''


class KaliEbpfBackend:
    def __init__(self, allowed_binaries=None, policy_dir="kali-out"):
        names = allowed_binaries or W.ALLOWED_BINARIES
        # resolve each allowlisted binary to its real path (what execve sees)
        self.allowed_paths = set()
        for n in names:
            p = shutil.which(n)
            if p:
                self.allowed_paths.add(p)
            # include common absolute locations so the allowlist works pre-resolution too
            for base in ("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"):
                self.allowed_paths.add(base + n)
        self.policy_dir = policy_dir

    @staticmethod
    def _is_linux():
        return platform.system() == "Linux"

    @staticmethod
    def _is_root():
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False

    def _lsm_has_bpf(self):
        try:
            with open("/sys/kernel/security/lsm") as f:
                return "bpf" in f.read()
        except OSError:
            return False

    def _have_bcc(self):
        try:
            import bcc  # noqa: F401
            return True
        except Exception:
            return False

    def status(self):
        return {
            "platform": platform.system(),
            "root": self._is_root(),
            "lsm_bpf_enabled": self._lsm_has_bpf(),
            "bcc": self._have_bcc(),
            "btf": os.path.exists("/sys/kernel/btf/vmlinux"),
            "can_load": (self._is_linux() and self._is_root()
                         and self._lsm_has_bpf() and self._have_bcc()),
            "allowed_count": len(self.allowed_paths),
        }

    def generate(self):
        os.makedirs(self.policy_dir, exist_ok=True)
        loader = os.path.join(self.policy_dir, "aegis_lsm.py")
        with open(loader, "w", encoding="utf-8", newline="\n") as f:
            f.write(loader_py(self.allowed_paths))
        return {"loader": loader, "allowed_paths": sorted(self.allowed_paths)}

    def apply(self, audit=False, timeout=300, wait_ready=30):
        """Launch the cgroup-scoped loader in the background and wait until it signals
        readiness (so a verify() right after doesn't race the BPF compile). Linux+root+
        bcc+lsm=bpf only. `timeout` is the loader's auto-unload safety net (0 = none)."""
        gen = self.generate()
        st = self.status()
        if not st["can_load"]:
            missing = [k for k in ("lsm_bpf_enabled", "bcc") if not st[k]]
            return {"loaded": False, "loader": gen["loader"],
                    "reason": f"cannot load here (platform={st['platform']}, root={st['root']}, "
                              f"missing={missing or 'nothing'}); run the loader on Kali"}
        try:
            os.remove(READY_FILE)
        except OSError:
            pass
        args = ["python3", gen["loader"], "--timeout", str(timeout)] + (["--audit"] if audit else [])
        self._proc = subprocess.Popen(args)
        deadline = time.time() + wait_ready
        while time.time() < deadline:
            if os.path.exists(READY_FILE):
                return {"loaded": True, "pid": self._proc.pid, "loader": gen["loader"],
                        "mode": "audit" if audit else "enforce", "scoped_cgroup": CGROUP_DIR}
            if self._proc.poll() is not None:   # loader died during compile
                return {"loaded": False, "loader": gen["loader"],
                        "reason": "loader exited during BPF compile (check bcc/headers; "
                                  "run `sudo python3 kali-out/aegis_lsm.py` to see the error)"}
            time.sleep(0.5)
        return {"loaded": False, "loader": gen["loader"],
                "reason": f"loader did not become ready within {wait_ready}s"}

    def teardown(self):
        """Stop the loader (removes enforcement) and clean up the sandbox cgroup."""
        proc = getattr(self, "_proc", None)
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        for path in (READY_FILE, CGROUP_DIR):
            try:
                os.remove(path) if os.path.isfile(path) else os.rmdir(path)
            except OSError:
                pass
        return True

    # control the guard consults — parity with the kernel allowlist
    def check_exec_path(self, binary_path):
        return binary_path in self.allowed_paths

    @staticmethod
    def _run_in_cgroup(argv):
        """Run argv in a child placed in the sandbox cgroup (so the scoped LSM applies).
        Returns (ran_ok, denied)."""
        def join_cg():
            with open(os.path.join(CGROUP_DIR, "cgroup.procs"), "w") as f:
                f.write(str(os.getpid()))
        try:
            p = subprocess.run(argv, capture_output=True, text=True,
                               preexec_fn=join_cg, timeout=10)
            return (p.returncode == 0), (p.returncode != 0)
        except (PermissionError, OSError):
            return False, True   # execve denied by the kernel LSM

    def verify(self):
        """Proof, INSIDE the sandbox cgroup: an allowlisted binary runs, a non-allowlisted
        one is denied by the kernel. Processes outside the cgroup are never affected."""
        if not (self._is_linux() and self._is_root() and self._lsm_has_bpf()):
            return {"enforced": False,
                    "note": "eBPF-LSM not active here (needs Kali booted with lsm=bpf, root, "
                            "bcc). Run: sudo python3 kali-out/aegis_lsm.py  then re-run verify"}
        if not os.path.isdir(CGROUP_DIR):
            return {"enforced": False,
                    "note": "sandbox cgroup not present — the loader isn't running. "
                            "Run `kali-ebpf apply` (or kali-up) first."}
        evil = "/tmp/aegis_notallowed"
        shutil.copy("/bin/echo", evil)
        os.chmod(evil, 0o755)
        allowed_ok, _ = self._run_in_cgroup(["/bin/echo", "ok"])
        _, blocked_denied = self._run_in_cgroup([evil, "hi"])
        try:
            os.remove(evil)
        except OSError:
            pass
        return {"enforced": True,
                "allowlisted_echo": "ok" if allowed_ok else "FAILED",
                "nonallowlisted_bin": "blocked" if blocked_denied else "ALLOWED(!)",
                "pass": allowed_ok and blocked_denied}
