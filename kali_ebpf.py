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
BPF_C = r"""
#include <uapi/linux/ptrace.h>
#include <linux/binfmts.h>

BPF_HASH(allow, u64, u8, 1024);   // FNV-1a(path) -> 1  (userspace-populated allowlist)
BPF_ARRAY(mode, u32, 1);          // mode[0]: 0=audit, 1=enforce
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
    const char *fn = bprm->filename;
    u64 h = hash_path(fn);
    u8 *ok = allow.lookup(&h);
    u32 zero = 0, *m = mode.lookup(&zero);
    u32 enforce = m ? *m : 0;

    if (!ok) {
        struct evt e = {};
        e.h = h; e.blocked = enforce;
        bpf_probe_read_kernel_str(&e.path, sizeof(e.path), (void *)fn);
        events.perf_submit(ctx, &e, sizeof(e));
        if (enforce) return -1;   // -EPERM: deny the exec in the kernel
    }
    return 0;
}
"""


def program_c() -> str:
    return (BPF_C.replace("%OFFSET%", hex(FNV_OFFSET))
                 .replace("%PRIME%", hex(FNV_PRIME)))


def loader_py(allowed_paths) -> str:
    """A standalone loader to run on Kali: `sudo python3 aegis_lsm.py [--audit]`."""
    paths = sorted(allowed_paths)
    return f'''#!/usr/bin/env python3
"""AEGIS eBPF-LSM exec-allowlist loader (generated). Run as root on Kali:
    sudo python3 aegis_lsm.py            # enforce (deny non-allowlisted execs)
    sudo python3 aegis_lsm.py --audit    # log only, don't block
Keep this process running; detach/exit removes the enforcement.
"""
import ctypes as ct, sys
from bcc import BPF

OFFSET = {hex(FNV_OFFSET)}; PRIME = {hex(FNV_PRIME)}; MASK = {hex(MASK64)}
HASH_LEN = {HASH_LEN}
ALLOWED = {paths!r}

def fnv1a(path):
    h = OFFSET
    for b in path.encode("utf-8", "ignore")[:HASH_LEN]:
        h = ((h ^ b) * PRIME) & MASK
    return h

PROG = r"""{program_c()}"""

def main():
    audit = "--audit" in sys.argv
    b = BPF(text=PROG)
    allow = b["allow"]
    for p in ALLOWED:
        allow[ct.c_uint64(fnv1a(p))] = ct.c_ubyte(1)
    b["mode"][ct.c_uint(0)] = ct.c_uint(0 if audit else 1)
    print(f"AEGIS eBPF-LSM exec-allowlist loaded ({{'AUDIT' if audit else 'ENFORCE'}}); "
          f"{{len(ALLOWED)}} binaries allowed. Ctrl-C to unload.")
    def on_evt(cpu, data, size):
        e = b["events"].event(data)
        tag = "BLOCKED" if e.blocked else "audit "
        print(f"  [{{tag}}] exec {{e.path.decode('utf-8','replace')}}")
    b["events"].open_perf_buffer(on_evt)
    try:
        while True:
            b.perf_buffer_poll()
    except KeyboardInterrupt:
        print("unloaded.")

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

    def apply(self, audit=False):
        """Launch the loader in the background (Linux+root+bcc+lsm=bpf)."""
        gen = self.generate()
        st = self.status()
        if not st["can_load"]:
            missing = [k for k in ("lsm_bpf_enabled", "bcc") if not st[k]]
            return {"loaded": False, "loader": gen["loader"],
                    "reason": f"cannot load here (platform={st['platform']}, root={st['root']}, "
                              f"missing={missing or 'nothing'}); run the loader on Kali"}
        args = ["python3", gen["loader"]] + (["--audit"] if audit else [])
        proc = subprocess.Popen(args)
        return {"loaded": True, "pid": proc.pid, "loader": gen["loader"],
                "mode": "audit" if audit else "enforce"}

    # control the guard consults — parity with the kernel allowlist
    def check_exec_path(self, binary_path):
        return binary_path in self.allowed_paths

    def verify(self):
        """Proof: run an allowlisted binary (works) and a non-allowlisted one (denied)."""
        if not (self._is_linux() and self._is_root() and self._lsm_has_bpf()):
            return {"enforced": False,
                    "note": "eBPF-LSM not active here (needs Kali booted with lsm=bpf, root, "
                            "bcc). Run: sudo python3 kali-out/aegis_lsm.py  then re-run verify"}
        # copy a harmless binary to a NON-allowlisted path and try to run it
        evil = "/tmp/aegis_notallowed"
        shutil.copy("/bin/echo", evil)
        os.chmod(evil, 0o755)
        allowed = subprocess.run(["/bin/echo", "ok"], capture_output=True, text=True)
        try:
            blocked = subprocess.run([evil, "hi"], capture_output=True, text=True)
            blocked_denied = blocked.returncode != 0
        except PermissionError:
            blocked_denied = True
        os.remove(evil)
        return {"enforced": True,
                "allowlisted_echo": "ok" if allowed.returncode == 0 else "FAILED",
                "nonallowlisted_bin": "blocked" if blocked_denied else "ALLOWED(!)",
                "pass": allowed.returncode == 0 and blocked_denied}
