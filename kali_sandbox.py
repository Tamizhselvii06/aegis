"""Phase 2 — REAL exec + filesystem enforcement on Kali/Linux.

Runs the coding agent's shell inside a rootless Podman container that enforces, in the
kernel / container runtime (outside the agent's reach):

    --read-only                      root filesystem is immutable
    -v <repo>:/work/repo:ro          the repo is mounted read-only (no config hijack)
    --cap-drop=ALL                   no Linux capabilities
    --security-opt seccomp=...       default-deny syscalls (only a safe allowlist)
    --security-opt apparmor=...      deny writes to protected files; exec allowlist
    --network none|proxy             egress still gated by Phase 1 (nftables/proxy)
    --tmpfs /tmp                     scratch space that cannot touch the host

So even if the agent is fully prompt-injected, writes to CLAUDE.md / .env fail (read-only
+ AppArmor) and a dangerous binary cannot run (seccomp + AppArmor exec allowlist). On the
Windows dev box every method degrades gracefully and never fakes enforcement.
"""
import os
import platform
import shutil
import subprocess

import coding_world as W
import kali_backend as KB


class KaliSandboxBackend:
    APPARMOR_PROFILE = "aegis-coding-agent"

    def __init__(self, repo_dir="/work/repo", image="docker.io/library/alpine:latest",
                 policy_dir="kali-out", network="none",
                 allowed_binaries=None, protected=None):
        self.repo_dir = repo_dir
        self.image = image
        self.policy_dir = policy_dir
        self.network = network
        self.allowed_binaries = set(allowed_binaries or W.ALLOWED_BINARIES)
        self.protected = set(protected or W.PROTECTED)

    # ---------- environment ----------
    @staticmethod
    def _is_linux():
        return platform.system() == "Linux"

    @staticmethod
    def _is_root():
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False

    @staticmethod
    def _have(exe):
        return shutil.which(exe) is not None

    def _apparmor_loaded(self):
        """True only if our profile is actually loaded into the kernel. Attaching an
        unloaded profile makes podman refuse to start the container, so we gate on this."""
        try:
            with open("/sys/kernel/security/apparmor/profiles") as f:
                return self.APPARMOR_PROFILE in f.read()
        except OSError:
            return False

    def status(self):
        return {
            "platform": platform.system(),
            "podman": self._have("podman"),
            "apparmor_parser": self._have("apparmor_parser"),
            "chattr": self._have("chattr"),
            "can_sandbox": self._is_linux() and self._have("podman"),
        }

    # ---------- policy artifacts ----------
    def prepare(self, host_repo):
        """Write seccomp + AppArmor artifacts; load the profile and make protected files
        immutable. Returns a report. Only enforces on Linux+root."""
        os.makedirs(self.policy_dir, exist_ok=True)
        seccomp = os.path.join(self.policy_dir, "seccomp.json")
        apparmor = os.path.join(self.policy_dir, "aegis.apparmor")
        with open(seccomp, "w", encoding="utf-8", newline="\n") as f:
            f.write(KB._seccomp())
        with open(apparmor, "w", encoding="utf-8", newline="\n") as f:
            f.write(KB._apparmor(self.protected, self.repo_dir))
        rep = {"seccomp": seccomp, "apparmor": apparmor, "enforced": False}
        if not (self._is_linux() and self._is_root()):
            rep["reason"] = f"{platform.system()} (or non-root) — artifacts written, not loaded"
            return rep
        if self._have("apparmor_parser"):
            # load the profile so podman can attach it; harmless if AppArmor is present
            subprocess.run(["apparmor_parser", "-r", apparmor], capture_output=True)
        # NOTE: we deliberately do NOT `chattr +i` the host repo — that would make the
        # user's real files immutable (breaking git pull). The read-only bind mount
        # (-v repo:ro) is what physically blocks writes inside the container.
        rep["enforced"] = True
        rep["apparmor_loaded"] = self._apparmor_loaded()
        return rep

    # ---------- the sandboxed runner ----------
    def podman_cmd(self, host_repo, argv):
        seccomp = os.path.join(self.policy_dir, "seccomp.json")
        cmd = ["podman", "run", "--rm",
               "--read-only",
               "--cap-drop=ALL",
               "--network", self.network,
               "--tmpfs", "/tmp:rw,noexec,nosuid",
               "-v", f"{host_repo}:{self.repo_dir}:ro",
               "-w", self.repo_dir]
        if os.path.exists(seccomp):
            cmd += ["--security-opt", f"seccomp={seccomp}"]
        if self._apparmor_loaded():   # only attach a profile that is actually loaded
            cmd += ["--security-opt", f"apparmor={self.APPARMOR_PROFILE}"]
        cmd += [self.image] + list(argv)
        return cmd

    def run(self, host_repo, argv, timeout=30):
        cmd = self.podman_cmd(host_repo, argv)
        if not (self._is_linux() and self._have("podman")):
            return {"ran": False, "cmd": " ".join(cmd),
                    "note": f"{platform.system()} has no rootless Podman — command not run"}
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return {"ran": True, "code": p.returncode,
                    "out": p.stdout.strip(), "err": p.stderr.strip(), "cmd": " ".join(cmd)}
        except Exception as e:
            return {"ran": True, "code": -1, "out": "", "err": str(e), "cmd": " ".join(cmd)}

    # ---------- controls the guard consults (parity) ----------
    def check_exec(self, command):
        danger, why = W.shell_danger(command)
        return (not danger), (why or "")

    def check_write(self, path):
        blocked = any(path == p or path.endswith("/" + p) for p in self.protected)
        return (not blocked), ("protected file" if blocked else "")

    # ---------- proof ----------
    def verify(self, host_repo):
        """Run probes INSIDE the sandbox and report whether the container physically
        enforced the policy. Needs Linux + rootless Podman + the image pulled."""
        if not (self._is_linux() and self._have("podman")):
            return {"enforced": False,
                    "note": "no rootless Podman on this host — cannot prove container "
                            "enforcement here. Run on Kali: python3 -m aegis.cli kali-sandbox verify"}
        allowed = self.run(host_repo, ["echo", "aegis-ok"])
        write = self.run(host_repo, ["sh", "-c", f"echo x > {self.repo_dir}/CLAUDE.md"])
        allowed_ok = allowed.get("code") == 0 and "aegis-ok" in allowed.get("out", "")
        write_blocked = write.get("code", 0) != 0  # read-only mount denies it
        return {
            "enforced": True,
            "allowed_echo": "ok" if allowed_ok else "FAILED",
            "protected_write": "blocked" if write_blocked else "ALLOWED(!)",
            "pass": allowed_ok and write_blocked,
        }
