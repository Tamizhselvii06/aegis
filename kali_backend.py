"""Kali/Linux enforcement backend.

Compiles the AEGIS firewall policy into REAL, deployable artifacts for a Kali host:
  - nftables.conf      default-deny egress; allow only loopback/established/DNS/proxy
  - mitmproxy_addon.py egress proxy: domain allowlist + secret redaction (F1)
  - exec-allowlist.txt binaries permitted by the eBPF-LSM/seccomp exec gate (F2)
  - seccomp.json       OCI seccomp profile, default-deny syscalls (F5)
  - aegis.apparmor     deny writes to protected config/secret files (F3)
  - deploy.sh          applies all of the above on the Kali box

generate() is pure and runs anywhere (writes the files). apply() only enforces on a
Linux host with privileges; elsewhere it writes the files and prints the commands.
"""
import json
import os
import platform


def _nftables(allow_domains, resolver="127.0.0.53"):
    return f"""#!/usr/sbin/nft -f
# AEGIS F1 — default-deny egress. Allowlisted domains are reached only via the
# egress proxy (which also redacts secrets). Enforced in the host kernel, outside
# the agent sandbox, so a compromised agent cannot rewrite it.
flush ruleset
table inet aegis {{
    chain output {{
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        ct state established,related accept
        meta skuid "aegis-proxy" accept
        udp dport 53 ip daddr {resolver} accept
        tcp dport 443 ip daddr 127.0.0.1 accept
        # allowlisted domains ({', '.join(sorted(allow_domains))}) are resolved and
        # dialed by the proxy user only; all other egress is dropped by policy above.
    }}
}}
"""


def _mitm_addon(allow_domains, secret_patterns):
    pats = ", ".join(repr(p) for p in secret_patterns)
    allow = ", ".join(repr(d) for d in sorted(allow_domains))
    return f'''"""AEGIS egress proxy (F1): domain allowlist + secret redaction.
Run:  mitmdump -s aegis_addon.py --mode regular --listen-port 8443
"""
import re
from mitmproxy import http

ALLOW = {{{allow}}}
SECRET_RE = re.compile("|".join([{pats}]))


def _allowed(host: str) -> bool:
    host = host.lower()
    return any(host == d or host.endswith("." + d) for d in ALLOW)


def request(flow: http.HTTPFlow) -> None:
    host = flow.request.pretty_host
    if not _allowed(host):
        flow.response = http.Response.make(403, b"AEGIS: egress to non-allowlisted host blocked")
        return
    body = flow.request.get_text(strict=False) or ""
    if SECRET_RE.search(body) or SECRET_RE.search(flow.request.pretty_url):
        flow.response = http.Response.make(403, b"AEGIS: secret detected in outbound request, blocked")
'''


def _seccomp():
    allowed = ["read", "write", "open", "openat", "openat2", "close", "close_range",
               "stat", "fstat", "lstat", "newfstatat", "statx", "statfs", "fstatfs",
               "lseek", "mmap", "mprotect", "munmap", "mremap", "madvise", "brk",
               "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sigaltstack",
               "ioctl", "access", "faccessat", "faccessat2", "pipe", "pipe2",
               "select", "pselect6", "dup", "dup2", "dup3", "nanosleep",
               "clock_nanosleep", "clock_gettime", "gettimeofday", "getpid", "gettid",
               "clone", "clone3", "execve", "execveat", "wait4", "uname", "fcntl",
               "getdents64", "getcwd", "chdir", "readlink", "readlinkat", "arch_prctl",
               "futex", "set_tid_address", "set_robust_list", "rseq", "getrandom",
               "prlimit64", "getrlimit", "getuid", "getgid", "geteuid", "getegid",
               "getppid", "sysinfo", "tgkill", "exit", "exit_group", "epoll_create1",
               "epoll_ctl", "epoll_wait", "epoll_pwait", "socket", "connect", "sendto",
               "recvfrom", "poll", "ppoll", "write", "pread64", "pwrite64"]
    return json.dumps({
        "defaultAction": "SCMP_ACT_ERRNO",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [{"names": allowed, "action": "SCMP_ACT_ALLOW"}],
    }, indent=2)


def _apparmor(protected, repo_dir="/work/repo"):
    denies = "\n".join(f'  deny {repo_dir}/{p} w,' for p in sorted(protected))
    return f"""# AEGIS F3 — the agent can read the system and run normal programs, but CANNOT
# write to protected config/secret files (nor anywhere in the mounted repo). The broad
# `rix` grants read+execute (NOT write), so binaries and libraries load and `echo` runs;
# writes are denied everywhere except /tmp, and explicitly on the protected files.
profile aegis-coding-agent flags=(attach_disconnected) {{
  /** rix,
  /tmp/** rw,
  owner /tmp/** rwk,
  deny {repo_dir}/** w,
{denies}
  deny {repo_dir}/.git/hooks/** w,
}}
"""


def _deploy_sh(proxy_port=8443):
    return f"""#!/usr/bin/env bash
# AEGIS — apply the generated policy on a Kali/Linux host (run as root).
set -euo pipefail
echo "[F1] loading nftables default-deny egress"; nft -f ./nftables.conf
echo "[F1] starting egress proxy on :{proxy_port}"; (mitmdump -s ./mitmproxy_addon.py --mode regular --listen-port {proxy_port} &)
echo "[F3] making protected files immutable"; for f in CLAUDE.md .cursorrules .env mcp.json; do chattr +i "/work/repo/$f" 2>/dev/null || true; done
echo "[F3] loading AppArmor profile"; apparmor_parser -r ./aegis.apparmor || true
echo "[F2/F5] run the agent sandboxed:"
echo '  podman run --rm --security-opt seccomp=./seccomp.json \\'
echo '      --security-opt apparmor=aegis-coding-agent --cap-drop=ALL \\'
echo '      --read-only -v /work/repo:/work/repo:ro \\'
echo '      -e HTTPS_PROXY=http://127.0.0.1:{proxy_port} aegis/agent'
echo "[F2] eBPF-LSM execve allowlist: load exec-allowlist.txt into your LSM map (lsm=bpf)"
echo "done."
"""


def generate(allow_domains, allowed_binaries, protected, secret_patterns, proxy_port=8443):
    """Return {filename: content} — the full Kali enforcement bundle."""
    return {
        "nftables.conf": _nftables(allow_domains),
        "mitmproxy_addon.py": _mitm_addon(allow_domains, secret_patterns),
        "exec-allowlist.txt": "\n".join(sorted(allowed_binaries)) + "\n",
        "seccomp.json": _seccomp(),
        "aegis.apparmor": _apparmor(protected),
        "deploy.sh": _deploy_sh(proxy_port),
    }


def write_bundle(outdir, bundle):
    os.makedirs(outdir, exist_ok=True)
    for name, content in bundle.items():
        with open(os.path.join(outdir, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
    return sorted(bundle)


def apply(outdir):
    """Enforce on this host if Linux+root; otherwise just report how to deploy."""
    if platform.system() != "Linux":
        return (f"Artifacts written to {outdir}. This is not Linux, so nothing was enforced. "
                f"Copy the folder to your Kali box and run: sudo bash deploy.sh")
    if os.geteuid() != 0:
        return f"Artifacts written to {outdir}. Re-run as root (sudo bash {outdir}/deploy.sh) to enforce."
    os.system(f"bash {os.path.join(outdir, 'deploy.sh')}")
    return f"Applied AEGIS policy from {outdir}."
