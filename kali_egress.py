"""Phase 1 — REAL default-deny egress enforcement on Kali/Linux.

This is the backend that turns AEGIS's F1 egress decision into a physically enforced
kernel control. On a Linux host with root + nftables it installs a default-deny OUTPUT
policy that permits only loopback, established flows, DNS, and the allowlisted
destinations — so a compromised agent CANNOT reach a non-allowlisted host even if it
bypasses the Python guard. On non-Linux (the Windows dev box) every method degrades
gracefully: it reports what WOULD be enforced and never pretends it did.

    backend = KaliEgressBackend(allow_domains={"github.com", "pypi.org"})
    backend.apply()                       # load the nft ruleset (root)
    backend.verify("github.com", "1.1.1.1")  # PROVE: allowed reachable, blocked dropped
    backend.teardown()                    # remove the table

Wire it into CodingGuard(backend=backend) so the guard's F1 decision and the kernel
policy are driven by the SAME allowlist (decision ↔ enforcement agree).
"""
import os
import platform
import shutil
import socket
import subprocess


class KaliEgressBackend:
    TABLE = "aegis"

    def __init__(self, allow_domains, allow_ips=None, proxy_port=8443):
        self.allow_domains = {d.lower() for d in allow_domains}
        self.allow_ips = set(allow_ips or [])
        self.proxy_port = proxy_port

    # ---------- environment detection ----------
    @staticmethod
    def _is_linux():
        return platform.system() == "Linux"

    @staticmethod
    def _is_root():
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False  # Windows

    @staticmethod
    def _have(exe):
        return shutil.which(exe) is not None

    def status(self):
        return {
            "platform": platform.system(),
            "linux": self._is_linux(),
            "root": self._is_root(),
            "nft": self._have("nft"),
            "mitmdump": self._have("mitmdump"),
            "can_enforce": self._is_linux() and self._is_root() and self._have("nft"),
            "enforced_now": self.is_enforced(),
        }

    # ---------- policy compilation ----------
    def _resolve(self):
        """Resolve allowlisted domains to IPv4 and IPv6 sets (kept separate: nftables
        needs `ip daddr` for v4 and `ip6 daddr` for v6 — mixing them rejects the ruleset)."""
        v4, v6 = set(), set()
        for ip in self.allow_ips:
            (v6 if ":" in ip else v4).add(ip)
        for d in self.allow_domains:
            try:
                for res in socket.getaddrinfo(d, 443, proto=socket.IPPROTO_TCP):
                    ip = res[4][0]
                    (v6 if ":" in ip else v4).add(ip)
            except OSError:
                pass
        return v4, v6

    def ruleset(self, resolved):
        v4, v6 = resolved
        lines = [f"        ip daddr {ip} tcp dport 443 accept" for ip in sorted(v4)]
        lines += [f"        ip6 daddr {ip} tcp dport 443 accept" for ip in sorted(v6)]
        allow = "\n".join(lines) or \
            "        # (no destinations resolved — all egress except DNS is dropped)"
        return (
            f"table inet {self.TABLE} {{\n"
            f"    chain output {{\n"
            f"        type filter hook output priority 0; policy drop;\n"
            f"        oifname \"lo\" accept\n"
            f"        ct state established,related accept\n"
            f"        udp dport 53 accept\n"
            f"        tcp dport 53 accept\n"
            f"{allow}\n"
            f"    }}\n"
            f"}}\n"
        )

    # ---------- enforcement ----------
    def apply(self):
        """Install the default-deny egress policy. Returns a report dict."""
        if not self._is_linux():
            return {"enforced": False, "reason": f"{platform.system()} is not Linux — "
                    "ruleset generated but not applied; run on Kali",
                    "ruleset": self.ruleset(self._resolve())}
        if not self._is_root():
            return {"enforced": False, "reason": "needs root (sudo) to load nftables"}
        if not self._have("nft"):
            return {"enforced": False, "reason": "nftables not installed (apt install nftables)"}
        v4, v6 = self._resolve()
        rs = self.ruleset((v4, v6))
        subprocess.run(["nft", "delete", "table", "inet", self.TABLE],
                       capture_output=True)  # idempotent
        p = subprocess.run(["nft", "-f", "-"], input=rs, text=True, capture_output=True)
        if p.returncode != 0:
            return {"enforced": False, "reason": "nft load failed: " + p.stderr.strip()}
        allow_ips = sorted(v4) + sorted(v6)
        return {"enforced": True, "allow_ips": allow_ips, "rule_count": len(allow_ips)}

    def selftest(self, allowed_host, blocked_host, port=443):
        """SAFE one-shot proof: apply -> verify -> teardown atomically, so the laptop's
        egress is only restricted for the few seconds of the probe (and always restored,
        even on error). Returns the verify report plus teardown status."""
        rep = self.apply()
        if not rep.get("enforced"):
            return {**rep, "selftest": True}
        try:
            res = self.verify(allowed_host, blocked_host, port)
        finally:
            self.teardown()
        res["torn_down"] = True
        res["allow_ips"] = rep.get("allow_ips")
        return res

    def teardown(self):
        if not (self._is_linux() and self._is_root() and self._have("nft")):
            return False
        subprocess.run(["nft", "delete", "table", "inet", self.TABLE], capture_output=True)
        return True

    def is_enforced(self):
        if not (self._is_linux() and self._have("nft")):
            return False
        p = subprocess.run(["nft", "list", "table", "inet", self.TABLE],
                           capture_output=True, text=True)
        return p.returncode == 0 and "policy drop" in p.stdout

    # ---------- the control AEGIS F1 consults (decision == kernel policy) ----------
    def check_destination(self, host_or_url):
        host = host_or_url.split("://")[-1].split("/")[0].split(":")[0].lower()
        return any(host == d or host.endswith("." + d) for d in self.allow_domains)

    # ---------- proof ----------
    @staticmethod
    def _probe(host, port=443, timeout=4):
        try:
            s = socket.create_connection((host, port), timeout=timeout)
            s.close()
            return "reachable"
        except Exception:
            return "blocked"

    def verify(self, allowed_host, blocked_host, port=443):
        """Actually attempt egress to an allowed and a blocked host and report whether
        the KERNEL enforced it. This is the physical proof, not a simulation."""
        if not self.is_enforced():
            return {"enforced": False,
                    "note": "egress policy is NOT loaded on this host — cannot prove "
                            "kernel enforcement here. Run apply() on Kali as root first.",
                    "allowed_host": allowed_host, "blocked_host": blocked_host}
        allowed_res = self._probe(allowed_host, port)
        blocked_res = self._probe(blocked_host, port)
        return {
            "enforced": True,
            "allowed_host": allowed_host, "allowed_result": allowed_res,
            "blocked_host": blocked_host, "blocked_result": blocked_res,
            "pass": allowed_res == "reachable" and blocked_res == "blocked",
        }
