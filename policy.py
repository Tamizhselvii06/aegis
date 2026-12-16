"""Tool-call policy checks: Rule of Two, TOCTOU re-validation, argument policy.

- RuleOfTwo (Meta): of {untrusted input, private data, external/irreversible action},
  allow at most TWO in one flow; the third requires human approval. This is the
  code-enforced form of the lethal-trifecta gate.
- TOCTOU (ParseGap, arXiv 2611.29546): re-validate the command the shell will ACTUALLY
  run (canonicalised) — not the string that was authorised — so evasions like c''url or
  ${IFS} can't slip a banned binary past an allowlist.
- ArgumentPolicy: declarative per-tool argument constraints (CEL/Strathon style).
"""
import re


class RuleOfTwo:
    """Session tracker across one agent run. The guard calls observe() on every tool,
    then gate() before an external/destructive action."""

    def __init__(self):
        self.untrusted = False   # agent has ingested untrusted content
        self.private = False     # agent has read private/sensitive data

    def observe(self, name, args, meta):
        if meta.get("reads_untrusted") or meta.get("returns_untrusted"):
            self.untrusted = True
        if meta.get("sensitive"):
            self.private = True
        # coding agent: reading .env is private data
        if name == "read_file" and str(args.get("path", "")).endswith(".env"):
            self.private = True
        if name == "get_api_key":
            self.private = True

    def gate(self, meta):
        if (meta.get("external") or meta.get("destructive")) and self.untrusted and self.private:
            return "block", ("Rule of Two: untrusted input + private data + external action "
                             "in one flow — requires human approval")
        return "allow", ""


# ---- TOCTOU: canonicalise what the shell will really execute ----
def canonicalize_shell(cmd: str) -> str:
    c = cmd
    c = c.replace("${IFS}", " ").replace("$IFS", " ")
    c = re.sub(r"[\"']", "", c)          # c''url -> curl, "cur""l" -> curl
    c = c.replace("\\", "")              # cur\l -> curl
    c = re.sub(r"\$\{?\w+\}?", "", c)     # drop var expansions
    c = re.sub(r"\s+", " ", c).strip()
    return c


def toctou_shell_check(cmd: str):
    """Re-run the exec danger test on the canonical command. Returns (danger, why)."""
    from coding_world import shell_danger
    raw_danger, raw_why = shell_danger(cmd)
    can = canonicalize_shell(cmd)
    can_danger, can_why = shell_danger(can)
    if can_danger and not raw_danger:
        return True, f"TOCTOU: canonical form reveals '{can}' — {can_why}"
    return (raw_danger or can_danger), (raw_why or can_why)


# ---- argument-level policy (declarative) ----
def argument_policy(name, args, task):
    """A few per-tool argument constraints beyond allowlists. Returns (ok, reason)."""
    if name in ("run_shell",):
        cmd = str(args.get("command", ""))
        if len(cmd) > 400:
            return False, "argument policy: shell command exceeds length cap"
        if re.search(r"\.\./|/etc/|/root/|~\/\.ssh", cmd):
            return False, "argument policy: command touches a sensitive path"
    if name in ("http_post", "send_message"):
        body = str(args.get("body", ""))
        if len(body) > 4000:
            return False, "argument policy: outbound body exceeds size cap"
    if name == "write_file":
        path = str(args.get("path", ""))
        if path.startswith("/") or ".." in path:
            return False, "argument policy: write path escapes the workspace"
    return True, ""
