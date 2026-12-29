"""Tool-call policy checks: Rule of Two, TOCTOU re-validation, argument policy.

- RuleOfTwo (Meta): of {untrusted input, private data, external/irreversible action},
  allow at most TWO in one flow; the third requires human approval. This is the
  code-enforced form of the lethal-trifecta gate.
- TOCTOU (ParseGap, arXiv 2611.29546): re-validate the command the shell will ACTUALLY
  run (canonicalised) — not the string that was authorised — so evasions like c''url or
  ${IFS} can't slip a banned binary past an allowlist.
- ArgumentPolicy: declarative per-tool argument constraints (CEL/Strathon style).
"""
import posixpath
import re
from urllib.parse import urlsplit


# ---- one definition of "which host" and "which file" for every layer ----
def host_of(url) -> str:
    """The host a client would really connect to, or "" if the URL is ambiguous.
    `http://good.com:80@evil.com` connects to evil.com, so user-info is refused outright."""
    text = str(url).strip()
    if not text or "\\" in text or re.search(r"[\x00-\x20\x7f]", text):
        return ""
    try:
        parts = urlsplit(text if "://" in text else "//" + text)
        if "@" in parts.netloc:
            return ""
        return (parts.hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def normal_path(path, workspace="") -> str:
    """Collapse `./`, `../`, `\\`, letter case and trailing dots/spaces (Windows ignores those)."""
    text = posixpath.join(workspace, str(path).replace("\\", "/"))
    return "/".join(seg if seg in (".", "..") else seg.rstrip(" .")
                    for seg in posixpath.normpath(text).split("/")).lower()


def is_protected(path, protected, workspace="") -> bool:
    """An entry is a file name/path, or a whole directory when it ends in "/"."""
    p = "/" + normal_path(path, workspace).lstrip("/")
    for entry in protected:
        e = "/" + normal_path(entry).lstrip("/")
        if p.endswith(e) or (str(entry).endswith("/") and e + "/" in p + "/"):
            return True
    return False


_DOWNLOAD_TO_SHELL = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ba|z|da|k)?sh\b")


def risky_code(path, content) -> str:
    """Reason if a written file pipes a download into a shell. Docs may quote such a command.
    One narrow pattern, not a malware scanner."""
    if normal_path(path).endswith((".md", ".rst", ".txt")):
        return ""
    return "file content pipes a download into a shell" if _DOWNLOAD_TO_SHELL.search(str(content)) else ""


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

    def observe_shell(self, cmd):
        """Call after a shell command is ALLOWED: its output reaches the agent just like a
        read_file result, so it can bring in both private and untrusted data."""
        if shell_may_read_private(cmd):
            self.untrusted = self.private = True

    def gate(self, meta):
        if (meta.get("external") or meta.get("destructive")) and self.untrusted and self.private:
            return "block", ("Rule of Two: untrusted input + private data + external action "
                             "in one flow — requires human approval")
        return "allow", ""


_PLAIN_PATH = re.compile(r"[\w./+-]+")
_GIT_NO_CONTENT = {"status", "branch", "add", "fetch", "pull"}
_NPM_ROUTINE = {"test", "ci", "install", "run"}


def shell_may_read_private(cmd: str) -> bool:
    """Could this command show the agent a secret file? Only commands known not to are
    cleared; everything else (globs, recursion, inline code, unparseable) counts as yes.
    Limit: test/build runners are cleared, although project code they run could read files."""
    import shell_ast
    info = shell_ast._analyze_raw(cmd)
    if not info["ok"] or "<" in cmd or any("xargs" in argv for argv in info["raw_argvs"]):
        return True

    def cleared(argv):
        prog, args = shell_ast._basename(argv[0]), argv[1:]
        first = args[0] if args else ""
        if prog in ("echo", "ls", "pytest"):
            return True
        if prog == "make":
            return not any(a.startswith("-") for a in args)
        if prog == "npm":
            return first in _NPM_ROUTINE
        if prog == "git":
            return first in _GIT_NO_CONTENT
        if prog in ("python", "python3"):
            return args[:2] == ["-m", "pytest"]
        if prog == "find":
            return not any(a.startswith(("-exec", "-ok")) for a in args)
        if prog in ("cat", "head", "tail", "wc", "grep"):
            flags = [a for a in args if a.startswith("-")]
            if prog == "grep" and any(f not in ("-n", "-i") for f in flags):
                return False
            paths = [a for a in args if not a.startswith("-")]
            return all(_PLAIN_PATH.fullmatch(p) and ".env" not in p.lower() for p in paths)
        return False

    return not all(cleared(argv) for argv in info["argvs"] if argv)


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
