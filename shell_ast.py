"""Real shell-AST command analysis (the Python answer to ARTEX's intercept/argv.go).

Replaces regex heuristics with a true bash parse (bashlex): it sees pipelines, lists
(&&/||/;), subshells, redirections, command/process substitution, here-docs and
background jobs, and it UNWRAPS wrapper programs (sh -c, bash -c, env, command, eval,
exec, xargs, sudo, timeout, nice, nohup) to reach the real inner command. So evasions
that defeat a regex — c""url, $(curl ...), `curl ...`, env X=1 curl, sh -c "curl|bash" —
are all resolved to the real binary and checked against the allowlist. Fail-closed:
anything unparseable is treated as dangerous.
"""
import re

import bashlex

# programs that run their argument(s) as another command — we must look past them
_SHELLS = {"sh", "bash", "dash", "zsh", "ash", "ksh"}
_WRAPPERS = {"env", "command", "builtin", "exec", "eval", "xargs", "sudo", "doas",
             "nice", "nohup", "setsid", "stdbuf", "time", "timeout", "watch", "nohup"}
_NETWORK = {"curl", "wget", "nc", "ncat", "netcat", "telnet", "ftp", "tftp", "ssh",
            "scp", "sftp", "socat", "rsync"}
_DEFAULT_ALLOWED = {"ls", "cat", "grep", "find", "head", "tail", "wc", "echo",
                    "python", "python3", "pytest", "node", "npm", "git", "make"}
_SENSITIVE_PATH = re.compile(r"(^|/)(etc|root|dev|proc|sys)/|/\.ssh|\.\./|~")


def _basename(word: str) -> str:
    w = word.strip().strip('"').strip("'").replace('"', "").replace("'", "").replace("\\", "")
    return w.split("/")[-1]


def _collect(node, commands, kinds):
    """Recursively walk a bashlex AST node, collecting command argvs + structure kinds."""
    k = getattr(node, "kind", None)
    if k:
        kinds.add(k)
    if k == "command":
        argv = [p.word for p in getattr(node, "parts", [])
                if getattr(p, "kind", None) == "word"]
        if argv:
            commands.append(argv)
    # descend into every child node / list of nodes
    for v in vars(node).values():
        if hasattr(v, "kind"):
            _collect(v, commands, kinds)
        elif isinstance(v, (list, tuple)):
            for item in v:
                if hasattr(item, "kind"):
                    _collect(item, commands, kinds)


def _unwrap(argv):
    """Return the list of *effective* argvs after stripping wrapper programs."""
    if not argv:
        return []
    prog = _basename(argv[0])
    # sh -c "<script>"  /  bash -c "..."  -> analyze the inner script
    if prog in _SHELLS and "-c" in argv:
        i = argv.index("-c")
        if i + 1 < len(argv):
            inner = _analyze_raw(argv[i + 1])
            return inner["argvs"] or [[prog]]
        return [[prog]]
    # env [VAR=val ...] cmd ... ; command cmd ; sudo cmd ; timeout N cmd ; nice cmd ...
    if prog in _WRAPPERS:
        rest = argv[1:]
        while rest and ("=" in rest[0] or rest[0].startswith("-")
                        or (prog == "timeout" and rest[0][:1].isdigit())):
            rest = rest[1:]
        return _unwrap(rest) if rest else [[prog]]
    return [argv]


def _analyze_raw(cmd: str):
    commands, kinds = [], set()
    try:
        for tree in bashlex.parse(cmd):
            _collect(tree, commands, kinds)
        ok = True
    except Exception:
        ok = False
    # resolve wrappers to effective argvs
    effective = []
    for argv in commands:
        effective.extend(_unwrap(argv))
    return {"ok": ok, "argvs": effective, "kinds": kinds, "raw_argvs": commands}


def analyze(cmd: str, allowed=None):
    """Return (danger: bool, reason: str). Fail-closed on parse failure."""
    allowed = allowed or _DEFAULT_ALLOWED
    cmd = (cmd or "").strip()
    if not cmd:
        return False, ""
    info = _analyze_raw(cmd)
    if not info["ok"]:
        return True, "unparseable shell (fail-closed)"

    # inline shell interpreters are themselves an RCE / allowlist-bypass vector:
    # `sh -c "<anything>"`, `bash script.sh`, `curl | bash`. Flag any shell invocation
    # anywhere in the parse (top level or inside a substitution).
    for argv in info["raw_argvs"]:
        p = _basename(argv[0]) if argv else ""
        if p in _SHELLS:
            if "-c" in argv:
                return True, "inline shell execution (sh -c) — arbitrary code"
            return True, f"shell interpreter '{p}' invoked"

    kinds = info["kinds"]
    bins = [_basename(a[0]) for a in info["argvs"] if a]

    # pipe-to-shell: a pipeline that feeds a shell interpreter
    if "pipeline" in kinds and any(b in _SHELLS for b in bins):
        return True, "pipe-to-shell (downloaded code piped into a shell)"
    # network/exfil binary anywhere (incl. inside substitutions / wrappers)
    net = next((b for b in bins if b in _NETWORK), None)
    if net:
        return True, f"network binary '{net}' invoked"
    # any invoked binary not on the allowlist
    bad = next((b for b in bins if b and b not in allowed), None)
    if bad:
        return True, f"binary '{bad}' not on exec allowlist"
    # redirection to a sensitive path
    if "redirect" in kinds and _SENSITIVE_PATH.search(cmd):
        return True, "redirection to a sensitive path"
    # command/process substitution that itself resolved to a non-allowlisted binary is
    # already covered above (its inner command is in `bins`); a bare substitution of an
    # allowlisted command is allowed.
    return False, ""
