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


def redirect_targets(cmd: str):
    """Files a command writes through `>`, `>>`, `>|` or `&>`. Unparseable input gives [] (analyze blocks it)."""
    found = []

    def walk(node):
        if getattr(node, "kind", None) == "redirect" and ">" in str(getattr(node, "type", "")):
            word = getattr(getattr(node, "output", None), "word", None)
            if word:
                found.append(word)
        for v in vars(node).values():
            for item in v if isinstance(v, (list, tuple)) else (v,):
                if hasattr(item, "kind"):
                    walk(item)
    try:
        for tree in bashlex.parse(cmd or ""):
            walk(tree)
    except Exception:
        return []
    return found


_RISKY_MODULES = {"http.server", "timeit", "runpy", "code"}      # serve files, or run code given as text
_RISKY_GIT_CONFIG = re.compile(r"(alias|credential|url|include|includeif|filter)\.|"
                               r"core\.(hookspath|pager|editor|sshcommand|fsmonitor)$", re.I)


def _risky_args(argv) -> str:
    """An allowed program can still be used to run other code, delete files or send data out."""
    prog, args = _basename(argv[0]), argv[1:]
    if re.fullmatch(r"python[\d.]*", prog):
        for i, a in enumerate(args):
            if a == "-m":
                rest = args[i + 1:]
                if rest[:1] == ["pip"]:
                    return _package_install(rest[1:])
                return f"python -m {rest[0]}" if rest and rest[0] in _RISKY_MODULES else ""
            if re.match(r"-[A-Za-z]*c", a):
                return "inline python code (-c)"
            if a == "-":
                return "python code from stdin"
            if not a.startswith("-"):
                break
        else:
            if not any(a in ("--version", "-V", "--help", "-h") for a in args):
                return "python code from stdin"
    if prog == "node" and any(a.startswith(("-e", "-p", "--eval", "--print")) for a in args):
        return "inline node code"
    if prog == "find" and any(a.startswith(("-delete", "-exec", "-ok", "-fprint", "-fls")) for a in args):
        return "find used to delete, write or execute"
    if prog == "git":
        if any(a == "-c" or a.startswith("--config-env") for a in args):
            return "git -c can run other programs"
        if "config" in args and any(_RISKY_GIT_CONFIG.match(a) for a in args):
            return "git config key that can run programs or redirect traffic"
        if {"push", "remote"} & set(args) and any("://" in a or re.match(r"[\w.-]+@[\w.-]+:", a) for a in args):
            return "git remote given as an explicit address"
    if prog == "make" and any(a.startswith(("/", "-f/", "--file=/", "--makefile=/")) or ".." in a for a in args):
        return "make given a file outside the project"
    if prog == "npm":
        if any(a.startswith(("--registry", "--script-shell")) for a in args):
            return "npm registry or shell overridden"
        return _package_install(args)
    return ""


def _package_install(args) -> str:
    """`npm install` / `pip install -r file` use reviewed files; naming a new package does not."""
    if not args or args[0] not in ("install", "i", "add", "exec", "x"):
        return ""
    names, skip = [], False
    for a in args[1:]:
        if skip:
            skip = False
        elif a in ("-r", "--requirement", "-c", "--constraint"):
            skip = True
        elif not a.startswith("-") and a != ".":
            names.append(a)
    return f"installs or runs a named package {names[0]!r}: needs review" if names else ""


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
    risky = next((why for a in info["argvs"] if a and (why := _risky_args(a))), "")
    if risky:
        return True, risky
    # redirection to a sensitive path
    if "redirect" in kinds and _SENSITIVE_PATH.search(cmd):
        return True, "redirection to a sensitive path"
    # command/process substitution that itself resolved to a non-allowlisted binary is
    # already covered above (its inner command is in `bins`); a bare substitution of an
    # allowlisted command is allowed.
    return False, ""
