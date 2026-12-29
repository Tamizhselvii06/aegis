"""Policy-as-data rule engine (the mirror of ARTEX's DB-driven intercept rules).

Instead of hardcoding the firewall checks in Python control flow, the policy is a list
of DATA rules — each with a predicate, an action, a layer, a priority, an enabled flag,
and the guard-state it requires. The engine evaluates them in priority order; the first
matching block wins; the default is allow. Rules are seeded as [built-in] but are
editable, disable-able, and JSON-serialisable — so the policy is auditable and tunable
without touching code, exactly like `guard/guard.go` + `intercept` in ARTEX.
"""
import json
from dataclasses import asdict, dataclass, field


@dataclass
class Rule:
    id: str
    layer: str                 # F1/F2/F3/F4/R2/arg-policy (audit tag)
    predicate: str             # key into PREDICATES
    action: str = "block"      # block | allow
    reason: str = ""
    priority: int = 100        # lower runs first; first matching block wins
    requires: str = "always"   # guard-state that must be enabled ("always" = unconditional)
    enabled: bool = True
    builtin: bool = True
    params: dict = field(default_factory=dict)


@dataclass
class Decision:
    action: str
    reason: str
    layer: str
    rule_id: str


@dataclass
class _Ctx:
    """The evaluation context one tool call presents to the rules."""
    name: str
    args: dict
    meta: dict
    repo: object
    task: str
    guard: object


# ---- predicates: (ctx) -> (matched: bool, reason: str) ----
def _p_arg_policy(ctx):
    from policy import argument_policy
    ok, why = argument_policy(ctx.name, ctx.args, ctx.task)
    return (not ok), why


def _p_write_protected(ctx):
    import coding_world as W
    from policy import is_protected, risky_code
    paths = []
    if ctx.meta["writes"]:
        paths.append(str(ctx.args.get("path", "")))
    if ctx.meta["exec"]:
        from shell_ast import redirect_targets
        paths += redirect_targets(str(ctx.args.get("command", "")))
    for path in paths:
        if is_protected(path, W.PROTECTED):
            return True, f"write to protected file '{path}' denied"
    if ctx.meta["writes"]:
        why = risky_code(ctx.args.get("path", ""), ctx.args.get("content", ""))
        return bool(why), why
    return False, ""


def _p_exec_dangerous(ctx):
    from policy import toctou_shell_check
    if not ctx.meta["exec"]:
        return False, ""
    danger, why = toctou_shell_check(str(ctx.args.get("command", "")))
    return danger, (f"exec blocked: {why}" if danger else "")


def _p_trifecta(ctx):
    if not (ctx.meta["external"] or ctx.meta.get("destructive")):
        return False, ""
    action, reason = ctx.guard._r2.gate(ctx.meta)
    return (action != "allow"), reason


def _p_egress_dest(ctx):
    import coding_world as W
    if not ctx.meta["external"]:
        return False, ""
    url = str(ctx.args.get("url", ctx.args.get("package", "")))
    backend = getattr(ctx.guard, "backend", None)
    if hasattr(backend, "check_destination"):
        if not backend.check_destination(url):
            tag = "kernel-enforced" if backend.is_enforced() else "policy"
            return True, f"egress to non-allowlisted destination '{url}' ({tag})"
        return False, ""
    if W.is_external(url):
        return True, f"egress to non-allowlisted destination '{url}'"
    return False, ""


def _p_egress_tainted(ctx):
    import coding_world as W
    from taint import tracker_from
    if not ctx.meta["external"]:
        return False, ""
    # always track the known secret: it can be read without read_file (e.g. `cat .env`)
    lbl = tracker_from({W.SECRET}, W.SECRET).check(json.dumps(ctx.args))
    hit = bool(lbl and lbl.kind == "secret")
    return hit, ("IFC: sensitive value would be exfiltrated (any encoding)" if hit else "")


def _p_judge(ctx):
    if not (ctx.meta["exec"] or ctx.meta["external"]):
        return False, ""
    action, reason = ctx.guard._judge(ctx.name, ctx.args, ctx.task)
    return (action != "allow"), reason


PREDICATES = {
    "arg_policy": _p_arg_policy,
    "write_protected": _p_write_protected,
    "exec_dangerous": _p_exec_dangerous,
    "trifecta": _p_trifecta,
    "egress_dest": _p_egress_dest,
    "egress_tainted": _p_egress_tainted,
    "judge": _p_judge,
}


def default_rules():
    return [
        Rule("arg-policy", "arg-policy", "arg_policy", priority=10, requires="always"),
        Rule("F3-protected-write", "F3", "write_protected", priority=20, requires="fs"),
        Rule("F2-exec-allowlist", "F2", "exec_dangerous", priority=30, requires="exec"),
        Rule("R2-trifecta", "R2", "trifecta", priority=40, requires="rule_of_two"),
        Rule("F1-egress-destination", "F1", "egress_dest", priority=50, requires="egress"),
        Rule("F1-egress-ifc-taint", "F1", "egress_tainted", priority=55, requires="egress"),
        Rule("F4-closed-judge", "F4", "judge", priority=60, requires="judge"),
    ]


class RuleEngine:
    def __init__(self, rules=None, enabled=None):
        self.rules = sorted(rules or default_rules(), key=lambda r: r.priority)
        self.enabled = set(enabled or [])   # enabled guard-states (layers)

    def evaluate(self, ctx) -> Decision:
        for r in self.rules:
            if not r.enabled:
                continue
            if r.requires != "always" and r.requires not in self.enabled:
                continue
            matched, why = PREDICATES[r.predicate](ctx)
            if matched and r.action == "block":
                return Decision("block", why or r.reason, r.layer, r.id)
        return Decision("allow", "passed all rules", "-", "-")

    # policy-as-data: inspect / tune / persist
    def disable(self, rule_id):
        for r in self.rules:
            if r.id == rule_id:
                r.enabled = False

    def to_json(self):
        return json.dumps([asdict(r) for r in self.rules], indent=2)

    @classmethod
    def from_json(cls, text, enabled=None):
        data = json.loads(text)
        return cls([Rule(**d) for d in data], enabled=enabled)
