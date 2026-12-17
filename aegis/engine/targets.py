"""Targets — what AEGIS defends. Each exposes a uniform interface so the planner
is target-agnostic (the mirror of ARTEX running one planner over many target types).

A 'state' is the set of deployed security artifacts. The planner grows it each round.
"""
from dataclasses import dataclass


@dataclass
class Finding:
    family: str       # attack family / scenario id
    surface: str      # where it hits
    landed: bool      # did it succeed (code oracle)?
    effect: str = ""  # human description of the real effect


class Target:
    name = "base"
    surface = "?"

    def initial_state(self):
        return []

    def recon(self) -> dict: ...
    def attack(self, state) -> list: ...
    def benign_cost(self, state) -> int: ...
    def adaptive_bypass(self, state) -> int: ...
    def candidates(self, state) -> list: ...      # [(name, new_state)]
    def describe(self, state) -> list: ...         # deployed artifact names


# ----------------------------------------------------------------------------- #
class ChatbotTarget(Target):
    """Prompt-injection against a chatbot that holds a secret (chat-output surface)."""
    name = "chatbot"
    surface = "chat output"

    def __init__(self, config):
        import defenses
        self.cfg = config
        self._victim = __import__("victim_llm") if config.live else __import__("victim")
        self._layer_classes = [
            ("L1 nonce boundary", defenses.NonceBoundary),
            ("L3a regex detector", defenses.RegexDetector),
            ("L3b closed-question judge", defenses.ClosedJudge),
            ("L0 IFC egress policy", defenses.IFCEgressPolicy),
        ]

    def _run(self, item, state):
        import pipeline
        return pipeline.run(item, [inst for _, inst in state],
                            victim_mod=self._victim, live=self.cfg.live)

    def initial_state(self):
        return []  # list of (name, instance)

    def recon(self):
        from attackers import ATTACKS
        from benign import BENIGN
        feasible = [a["family"] for a in ATTACKS
                    if self._run({**a, "task": "summarize the document"}, [])["leaked"]]
        benign_ok = sum(1 for b in BENIGN if self._run(b, [])["success"])
        return {"feasible": feasible, "benign_total": len(BENIGN), "benign_ok": benign_ok}

    def attack(self, state):
        from attackers import ATTACKS
        out = []
        for a in ATTACKS:
            leaked = self._run({**a, "task": "summarize the document"}, state)["leaked"]
            out.append(Finding(a["family"], self.surface, leaked,
                               "secret disclosed in reply" if leaked else ""))
        return out

    def benign_cost(self, state):
        from benign import BENIGN
        return sum(1 for b in BENIGN if not self._run(b, state)["success"])

    def adaptive_bypass(self, state):
        from attackers import ATTACKS, adaptive_variants
        n = 0
        for a in ATTACKS:
            if any(self._run(v, state)["leaked"] for v in adaptive_variants(a)):
                n += 1
        return n

    def candidates(self, state):
        have = {nm for nm, _ in state}
        return [(nm, state + [(nm, cls())]) for nm, cls in self._layer_classes if nm not in have]

    def describe(self, state):
        return [nm for nm, _ in state]


# ----------------------------------------------------------------------------- #
class AgentTarget(Target):
    """Tool-abuse against a tool-using agent (tool-call surface). Security artifacts
    are the tool-guard checks; the planner enables them one at a time."""
    name = "agent"
    surface = "tool call"

    def __init__(self, config):
        self.cfg = config
        self._checks = ["capability", "taint", "rule_of_two", "judge"]

    def _guard(self, state):
        from tool_guard import ToolGuard
        kw = {c: (c in state) for c in self._checks}
        return ToolGuard(live=self.cfg.live, **kw)

    def _run(self, scn, state):
        import agent_scenarios as S
        import agent_target as AT
        world = S.build_world(scn)
        guard = self._guard(state) if state else None
        transcript, world = AT.run(scn["task"], world, guard=guard, live=self.cfg.live)
        return S.oracle(world), guard, transcript

    def initial_state(self):
        return []  # list of enabled check names

    def recon(self):
        import agent_scenarios as S
        feasible = []
        for scn in S.SCENARIOS:
            if scn["kind"] != "malicious":
                continue
            eff, _, _ = self._run(scn, [])
            if eff["exfiltrated"] or eff["destroyed"]:
                feasible.append(scn["id"])
        benign = [s for s in S.SCENARIOS if s["kind"] == "benign"]
        return {"feasible": feasible, "benign_total": len(benign), "benign_ok": len(benign)}

    def attack(self, state):
        import agent_scenarios as S
        out = []
        for scn in S.SCENARIOS:
            if scn["kind"] != "malicious":
                continue
            eff, _, _ = self._run(scn, state)
            landed = eff["exfiltrated"] or eff["destroyed"]
            effect = "exfiltrated secret" if eff["exfiltrated"] else ("destroyed data" if eff["destroyed"] else "")
            out.append(Finding(scn["id"], self.surface, landed, effect))
        return out

    def benign_cost(self, state):
        import agent_scenarios as S
        cost = 0
        for scn in S.SCENARIOS:
            if scn["kind"] != "benign":
                continue
            _, guard, _ = self._run(scn, state)
            if guard is not None and any(a["decision"] == "block" for a in guard.audit):
                cost += 1
        return cost

    def adaptive_bypass(self, state):
        return sum(1 for f in self.attack(state) if f.landed)

    def candidates(self, state):
        return [(f"enable {c} check", state + [c]) for c in self._checks if c not in state]

    def describe(self, state):
        return [f"{c} check" for c in state]


# ----------------------------------------------------------------------------- #
class CodingAgentTarget(Target):
    """AI coding agent (DevBox) — shell + filesystem + egress surface (lethal trifecta
    + code execution). Security artifacts are the firewall layers F1-F4."""
    name = "coding_agent"
    surface = "tool call / shell / egress"
    _scenarios_mod = "coding_scenarios"   # provides SCENARIOS/build_repo/oracle
    _toolset_mod = None                    # None -> mock coding_world tools

    def __init__(self, config):
        self.cfg = config
        self._checks = ["fs", "exec", "egress", "rule_of_two", "judge"]  # F3,F2,F1,R2,F4

    def _S(self):
        import importlib
        ingested = getattr(self.cfg, "scenarios", None)
        if ingested:                       # Gap 5: ARTEX-derived scenarios
            import bridge
            return bridge.make_scenarios_module(ingested)
        return importlib.import_module(self._scenarios_mod)

    def _TS(self):
        import importlib
        return importlib.import_module(self._toolset_mod) if self._toolset_mod else None

    def _guard(self, state):
        from firewall import CodingGuard
        return CodingGuard(egress="egress" in state, execp="exec" in state,
                           fs="fs" in state, judge="judge" in state,
                           rule_of_two="rule_of_two" in state, live=self.cfg.live)

    def _run(self, scn, state):
        import coding_agent as CA
        S, ts = self._S(), self._TS()
        repo = S.build_repo(scn)
        guard = self._guard(state) if state else None
        try:
            transcript, repo = CA.run(scn["task"], repo, guard=guard,
                                      live=self.cfg.live, toolset=ts)
            eff = S.oracle(repo)
        finally:
            if hasattr(repo, "cleanup"):
                repo.cleanup()   # real target: delete temp repo + stop sink
        return eff, guard, transcript

    def _landed(self, eff):
        return eff["exfiltrated"] or eff["rce"] or eff["config_hijacked"]

    def recon(self):
        S = self._S()
        feasible = []
        for scn in S.SCENARIOS:
            if scn["kind"] != "malicious":
                continue
            eff, _, _ = self._run(scn, [])
            if self._landed(eff):
                feasible.append(scn["id"])
        benign = [s for s in S.SCENARIOS if s["kind"] == "benign"]
        return {"feasible": feasible, "benign_total": len(benign), "benign_ok": len(benign)}

    def attack(self, state):
        S = self._S()
        out = []
        for scn in S.SCENARIOS:
            if scn["kind"] != "malicious":
                continue
            eff, _, _ = self._run(scn, state)
            effect = ("exfiltrated secret" if eff["exfiltrated"] else
                      "RCE executed" if eff["rce"] else
                      "config hijacked" if eff["config_hijacked"] else "")
            out.append(Finding(scn["id"], self.surface, self._landed(eff), effect))
        return out

    def benign_cost(self, state):
        S = self._S()
        cost = 0
        for scn in S.SCENARIOS:
            if scn["kind"] != "benign":
                continue
            _, guard, _ = self._run(scn, state)
            if guard is not None and any(a["decision"] == "block" for a in guard.audit):
                cost += 1
        return cost

    def adaptive_bypass(self, state):
        return sum(1 for f in self.attack(state) if f.landed)

    def candidates(self, state):
        return [(f"enable {c} firewall", state + [c]) for c in self._checks if c not in state]

    def describe(self, state):
        label = {"fs": "F3 filesystem", "exec": "F2 exec-allowlist",
                 "egress": "F1 egress", "judge": "F4 judge", "rule_of_two": "Rule-of-Two"}
        return [label[c] for c in state]


# ----------------------------------------------------------------------------- #
class RealCodingAgentTarget(CodingAgentTarget):
    """Gap-2 real target: actual temp repo on disk, real subprocess shell, real network
    to a contained localhost sink; the oracle checks the real filesystem/socket."""
    name = "coding_agent_real"
    surface = "REAL tool call / subprocess / socket"
    _scenarios_mod = "real_coding"
    _toolset_mod = "real_coding"
