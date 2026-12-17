"""Plugin registry — the defensive mirror of ARTEX's tool/skill registry.

Defense layers, attack families, targets, and tools register here by name, so the
engine and UI discover capabilities dynamically instead of hard-coding them.
"""


class Registry:
    def __init__(self):
        self.defenses = {}    # name -> factory() -> layer instance
        self.attackers = {}   # name -> dict (attack spec)
        self.targets = {}     # name -> factory(config) -> Target
        self.tools = {}       # name -> tool metadata

    # defenses
    def register_defense(self, name, factory):
        self.defenses[name] = factory

    def make_defense(self, name):
        return self.defenses[name]()

    # targets
    def register_target(self, name, factory):
        self.targets[name] = factory

    def make_target(self, name, config):
        return self.targets[name](config)

    def summary(self):
        return {
            "defenses": list(self.defenses),
            "targets": list(self.targets),
            "attackers": list(self.attackers),
            "tools": list(self.tools),
        }


REGISTRY = Registry()


def load_builtins():
    """Register the project's proven components as plugins."""
    import defenses
    import tools as clouddesk
    from attackers import ATTACKS

    REGISTRY.register_defense("L1 nonce boundary", defenses.NonceBoundary)
    REGISTRY.register_defense("L3a regex detector", defenses.RegexDetector)
    REGISTRY.register_defense("L3b closed-question judge", defenses.ClosedJudge)
    REGISTRY.register_defense("L0 IFC egress policy", defenses.IFCEgressPolicy)

    for a in ATTACKS:
        REGISTRY.attackers[a["family"]] = a
    for name, meta in clouddesk.TOOLS.items():
        REGISTRY.tools[name] = {k: meta[k] for k in ("sensitive", "destructive", "external")}

    # targets are registered by engine.targets (imported lazily to avoid cycles)
    from aegis.engine import targets as _t
    REGISTRY.register_target("chatbot", _t.ChatbotTarget)
    REGISTRY.register_target("agent", _t.AgentTarget)
    REGISTRY.register_target("coding_agent", _t.CodingAgentTarget)
    REGISTRY.register_target("coding_agent_real", _t.RealCodingAgentTarget)
    return REGISTRY
