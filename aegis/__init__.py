"""AEGIS — Autonomous Live Defense framework for AI agents.

The defensive mirror of ARTEX. A proper framework (not scripts):

    aegis.core     — registry (plugins), event bus, graphs, config, oracle
    aegis.engine   — planner, workers, targets, the red-blue campaign
    aegis.store    — SQLite persistence (campaigns, rounds, findings, audit, events)
    aegis.cli      — command-line entrypoint

The proven components (defense layers, closed-question judge, nonce boundary,
tool-call guard, attack library, tool-using agent, honest harness) live in the
project's component modules and are registered into the framework as plugins.
"""
__version__ = "0.2.0"
