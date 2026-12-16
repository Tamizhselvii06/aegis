"""Campaign orchestrator — wires config + registry + target + planner + store + bus.

This is the top-level framework entrypoint used by the CLI and the web UI.
"""
from aegis.core import registry
from aegis.core.config import CampaignConfig
from aegis.core.events import EventBus
from aegis.store.db import Store


def run(config: CampaignConfig, on_event=None):
    """Run one autonomous red-blue hardening campaign. Returns the result dict."""
    reg = registry.load_builtins()
    target = reg.make_target(config.target, config)

    bus = EventBus()
    if on_event:
        bus.subscribe(on_event)

    store = Store(config.db_path)
    cid = store.new_campaign(config.target, config.live, config.note)
    bus.subscribe(store.subscriber(cid))

    from aegis.engine import planner
    result = planner.run(target, bus, config)
    result["campaign_id"] = cid
    store.finish_campaign(cid, result)
    store.close()
    return result
