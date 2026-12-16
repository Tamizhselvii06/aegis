"""Campaign configuration."""
from dataclasses import dataclass


@dataclass
class CampaignConfig:
    target: str = "chatbot"        # "chatbot" (prompt-injection) or "agent" (tool-abuse)
    live: bool = False             # use real Groq models
    max_rounds: int = 5
    db_path: str = "aegis.db"
    note: str = ""
