"""Central config. Reads from .env (see .env.example)."""
import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

LLM_BASE_URL = os.getenv("LLM_BASE_URL", "").rstrip("/")
LLM_API_KEY = os.getenv("LLM_API_KEY", "")
LLM_MODEL = os.getenv("LLM_MODEL", "")
STYLE_EXAMPLES = int(os.getenv("STYLE_EXAMPLES", "3"))

CORPUS_DIR = ROOT / "corpus" / "my_reports"
PROMPTS_DIR = ROOT / "prompts"


def require_llm_config() -> None:
    """Fail early with a clear message if the LLM isn't configured."""
    missing = [
        name
        for name, val in (
            ("LLM_BASE_URL", LLM_BASE_URL),
            ("LLM_API_KEY", LLM_API_KEY),
            ("LLM_MODEL", LLM_MODEL),
        )
        if not val
    ]
    if missing:
        raise SystemExit(
            "Missing config: "
            + ", ".join(missing)
            + "\nCopy .env.example to .env and fill it in."
        )
