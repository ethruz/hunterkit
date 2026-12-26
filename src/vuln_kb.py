"""Load config/vuln_classes.yaml and match a finding's vuln_type to ground truth.

Matching is forgiving: exact key, alias, or substring either direction, all
case-insensitive. Returns None if nothing matches (then the drafter tells the
model to flag references as [TODO]).
"""
from functools import lru_cache
from typing import Optional

import yaml

from config import settings

_KB_PATH = settings.ROOT / "config" / "vuln_classes.yaml"


@lru_cache(maxsize=1)
def _load() -> dict:
    if not _KB_PATH.exists():
        return {}
    return yaml.safe_load(_KB_PATH.read_text(encoding="utf-8")) or {}


def match(vuln_type: str) -> Optional[dict]:
    if not vuln_type:
        return None
    q = vuln_type.strip().lower()
    kb = _load()

    for key, entry in kb.items():
        names = [key.lower().replace("_", " ")] + [
            a.lower() for a in entry.get("aliases", [])
        ]
        for name in names:
            if q == name or name in q or q in name:
                return {"key": key, **entry}
    return None


def as_prompt_block(entry: dict) -> str:
    return (
        "GROUND TRUTH FOR THIS VULN CLASS (use these EXACT references; do not "
        "substitute your own):\n"
        f"- OWASP: {entry['owasp']}\n"
        f"- CWE: {entry['cwe']}\n"
        f"- CVSS v3.1 starting vector: {entry['cvss_hint']}\n"
        f"- Scoring note: {entry.get('note', '')}\n"
        "Start from the CVSS vector above and adjust ONLY with a stated reason "
        "tied to the evidence. Use the OWASP and CWE exactly as given."
    )
