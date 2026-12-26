"""The raw finding a hunter feeds in. Rough notes in -> clean report out.

Only `asset` and `vuln_type` are required. Everything else is optional --
whatever you leave out becomes a [TODO] in the draft rather than being invented.
"""
from typing import List, Optional

from pydantic import BaseModel, Field


class Finding(BaseModel):
    asset: str = Field(..., description="Affected host / URL / endpoint, in-scope")
    vuln_type: str = Field(..., description="e.g. IDOR, Reflected XSS, SSRF, Auth bypass")

    program: Optional[str] = Field(None, description="Program name / platform")
    title: Optional[str] = Field(None, description="Your rough title, if any")
    summary: Optional[str] = Field(None, description="What you found, in your words")
    steps: List[str] = Field(default_factory=list, description="Rough repro steps")
    http_request: Optional[str] = Field(None, description="Raw request (redact secrets)")
    http_response: Optional[str] = Field(None, description="Raw response / snippet")
    impact: Optional[str] = Field(None, description="What an attacker gains")
    notes: Optional[str] = Field(None, description="Anything else")

    @classmethod
    def from_file(cls, path: str) -> "Finding":
        import json
        from pathlib import Path

        import yaml

        text = Path(path).read_text(encoding="utf-8")
        data = json.loads(text) if path.endswith(".json") else yaml.safe_load(text)
        return cls(**(data or {}))
