"""Predict how a triager will close a finding, and what to fix before submitting.

The LLM assesses each dimension (PASS/WEAK/FAIL/UNKNOWN). The FINAL verdict and
action are computed in CODE from those statuses, so the decision can't drift.
"""
import re

from config import settings
from src import llm, vuln_kb
from src.models import Finding
from src.report_draft import _fmt_finding


def _load_system_prompt() -> str:
    return (settings.PROMPTS_DIR / "review_system.md").read_text(encoding="utf-8")


def build_prompt(f: Finding, scope_text: str | None) -> tuple[str, str]:
    system = _load_system_prompt()
    parts = []
    if scope_text and scope_text.strip():
        parts.append("PROGRAM SCOPE (judge the asset against this):\n\n" + scope_text.strip())
    else:
        parts.append(
            "PROGRAM SCOPE: [not provided]. Mark Scope as UNKNOWN and tell the hunter "
            "to supply the program scope so it can be checked."
        )
    kb = vuln_kb.match(f.vuln_type)
    if kb:
        parts.append(f"Vuln class ground truth: {kb['owasp']} / {kb['cwe']}")
    parts.append("FINDING TO REVIEW:\n\n" + _fmt_finding(f))
    return system, "\n\n".join(parts)


def _parse_statuses(text: str) -> dict:
    """Pull STATUS: X for each of the 5 sections, in order."""
    found = re.findall(r"STATUS:\s*(PASS|WEAK|FAIL|UNKNOWN)", text, re.IGNORECASE)
    keys = ["scope", "proof", "impact", "dup", "wontfix"]
    return {k: found[i].upper() for i, k in enumerate(keys) if i < len(found)}


def _decide(s: dict, text: str) -> tuple[str, str, str]:
    """Deterministic verdict + action from the statuses. Returns (verdict, action, why)."""
    by_design = bool(re.search(r"by[\s-]?design", text, re.IGNORECASE))

    if s.get("scope") == "FAIL":
        return ("Likely closed", "DROP IT", "Affected asset is out of scope.")
    if s.get("impact") == "FAIL" and by_design:
        return ("Likely closed", "DROP IT",
                "Impact isn't demonstrated and the behaviour looks by-design.")
    if s.get("wontfix") == "FAIL" and by_design:
        return ("Likely closed", "DROP IT",
                "Vendor treats this class as by-design / accepted risk.")
    if s.get("proof") in ("FAIL", "WEAK"):
        return ("Needs work before submitting", "FIX FIRST",
                "Capture a replayable request/response that proves the impact.")
    if s.get("impact") in ("FAIL", "WEAK"):
        return ("Needs work before submitting", "FIX FIRST",
                "Demonstrate concrete security impact, not just a claim.")
    # proof + impact PASS from here
    if s.get("scope") == "UNKNOWN":
        return ("Likely accepted", "SUBMIT",
                "Proof and impact hold; confirm the asset is in scope, then submit.")
    return ("Likely accepted", "SUBMIT", "Scope, proof, and impact all check out.")


def review(f: Finding, scope_text: str | None = None) -> str:
    system, user = build_prompt(f, scope_text)
    body = llm.chat(system, user, temperature=0.2)

    statuses = _parse_statuses(body)
    verdict, action, why = _decide(statuses, body)

    # Strip any model-written verdict/action; we append our computed one.
    body = re.split(r"##\s*Overall Verdict", body)[0].rstrip()

    return (
        f"{body}\n\n"
        f"## Overall Verdict\n**{verdict}**\n\n"
        f"## Recommended Action\n**{action}** — {why}\n"
    )
