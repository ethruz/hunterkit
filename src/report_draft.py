"""Turn a raw Finding into a program-ready Markdown report."""
from config import settings
from src import corpus, llm, vuln_kb
from src.models import Finding


def _load_system_prompt() -> str:
    return (settings.PROMPTS_DIR / "report_system.md").read_text(encoding="utf-8")


def _fmt_finding(f: Finding) -> str:
    parts = [
        f"Program: {f.program or '[not given]'}",
        f"Affected asset: {f.asset}",
        f"Vulnerability type: {f.vuln_type}",
        f"Hunter's rough title: {f.title or '[none]'}",
        f"Hunter's summary: {f.summary or '[none]'}",
    ]
    if f.steps:
        parts.append("Rough steps:\n" + "\n".join(f"  {i+1}. {s}" for i, s in enumerate(f.steps)))
    else:
        parts.append("Rough steps: [none given]")
    parts.append(f"Raw HTTP request:\n{f.http_request or '[none given]'}")
    parts.append(f"Raw HTTP response:\n{f.http_response or '[none given]'}")
    parts.append(f"Observed impact: {f.impact or '[none given]'}")
    parts.append(f"Notes: {f.notes or '[none]'}")
    return "\n\n".join(parts)


def build_prompt(f: Finding) -> tuple[str, str]:
    system = _load_system_prompt()
    examples = corpus.load_style_examples()

    user_parts = []
    if examples:
        blocks = "\n\n".join(
            f"--- STYLE EXAMPLE {i+1} ---\n{ex}" for i, ex in enumerate(examples)
        )
        user_parts.append(
            "Here are past reports written by this hunter. Match their voice and "
            "structure:\n\n" + blocks
        )
    kb_entry = vuln_kb.match(f.vuln_type)
    if kb_entry:
        user_parts.append(vuln_kb.as_prompt_block(kb_entry))
    else:
        user_parts.append(
            "No ground-truth entry matched this vuln type. In the References "
            "section, write `[TODO: verify OWASP category and CWE]` instead of "
            "guessing, and flag the CVSS as unverified."
        )

    user_parts.append("Now write the report for this finding:\n\n" + _fmt_finding(f))
    return system, "\n\n".join(user_parts)


def draft(f: Finding) -> str:
    system, user = build_prompt(f)
    return llm.chat(system, user)


def draft_checked(f: Finding) -> tuple[str, list, int]:
    """Draft, then let code remove invented steps and flag what the finding does not back.
    Returns (report, issues, number of invented step lines removed)."""
    from src import draft_check

    system, user = build_prompt(f)
    report = llm.chat(system, user)
    return draft_check.review(report, user)
