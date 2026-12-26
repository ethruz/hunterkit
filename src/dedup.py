"""Estimate how common / duplicate-prone a finding is (local TF-IDF, no API).

Pass program=... to compare only against that program's known reports (true
per-program dedup). Omit it to compare against everything (commonality).
"""
from pathlib import Path
import yaml
from config import settings
from src.models import Finding

CORPUS_PATH = settings.ROOT / "corpus" / "public_reports.yaml"
_HIGH = 0.45
_MED = 0.22


def load_corpus(program: str | None = None) -> list[dict]:
    if not CORPUS_PATH.exists():
        return []
    data = yaml.safe_load(CORPUS_PATH.read_text(encoding="utf-8")) or []
    if program:
        p = program.strip().lower()
        data = [e for e in data if str(e.get("program", "")).strip().lower() == p]
    return data


def _entry_text(e: dict) -> str:
    return " ".join(str(e.get(k, "")) for k in ("title", "vuln_type", "summary"))


def _finding_text(f: Finding) -> str:
    return " ".join(x for x in [f.title, f.vuln_type, f.summary, f.impact] if x)


def _flag(top: float, per_program: bool) -> str:
    label = "DUPLICATE" if per_program else "DUP-RISK"
    if top >= _HIGH:
        return f"HIGH {label} — closely matches a known report"
    if top >= _MED:
        return f"MEDIUM {label} — resembles a known report"
    return f"LOW {label} — looks unusual vs the corpus"


def check(f: Finding, top_k: int = 3, program: str | None = None):
    corpus = load_corpus(program)
    if not corpus:
        if program:
            return (f"NO REPORTS for program '{program}' yet — add some to the corpus", [])
        return ("NO CORPUS — add reports to corpus/public_reports.yaml", [])
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics.pairwise import cosine_similarity
    corpus_texts = [_entry_text(e) for e in corpus]
    vec = TfidfVectorizer(stop_words="english")
    matrix = vec.fit_transform(corpus_texts + [_finding_text(f)])
    sims = cosine_similarity(matrix[-1], matrix[:-1]).flatten()
    ranked = sorted(zip(corpus, sims), key=lambda x: x[1], reverse=True)[:top_k]
    top = ranked[0][1] if ranked else 0.0
    return (_flag(top, per_program=bool(program)), ranked)


def render(f: Finding, top_k: int = 3, program: str | None = None, explain: bool = False) -> str:
    flag, ranked = check(f, top_k, program)
    header = f"## Duplicate Check" + (f" — program: {program}" if program else " — commonality (all programs)")
    if not ranked:
        return f"{header}\n\n**{flag}**\n"
    lines = [header, "", f"**{flag}**", "", "Closest matches:"]
    for entry, score in ranked:
        prog = entry.get("program", "")
        tag = f" [{prog}]" if prog else ""
        lines.append(f"- {score*100:4.1f}%  {entry.get('title', '(untitled)')}{tag}")
    if not program:
        lines += ["", "_No --program given: this is commonality across ALL programs. "
                  "Add --program <name> to check true per-program duplicates._"]
    if explain and ranked:
        from src import llm
        top_entry = ranked[0][0]
        system = ("You are a bug bounty triager. In 2-3 sentences, say whether the hunter's "
                  "finding is likely the SAME bug as the closest known report or a distinct "
                  "one, and why. Be concrete. Do not invent details.")
        user = f"HUNTER'S FINDING:\n{_finding_text(f)}\n\nCLOSEST KNOWN REPORT:\n{_entry_text(top_entry)}"
        lines += ["", "### Explanation", llm.chat(system, user, temperature=0.2)]
    return "\n".join(lines)
