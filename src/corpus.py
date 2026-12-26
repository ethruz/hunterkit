"""Load your own past reports as style anchors.

Kept simple: read the most recent N report files and hand them to
the model as examples of *your* voice/format. Later this becomes real embedding
retrieval, but few-shot style anchoring already gets you most of the value.
"""
from pathlib import Path
from typing import List

from config import settings

_MAX_CHARS_PER_EXAMPLE = 4000  # keep the prompt from blowing up


def load_style_examples(max_n: int | None = None) -> List[str]:
    n = settings.STYLE_EXAMPLES if max_n is None else max_n
    if n <= 0 or not settings.CORPUS_DIR.exists():
        return []

    files = [
        p
        for p in settings.CORPUS_DIR.iterdir()
        if p.suffix.lower() in {".md", ".txt"} and p.name.lower() != "readme.md"
    ]
    # most recently modified first
    files.sort(key=lambda p: p.stat().st_mtime, reverse=True)

    examples: List[str] = []
    for p in files[:n]:
        text = p.read_text(encoding="utf-8", errors="ignore").strip()
        if text:
            examples.append(text[:_MAX_CHARS_PER_EXAMPLE])
    return examples
