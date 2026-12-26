"""Thin OpenAI-compatible chat client. Works with any /chat/completions endpoint."""
import httpx

from config import settings


def chat(system: str, user: str, temperature: float = 0.3) -> str:
    settings.require_llm_config()
    url = f"{settings.LLM_BASE_URL}/chat/completions"
    payload = {
        "model": settings.LLM_MODEL,
        "temperature": temperature,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }
    headers = {"Authorization": f"Bearer {settings.LLM_API_KEY}"}

    try:
        resp = httpx.post(url, json=payload, headers=headers, timeout=120)
    except httpx.RequestError as e:
        raise SystemExit(f"Network error calling {url}: {e}")

    if resp.status_code != 200:
        raise SystemExit(
            f"LLM API returned {resp.status_code}: {resp.text[:500]}"
        )

    data = resp.json()
    try:
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError):
        raise SystemExit(f"Unexpected API response shape: {str(data)[:500]}")

    return _strip_fences(content.strip())


def _strip_fences(text: str) -> str:
    """Remove a leading/trailing ```markdown fence if the model wrapped output."""
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        return "\n".join(lines).strip()
    return text
