"""Code check for a drafted report: what does it claim that the finding does not back?

The drafter's prompt says "never invent facts", and models still do. So after drafting, code
compares the report with the exact text the model was given and flags concrete details that do not
appear in it: hostnames, IP addresses, ports, shell commands, advisory/CVE ids, version numbers,
steps written when the hunter gave none, and a severity text that contradicts its own CVSS vector.

The model writes; code decides what is backed. Standard library only, so it runs (and is tested)
without the venv. It cannot judge meaning: a wrong relationship between two real facts (for example
calling the hunter's own advisory "the original") is not caught.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List


@dataclass
class Issue:
    line: int
    kind: str
    text: str


_FILE_EXT = re.compile(r"\.(?:m?[jt]sx?|cjs|py|md|json|ya?ml|txt|html?|css|lock|toml|sh)$", re.I)
_HOST = re.compile(r"(?:(?<=//)|(?<![\w@/.-]))((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])", re.I)
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{0,4})(?![\w:.])", re.I)
_PORT = re.compile(r"(?:\bport\s+|(?<=[\w\]]):)(\d{2,5})\b", re.I)
_ADVISORY = re.compile(r"\b(GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|CVE-\d{4}-\d{4,7})\b", re.I)
_VERSION = re.compile(r"(?<![\w.])v?(\d+\.\d+\.\d+)(?![\w.])")
_CODE_SPAN = re.compile(r"`([^`\n]{2,200})`")
_COMMANDS = ("curl ", "wget ", "nc ", "ncat ", "netcat ", "python ", "python3 ", "node ", "npm ", "npx ", "dig ", "nslookup ",
             "docker ", "bash ", "sh ", "ssh ", "nmap ", "socat ", "http ", "go run ", "ruby ", "php ")
# Domains a report may name without the finding naming them (reference links, standards).
_REFERENCE_HOSTS = {"owasp.org", "cwe.mitre.org", "nvd.nist.gov", "github.com", "first.org", "cve.org", "hackerone.com"}


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s.replace("\u2011", "-").replace("\u2010", "-").replace("\u2013", "-").replace("\u2014", "-")).lower()


def _section(lines: List[str], title_re: str) -> List[tuple[int, str]]:
    """(line number, text) of the lines under a '## <title>' heading, up to the next heading."""
    out, inside = [], False
    for i, line in enumerate(lines, 1):
        if re.match(r"^#{1,3}\s", line):
            inside = bool(re.match(rf"^#{{1,3}}\s*{title_re}", line, re.I))
            continue
        if inside:
            out.append((i, line))
    return out


# HunterKit's /export puts the model's own wording under this marker. It is a lead, not evidence:
# a detail found ONLY there does not count as backed.
UNVERIFIED_MARKER = "Tool analysis (UNVERIFIED"


def _without_unverified(source: str) -> str:
    """The source minus every paragraph that starts with the unverified-analysis marker."""
    return "\n\n".join(p for p in re.split(r"\n\s*\n", source) if not p.lstrip().startswith(UNVERIFIED_MARKER))


def check(report: str, source: str) -> List[Issue]:
    """Issues in `report` not backed by `source` (the exact finding text the drafter was given)."""
    src = _norm(_without_unverified(source))
    lines = report.splitlines()
    issues: List[Issue] = []
    seen: set[tuple[str, str]] = set()

    def flag(line: int, kind: str, value: str) -> None:
        key = (kind, value.lower())
        if key not in seen:
            seen.add(key)
            issues.append(Issue(line, kind, value))

    # Remediation is advice ("block fe80::/10"), not a claim about this bug: addresses and ports
    # there are not flagged. Everything else in that section still is.
    advice = {n for n, _ in _section(lines, r"(remediation|suggested fix|mitigation|fix)\b")}
    for n, line in enumerate(lines, 1):
        for m in _CODE_SPAN.finditer(line):
            span = m.group(1).strip()
            if span.lower().startswith(_COMMANDS) and _norm(span) not in src:
                flag(n, "command", span)
        for m in _ADVISORY.finditer(line):
            if m.group(1).lower() not in src:
                flag(n, "advisory id", m.group(1))
        # IPv6 first: an IPv4 tail or a ":10" inside "::ffff:10.0.0.1" is part of it, not a separate item.
        v6_spans = []
        for m in _IPV6.finditer(line):
            tok = m.group(0)
            if "::" in tok or tok.count(":") >= 3:
                v6_spans.append(m.span())
                if n not in advice and tok.lower() not in src:
                    flag(n, "IP address", tok)
        inside_v6 = lambda m: any(a <= m.start() and m.end() <= b for a, b in v6_spans)
        for m in _IPV4.finditer(line):
            if n not in advice and not inside_v6(m) and m.group(0) not in src:
                flag(n, "IP address", m.group(0))
        for m in _PORT.finditer(line):
            if n not in advice and not inside_v6(m) and m.group(1) not in src:
                flag(n, "port", m.group(1))
        for m in _VERSION.finditer(line):
            if m.group(1) not in src:
                flag(n, "version", m.group(1))
        for m in _HOST.finditer(line):
            host = m.group(1).lower()
            if _FILE_EXT.search(host) or host in _REFERENCE_HOSTS or any(host.endswith("." + r) for r in _REFERENCE_HOSTS):
                continue
            if re.fullmatch(r"[\d.]+", host):
                continue
            if host not in src:
                flag(n, "hostname", m.group(1))

    # Steps the hunter never gave: the section must then be only [TODO]s.
    if re.search(r"rough steps:\s*\[none given\]", src):
        for n, line in _section(lines, r"(steps to reproduce|poc)\b"):
            if re.match(r"^\s*(\d+[.)]|[-*])\s+\S", line) and "todo" not in line.lower():
                flag(n, "step not from the hunter", line.strip()[:120])

    # The severity text must not contradict its own vector on privileges.
    vec = re.search(r"CVSS:3\.[01]/[A-Z:/]*PR:([NLH])", report)
    if vec:
        pr = vec.group(1)
        for n, line in _section(lines, r"severity\b") + [(i, l) for i, l in enumerate(lines, 1) if "severity" in l.lower()]:
            low = line.lower()
            if pr in "LH" and re.search(r"\b(without (any )?authentication|unauthenticated|no authentication|no login)\b", low):
                flag(n, "contradiction", f"text says no authentication, but the vector says PR:{pr}")
            if pr == "N" and re.search(r"\b(requires? (an? )?(authenticat|login|account)|authenticated (user|attacker))", low):
                flag(n, "contradiction", "text says authentication is needed, but the vector says PR:N")

    return sorted(issues, key=lambda i: (i.line, i.kind))


# External file / video / image / paste hosting. Most programs disallow linking PoC evidence to these
# (leak risk) — the evidence should live on the platform, or in a password-protected ZIP with the
# password in the report. A drafter model will sometimes suggest such a link; code flags it, deterministically.
_EXTERNAL_HOSTING = (
    "youtube.com", "youtu.be", "vimeo.com", "streamable.com", "loom.com", "vidyard.com",
    "drive.google.com", "docs.google.com", "dropbox.com", "db.tt", "onedrive.live.com", "1drv.ms",
    "mega.nz", "mediafire.com", "wetransfer.com", "we.tl", "file.io", "gofile.io", "anonfiles.com",
    "pixeldrain.com", "sendspace.com", "catbox.moe", "0x0.st", "transfer.sh", "filebin.net",
    "pastebin.com", "paste.ee", "ghostbin.com", "controlc.com", "rentry.co", "hastebin.com",
    "imgur.com", "ibb.co", "postimg.cc", "prnt.sc", "gyazo.com", "imgbb.com",
)
_URL = re.compile(r"https?://([a-z0-9.-]+?)(?::\d+)?(?:[/?#][^\s`)\]>]*)?(?=[\s`)\]>]|$)", re.I)


def external_links(report: str) -> List[Issue]:
    """Links to external file/video/image/paste hosting in the draft — a Code-of-Conduct risk for most
    programs. One Issue per distinct host (kind "external hosting link"). Code decides; no model."""
    out: List[Issue] = []
    seen: set[str] = set()
    for n, line in enumerate(report.splitlines(), 1):
        for m in _URL.finditer(line):
            host = m.group(1).lower().rstrip(".")
            base = host[4:] if host.startswith("www.") else host
            if any(base == h or base.endswith("." + h) for h in _EXTERNAL_HOSTING) and base not in seen:
                seen.add(base)
                out.append(Issue(n, "external hosting link", m.group(0)[:120]))
    return out


def _coc_block(links: List[Issue]) -> List[str]:
    """A distinct note (no file line numbers, so it never shifts the backing block's offsets)."""
    if not links:
        return []
    out = [
        f"> **HunterKit CoC check: {len(links)} external hosting link(s) in this draft.**",
        "> Most programs disallow external file, video or image hosting for PoC evidence (leak risk). "
        "Host it on the platform, or attach a password-protected ZIP with the password in the report.",
        ">",
    ]
    for i in links:
        out.append(f"> - {i.kind}: `{i.text}`")
    return out


STEPS_HEADING = r"(steps to reproduce|poc)\b"
STEPS_TODO = "[TODO: add your own PoC steps. The drafter wrote {n} step(s) that the finding did not contain; HunterKit removed them.]"


def strip_invented_steps(report: str, source: str) -> tuple[str, int]:
    """When the hunter gave no steps, the Steps/PoC section becomes one [TODO] (code decides, not the
    model). Returns (report, number of step lines removed). Nothing changes when steps were given."""
    if not re.search(r"rough steps:\s*\[none given\]", _norm(source)):
        return report, 0
    lines = report.splitlines()
    body = _section(lines, STEPS_HEADING)
    steps = [n for n, l in body if re.match(r"^\s*(\d+[.)]|[-*])\s+\S", l) and "todo" not in l.lower()]
    if not steps:
        return report, 0
    drop = {n for n, _ in body}
    first = min(drop)
    out = []
    for i, line in enumerate(lines, 1):
        if i == first:
            out.append(STEPS_TODO.format(n=len(steps)))
            out.append("")
        if i not in drop:
            out.append(line)
    return "\n".join(out) + ("\n" if report.endswith("\n") else ""), len(steps)


def _block(issues: List[Issue], removed_steps: int, offset: int) -> List[str]:
    total = len(issues) + (1 if removed_steps else 0)
    out = [
        f"> **HunterKit check: {total} item(s) in this draft were not backed by the finding.**",
        "> Remove each one, or add the evidence to the finding and draft again. Delete this block before sending.",
        ">",
    ]
    if removed_steps:
        out.append(f"> - removed {removed_steps} repro step(s) the drafter made up (you gave none) — the PoC section is now a [TODO]")
    for i in issues:
        detail = i.text if i.kind == "contradiction" else f"`{i.text}`"
        out.append(f"> - line {i.line + offset}: {i.kind} — {detail}")
    return out


def render(issues: List[Issue], removed_steps: int = 0) -> str:
    """A block for the top of the report. Line numbers count the block itself, so they match the
    file as saved. Empty when there is nothing to report."""
    if not issues and not removed_steps:
        return ""
    n = len(_block(issues, removed_steps, 0)) + 1  # +1: the blank line after the block
    return "\n".join(_block(issues, removed_steps, n)) + "\n\n"


def review(report: str, source: str) -> tuple[str, List[Issue], int]:
    """Strip invented steps, check the rest, and put the block(s) on top. (final report, issues, removed).

    Two top blocks, in order: a CoC note for external hosting links (if any), then the backing-issues
    block. The backing block's line numbers count every top line above the report, so they still match
    the saved file when the CoC note pushes it down. `issues`/`removed` cover the backing block only."""
    cleaned, removed = strip_invented_steps(report, source)
    issues = check(cleaned, source)
    coc = _coc_block(external_links(cleaned))

    parts: List[str] = []
    top_lines = 0
    if coc:
        parts.append("\n".join(coc))
        top_lines += len(coc) + 1  # the block + the blank line after it
    if issues or removed:
        offset = top_lines + len(_block(issues, removed, 0)) + 1  # lines above the report
        parts.append("\n".join(_block(issues, removed, offset)))
    top = ("\n\n".join(parts) + "\n\n") if parts else ""
    return top + cleaned, issues, removed
