"""HunterKit CLI: draft, review, dedup."""
from pathlib import Path
from typing import Optional

import typer

from src import dedup as dedup_mod, report_draft, review as review_mod
from src.models import Finding

app = typer.Typer(add_completion=False, help="HunterKit -- bounty hunter tooling.")


@app.callback()
def _main() -> None:
    """HunterKit -- bounty hunter tooling. Run a subcommand, e.g. `draft`."""


@app.command()
def draft(
    finding: str = typer.Argument(..., help="Path to a finding .yaml or .json"),
    out: Optional[str] = typer.Option(None, "--out", "-o", help="Write report to this file"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print the prompt, don't call the LLM"),
):
    """Turn a raw finding into a program-ready report."""
    f = Finding.from_file(finding)

    if dry_run:
        system, user = report_draft.build_prompt(f)
        typer.echo("===== SYSTEM =====\n" + system)
        typer.echo("\n===== USER =====\n" + user)
        return

    report, issues, removed = report_draft.draft_checked(f)

    if out:
        Path(out).write_text(report, encoding="utf-8")
        typer.echo(f"Wrote report to {out}")
    else:
        typer.echo(report)
    if removed:
        typer.echo(f"Removed {removed} repro step(s) the drafter made up -- the PoC section is a [TODO] for your own steps.", err=True)
    if issues:
        typer.echo(f"NEEDS REVIEW: {len(issues)} item(s) not backed by the finding -- listed at the top of the report.", err=True)
    elif not removed:
        typer.echo("Check: no unbacked hosts, addresses, ports, commands, ids or versions found. Still read every line.", err=True)


@app.command()
def review(
    finding: str = typer.Argument(..., help="Path to a finding .yaml or .json"),
    scope: Optional[str] = typer.Option(None, "--scope", help="Path to a scope .txt to check against"),
    out: Optional[str] = typer.Option(None, "--out", "-o", help="Write review to this file"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print the prompt, don't call the LLM"),
):
    """Predict how a triager will close this finding, and what to fix first."""
    f = Finding.from_file(finding)
    scope_text = Path(scope).read_text(encoding="utf-8") if scope else None

    if dry_run:
        system, user = review_mod.build_prompt(f, scope_text)
        typer.echo("===== SYSTEM =====\n" + system)
        typer.echo("\n===== USER =====\n" + user)
        return

    result = review_mod.review(f, scope_text)

    if out:
        Path(out).write_text(result, encoding="utf-8")
        typer.echo(f"Wrote review to {out}")
    else:
        typer.echo(result)


if __name__ == "__main__":
    app()


@app.command()
def dedup(
    finding: str = typer.Argument(..., help="Path to a finding .yaml or .json"),
    top: int = typer.Option(3, "--top", help="How many closest matches to show"),
    program: Optional[str] = typer.Option(None, "--program", help="Only compare against this program reports"),
    explain: bool = typer.Option(False, "--explain", help="Ask the LLM to explain the top match (needs API key)"),
):
    """Check how common / duplicate-prone a finding is vs the public-report corpus."""
    f = Finding.from_file(finding)
    typer.echo(dedup_mod.render(f, top_k=top, program=program, explain=explain))
