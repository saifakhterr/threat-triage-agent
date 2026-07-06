"""Typer CLI entrypoint: ingest -> enrich -> agent decisions -> report."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from triage_agent.agent import AgentConfig, AgentError, TriageAgent
from triage_agent.canned import DEFAULT_CANNED_RESPONSES_PATH
from triage_agent.enrich import enrich_records
from triage_agent.ingest import load_flow_records
from triage_agent.report import (
    build_incident_reports,
    format_summary,
    save_markdown_report,
    save_summary_json,
    summarize,
)

app = typer.Typer(add_completion=False)

DEFAULT_DEMO_LIMIT = 50
DEFAULT_CSV_PATH = Path("cybersecurity_intrusion_data.csv")
DEFAULT_REPORT_PATH = Path("reports/summary.json")
DEFAULT_MARKDOWN_REPORT_PATH = Path("reports/summary.md")


@app.command()
def run(
    csv_path: Annotated[Path, typer.Option("--csv", help="Path to cybersecurity_intrusion_data.csv")] = (
        DEFAULT_CSV_PATH
    ),
    limit: Annotated[
        int, typer.Option("--limit", help="Number of records to triage (ignored if --all is set)")
    ] = DEFAULT_DEMO_LIMIT,
    all_records: Annotated[bool, typer.Option("--all", help="Process the entire dataset, ignoring --limit")] = False,
    offline: Annotated[
        bool, typer.Option("--offline", help="Run fully offline using canned/stubbed responses, no API calls")
    ] = False,
    record_live: Annotated[
        bool,
        typer.Option(
            "--record", help="While running online, save each decision to data/canned_responses.json for replay"
        ),
    ] = False,
    output: Annotated[Path, typer.Option("--output", help="Where to save the JSON report summary")] = (
        DEFAULT_REPORT_PATH
    ),
    markdown_output: Annotated[
        Path, typer.Option("--markdown-output", help="Where to save the Markdown report")
    ] = DEFAULT_MARKDOWN_REPORT_PATH,
) -> None:
    """Ingest flow records, run the triage agent over them, and report accuracy against ground truth."""
    effective_limit = None if all_records else limit

    result = load_flow_records(csv_path, limit=effective_limit)
    if result.errors:
        typer.echo(f"Warning: skipped {len(result.errors)} malformed row(s):", err=True)
        for error in result.errors[:10]:
            typer.echo(f"  line {error.line_number} ({error.session_id}): {error.error}", err=True)

    if not result.records:
        typer.echo("No valid records to triage.", err=True)
        raise typer.Exit(code=1)

    enriched_records = enrich_records(result.records)

    config = AgentConfig.from_env()
    try:
        agent = TriageAgent(
            config,
            offline=offline,
            canned_responses_path=DEFAULT_CANNED_RESPONSES_PATH,
            record_live_responses=record_live,
        )
    except AgentError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from None

    decisions = []
    for i, enriched in enumerate(enriched_records, start=1):
        try:
            decisions.append(agent.decide(enriched))
        except AgentError as exc:
            typer.echo(f"Error triaging {enriched.record.session_id}: {exc}", err=True)
            raise typer.Exit(code=1) from None
        if not offline and i % 10 == 0:
            typer.echo(f"  ...triaged {i}/{len(enriched_records)}", err=True)

    reports = build_incident_reports(decisions, result.records)
    summary = summarize(reports)

    typer.echo(format_summary(summary))
    save_summary_json(summary, output)
    save_markdown_report(summary, reports, markdown_output)
    typer.echo(f"\nFull report saved to {output} and {markdown_output}")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
