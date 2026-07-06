"""Scores agent decisions against the ground-truth attack_detected label.

Headline metrics:
- agreement %: over committal decisions only (escalate/recommend_quarantine
  vs. auto_close), the fraction that matches the ground-truth label.
- confusion matrix: TP/TN/FP/FN over those same committal decisions.
- abstention rate: % of records deferred via request_more_info, reported
  separately and excluded from the accuracy math above.
"""

from __future__ import annotations

import json
from pathlib import Path

from triage_agent.models import Decision, FlowRecord, IncidentReport
from triage_agent.tools import predicted_attack


class ConfusionMatrix:
    """TP/TN/FP/FN counts over committal (non-abstaining) decisions."""

    def __init__(self, true_positives: int, true_negatives: int, false_positives: int, false_negatives: int) -> None:
        self.true_positives = true_positives
        self.true_negatives = true_negatives
        self.false_positives = false_positives
        self.false_negatives = false_negatives

    @property
    def total(self) -> int:
        return self.true_positives + self.true_negatives + self.false_positives + self.false_negatives

    @property
    def agreement_pct(self) -> float:
        if self.total == 0:
            return 0.0
        return 100.0 * (self.true_positives + self.true_negatives) / self.total


class ReportSummary:
    """The full scoring summary for one triage run."""

    def __init__(
        self,
        total_records: int,
        committal_count: int,
        abstention_count: int,
        confusion: ConfusionMatrix,
        false_positive_session_ids: list[str],
        false_negative_session_ids: list[str],
    ) -> None:
        self.total_records = total_records
        self.committal_count = committal_count
        self.abstention_count = abstention_count
        self.confusion = confusion
        self.false_positive_session_ids = false_positive_session_ids
        self.false_negative_session_ids = false_negative_session_ids

    @property
    def abstention_rate_pct(self) -> float:
        if self.total_records == 0:
            return 0.0
        return 100.0 * self.abstention_count / self.total_records

    def to_dict(self) -> dict[str, object]:
        return {
            "total_records": self.total_records,
            "committal_count": self.committal_count,
            "abstention_count": self.abstention_count,
            "abstention_rate_pct": round(self.abstention_rate_pct, 2),
            "agreement_pct": round(self.confusion.agreement_pct, 2),
            "confusion_matrix": {
                "true_positives": self.confusion.true_positives,
                "true_negatives": self.confusion.true_negatives,
                "false_positives": self.confusion.false_positives,
                "false_negatives": self.confusion.false_negatives,
            },
            "false_positive_session_ids": self.false_positive_session_ids,
            "false_negative_session_ids": self.false_negative_session_ids,
        }


def build_incident_reports(decisions: list[Decision], records: list[FlowRecord]) -> list[IncidentReport]:
    """Pair each decision with its record's ground truth to build incident reports."""
    records_by_id = {record.session_id: record for record in records}
    reports: list[IncidentReport] = []
    for decision in decisions:
        record = records_by_id.get(decision.session_id)
        if record is None:
            raise ValueError(f"No matching FlowRecord for decision on session {decision.session_id!r}")
        reports.append(
            IncidentReport(
                session_id=decision.session_id,
                decision=decision,
                predicted_attack=predicted_attack(decision.tool_name),
                actual_attack=bool(record.attack_detected),
            )
        )
    return reports


def summarize(reports: list[IncidentReport]) -> ReportSummary:
    """Compute the confusion matrix, agreement %, and abstention rate over a set of incident reports."""
    tp = tn = fp = fn = 0
    abstentions = 0
    false_positive_ids: list[str] = []
    false_negative_ids: list[str] = []

    for report in reports:
        if report.predicted_attack is None:
            abstentions += 1
            continue
        if report.predicted_attack and report.actual_attack:
            tp += 1
        elif not report.predicted_attack and not report.actual_attack:
            tn += 1
        elif report.predicted_attack and not report.actual_attack:
            fp += 1
            false_positive_ids.append(report.session_id)
        else:
            fn += 1
            false_negative_ids.append(report.session_id)

    confusion = ConfusionMatrix(true_positives=tp, true_negatives=tn, false_positives=fp, false_negatives=fn)
    return ReportSummary(
        total_records=len(reports),
        committal_count=confusion.total,
        abstention_count=abstentions,
        confusion=confusion,
        false_positive_session_ids=false_positive_ids,
        false_negative_session_ids=false_negative_ids,
    )


def format_summary(summary: ReportSummary) -> str:
    """Human-readable summary for console output."""
    c = summary.confusion
    lines = [
        "=== Triage Agent Report ===",
        f"Total records:        {summary.total_records}",
        f"Committal decisions:  {summary.committal_count}",
        f"Abstentions (defer):  {summary.abstention_count} ({summary.abstention_rate_pct:.1f}%)",
        "",
        f"Agreement (committal only): {c.agreement_pct:.1f}%",
        "Confusion matrix (committal decisions):",
        f"  True positives  (escalated/quarantined a real attack): {c.true_positives}",
        f"  True negatives  (closed a benign flow):                {c.true_negatives}",
        f"  False positives (escalated/quarantined a benign flow): {c.false_positives}",
        f"  False negatives (closed a real attack):                {c.false_negatives}",
    ]
    return "\n".join(lines)


def save_summary_json(summary: ReportSummary, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(summary.to_dict(), indent=2), encoding="utf-8")


_JUSTIFICATION_EXCERPT_LENGTH = 140


def _excerpt(text: str, max_length: int = _JUSTIFICATION_EXCERPT_LENGTH) -> str:
    text = " ".join(text.split())
    if len(text) <= max_length:
        return text
    return text[: max_length - 1].rstrip() + "…"


def _escape_pipe(text: str) -> str:
    return text.replace("|", "\\|")


def render_markdown_report(summary: ReportSummary, reports: list[IncidentReport]) -> str:
    """Render a plain, readable Markdown report: aggregate stats plus a per-session table."""
    c = summary.confusion
    lines = [
        "# Triage Agent Report",
        "",
        "## Summary",
        "",
        f"- Total records: {summary.total_records}",
        f"- Committal decisions: {summary.committal_count}",
        f"- Abstentions (deferred): {summary.abstention_count} ({summary.abstention_rate_pct:.1f}%)",
        f"- Agreement, over committal decisions only: {c.agreement_pct:.1f}%",
        "",
        "## Confusion matrix",
        "",
        "Committal decisions only (abstentions excluded).",
        "",
        "| | Predicted attack | Predicted benign |",
        "|---|---|---|",
        f"| Actual attack | {c.true_positives} (true positive) | {c.false_negatives} (false negative) |",
        f"| Actual benign | {c.false_positives} (false positive) | {c.true_negatives} (true negative) |",
        "",
        "## Session detail",
        "",
        "| Session | Ground truth | Decision | Confidence | Justification |",
        "|---|---|---|---|---|",
    ]

    for report in reports:
        ground_truth = "Attack" if report.actual_attack else "Benign"
        justification = _escape_pipe(_excerpt(report.decision.justification))
        lines.append(
            f"| {report.session_id} | {ground_truth} | {report.decision.tool_name} "
            f"| {report.decision.confidence} | {justification} |"
        )

    lines.append("")
    return "\n".join(lines)


def save_markdown_report(summary: ReportSummary, reports: list[IncidentReport], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown_report(summary, reports), encoding="utf-8")
