"""Reads cybersecurity_intrusion_data.csv into validated FlowRecord objects.

Malformed rows (bad types, out-of-range values, unrecognized categories) are
skipped and collected as IngestError entries rather than aborting the run.
"""

from __future__ import annotations

import csv
from pathlib import Path

from pydantic import ValidationError

from triage_agent.models import FlowRecord, IngestError

REQUIRED_COLUMNS = {
    "session_id",
    "network_packet_size",
    "protocol_type",
    "login_attempts",
    "session_duration",
    "encryption_used",
    "ip_reputation_score",
    "failed_logins",
    "browser_type",
    "unusual_time_access",
    "attack_detected",
}


class IngestResult:
    """Outcome of an ingestion run: successfully parsed records plus any errors."""

    def __init__(self, records: list[FlowRecord], errors: list[IngestError]) -> None:
        self.records = records
        self.errors = errors


def _row_to_record(row: dict[str, str], line_number: int) -> FlowRecord:
    return FlowRecord(
        session_id=row["session_id"],
        network_packet_size=int(row["network_packet_size"]),
        protocol_type=row["protocol_type"],  # type: ignore[arg-type]
        login_attempts=int(row["login_attempts"]),
        session_duration=float(row["session_duration"]),
        encryption_used=row["encryption_used"],  # type: ignore[arg-type]
        ip_reputation_score=float(row["ip_reputation_score"]),
        failed_logins=int(row["failed_logins"]),
        browser_type=row["browser_type"],  # type: ignore[arg-type]
        unusual_time_access=row["unusual_time_access"] == "1",
        attack_detected=int(row["attack_detected"]),
    )


def load_flow_records(csv_path: Path, limit: int | None = None) -> IngestResult:
    """Parse the CSV at csv_path into FlowRecords, stopping after `limit` valid rows.

    limit=None reads the entire file. Rows that fail validation are recorded
    in IngestResult.errors and do not count toward the limit.
    """
    if not csv_path.exists():
        raise FileNotFoundError(f"CSV file not found: {csv_path}")

    records: list[FlowRecord] = []
    errors: list[IngestError] = []

    with csv_path.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None or not REQUIRED_COLUMNS.issubset(reader.fieldnames):
            missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])
            raise ValueError(f"CSV is missing required columns: {sorted(missing)}")

        for line_number, row in enumerate(reader, start=2):  # header is line 1
            if limit is not None and len(records) >= limit:
                break
            try:
                records.append(_row_to_record(row, line_number))
            except (ValidationError, ValueError, KeyError, TypeError) as exc:
                errors.append(
                    IngestError(
                        line_number=line_number,
                        session_id=row.get("session_id"),
                        error=str(exc),
                    )
                )

    return IngestResult(records=records, errors=errors)
