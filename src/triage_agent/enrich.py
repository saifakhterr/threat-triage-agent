"""Computes derived risk signals from a FlowRecord.

These are pure, deterministic functions with no LLM involvement — they exist
so the agent's prompt can reason over named signals (e.g. "unencrypted
session") instead of re-deriving ratios and thresholds itself, and so those
derivations are independently testable.
"""

from __future__ import annotations

from triage_agent.models import EnrichedRecord, FlowRecord

IP_REPUTATION_HIGH_RISK_THRESHOLD = 0.7
FAILED_LOGIN_RATIO_HIGH_RISK_THRESHOLD = 0.5


def _failed_login_ratio(record: FlowRecord) -> float:
    if record.login_attempts == 0:
        return 1.0 if record.failed_logins > 0 else 0.0
    return min(record.failed_logins / record.login_attempts, 1.0)


def enrich_record(record: FlowRecord) -> EnrichedRecord:
    """Compute derived risk signals for a single FlowRecord."""
    failed_login_ratio = _failed_login_ratio(record)
    high_ip_reputation_risk = record.ip_reputation_score >= IP_REPUTATION_HIGH_RISK_THRESHOLD
    unencrypted = record.encryption_used == "None"
    excessive_failed_logins = failed_login_ratio >= FAILED_LOGIN_RATIO_HIGH_RISK_THRESHOLD

    risk_flags: list[str] = []
    if high_ip_reputation_risk:
        risk_flags.append("high_ip_reputation_risk")
    if unencrypted:
        risk_flags.append("unencrypted_session")
    if excessive_failed_logins:
        risk_flags.append("excessive_failed_logins")
    if record.unusual_time_access:
        risk_flags.append("unusual_time_access")

    return EnrichedRecord(
        record=record,
        failed_login_ratio=failed_login_ratio,
        high_ip_reputation_risk=high_ip_reputation_risk,
        unencrypted=unencrypted,
        excessive_failed_logins=excessive_failed_logins,
        risk_flags=risk_flags,
    )


def enrich_records(records: list[FlowRecord]) -> list[EnrichedRecord]:
    """Compute derived risk signals for a batch of FlowRecords."""
    return [enrich_record(record) for record in records]
