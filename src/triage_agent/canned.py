"""Offline mode: record-and-replay fixtures for the agent's tool-use decisions.

A real (--offline is off) run against a small --limit can populate
data/canned_responses.json, keyed by session_id, via record_response().
--offline mode replays those exact recorded decisions. For any session_id
not present in the fixture file (e.g. running --all offline without having
recorded every record), a deterministic rule-based stub takes over so the
full pipeline still runs end-to-end with no network access.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from triage_agent.models import EnrichedRecord, ToolName

DEFAULT_CANNED_RESPONSES_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "canned_responses.json"


class CannedResponse:
    """A recorded or stubbed tool-use decision for one session."""

    def __init__(self, tool_name: ToolName, tool_input: dict[str, Any]) -> None:
        self.tool_name = tool_name
        self.tool_input = tool_input


def load_canned_responses(path: Path = DEFAULT_CANNED_RESPONSES_PATH) -> dict[str, CannedResponse]:
    """Load recorded responses from disk. Returns an empty dict if the file doesn't exist yet."""
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {
        session_id: CannedResponse(tool_name=entry["tool_name"], tool_input=entry["tool_input"])
        for session_id, entry in raw.items()
    }


def record_response(
    session_id: str,
    tool_name: ToolName,
    tool_input: dict[str, Any],
    path: Path = DEFAULT_CANNED_RESPONSES_PATH,
) -> None:
    """Append/update one session's decision in the fixture file on disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    existing: dict[str, Any] = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    existing[session_id] = {"tool_name": tool_name, "tool_input": tool_input}
    path.write_text(json.dumps(existing, indent=2, sort_keys=True), encoding="utf-8")


def stub_response(enriched: EnrichedRecord) -> CannedResponse:
    """Deterministic rule-based fallback decision, used when no fixture is recorded for a session_id."""
    flags = set(enriched.risk_flags)

    if "excessive_failed_logins" in flags and "high_ip_reputation_risk" in flags:
        return CannedResponse(
            "escalate",
            {
                "confidence": 90,
                "justification": (
                    "Excessive failed logins combined with a high IP reputation risk score "
                    "strongly indicate a credential-stuffing or brute-force attack."
                ),
                "severity": "high",
                "key_indicators": sorted(flags),
            },
        )

    if "high_ip_reputation_risk" in flags or ("unencrypted_session" in flags and "unusual_time_access" in flags):
        return CannedResponse(
            "recommend_quarantine",
            {
                "confidence": 70,
                "justification": (
                    "Elevated risk signals present but not conclusive enough to escalate outright; "
                    "recommend precautionary quarantine pending analyst review."
                ),
                "recommended_action": "Isolate source pending manual review of session context.",
            },
        )

    if not flags:
        return CannedResponse(
            "auto_close",
            {
                "confidence": 85,
                "justification": "No risk signals present across IP reputation, encryption, login, or timing checks.",
            },
        )

    return CannedResponse(
        "request_more_info",
        {
            "confidence": 40,
            "justification": (
                f"Ambiguous risk profile ({', '.join(sorted(flags))}); insufficient signal to commit to a verdict."
            ),
            "missing_context": ["source IP geolocation/history", "destination service sensitivity"],
        },
    )


def get_offline_response(
    enriched: EnrichedRecord,
    canned: dict[str, CannedResponse],
) -> CannedResponse:
    """Return the recorded response for this session_id, or a stub if none was recorded."""
    session_id = enriched.record.session_id
    if session_id in canned:
        return canned[session_id]
    return stub_response(enriched)
