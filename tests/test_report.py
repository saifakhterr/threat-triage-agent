from pathlib import Path

from triage_agent.models import Decision, FlowRecord
from triage_agent.report import build_incident_reports, save_summary_json, summarize


def _make_record(session_id: str, attack_detected: int) -> FlowRecord:
    return FlowRecord(
        session_id=session_id,
        network_packet_size=500,
        protocol_type="TCP",
        login_attempts=3,
        session_duration=100.0,
        encryption_used="AES",
        ip_reputation_score=0.1,
        failed_logins=0,
        browser_type="Chrome",
        unusual_time_access=False,
        attack_detected=attack_detected,
    )


def _make_decision(session_id: str, tool_name: str) -> Decision:
    return Decision(
        session_id=session_id,
        tool_name=tool_name,  # type: ignore[arg-type]
        confidence=80,
        justification="test",
        raw_tool_input={"confidence": 80, "justification": "test"},
    )


def test_confusion_matrix_and_agreement() -> None:
    records = [
        _make_record("S1", attack_detected=1),  # true positive (escalate)
        _make_record("S2", attack_detected=0),  # true negative (auto_close)
        _make_record("S3", attack_detected=0),  # false positive (escalate)
        _make_record("S4", attack_detected=1),  # false negative (auto_close)
        _make_record("S5", attack_detected=1),  # abstention, excluded
    ]
    decisions = [
        _make_decision("S1", "escalate"),
        _make_decision("S2", "auto_close"),
        _make_decision("S3", "recommend_quarantine"),
        _make_decision("S4", "auto_close"),
        _make_decision("S5", "request_more_info"),
    ]

    reports = build_incident_reports(decisions, records)
    summary = summarize(reports)

    assert summary.total_records == 5
    assert summary.committal_count == 4
    assert summary.abstention_count == 1
    assert summary.abstention_rate_pct == 20.0
    assert summary.confusion.true_positives == 1
    assert summary.confusion.true_negatives == 1
    assert summary.confusion.false_positives == 1
    assert summary.confusion.false_negatives == 1
    assert summary.confusion.agreement_pct == 50.0
    assert summary.false_positive_session_ids == ["S3"]
    assert summary.false_negative_session_ids == ["S4"]


def test_all_abstentions_gives_zero_agreement_and_full_abstention_rate() -> None:
    records = [_make_record("S1", attack_detected=1)]
    decisions = [_make_decision("S1", "request_more_info")]

    summary = summarize(build_incident_reports(decisions, records))

    assert summary.committal_count == 0
    assert summary.confusion.agreement_pct == 0.0
    assert summary.abstention_rate_pct == 100.0


def test_build_incident_reports_missing_record_raises() -> None:
    decisions = [_make_decision("MISSING", "auto_close")]
    try:
        build_incident_reports(decisions, [])
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_save_summary_json(tmp_path: Path) -> None:
    records = [_make_record("S1", attack_detected=1)]
    decisions = [_make_decision("S1", "escalate")]
    summary = summarize(build_incident_reports(decisions, records))

    out_path = tmp_path / "reports" / "summary.json"
    save_summary_json(summary, out_path)

    assert out_path.exists()
    assert "agreement_pct" in out_path.read_text(encoding="utf-8")
