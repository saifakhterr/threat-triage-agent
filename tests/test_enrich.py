from triage_agent.enrich import enrich_record, enrich_records
from triage_agent.models import FlowRecord


def _make_record(**overrides: object) -> FlowRecord:
    defaults: dict[str, object] = dict(
        session_id="SID_00001",
        network_packet_size=599,
        protocol_type="TCP",
        login_attempts=4,
        session_duration=492.98,
        encryption_used="AES",
        ip_reputation_score=0.2,
        failed_logins=1,
        browser_type="Edge",
        unusual_time_access=False,
        attack_detected=0,
    )
    defaults.update(overrides)
    return FlowRecord(**defaults)  # type: ignore[arg-type]


def test_low_risk_record_has_no_flags() -> None:
    record = _make_record()
    enriched = enrich_record(record)
    assert enriched.risk_flags == []
    assert enriched.high_ip_reputation_risk is False
    assert enriched.unencrypted is False
    assert enriched.excessive_failed_logins is False


def test_high_ip_reputation_flagged() -> None:
    enriched = enrich_record(_make_record(ip_reputation_score=0.9))
    assert enriched.high_ip_reputation_risk is True
    assert "high_ip_reputation_risk" in enriched.risk_flags


def test_unencrypted_flagged() -> None:
    enriched = enrich_record(_make_record(encryption_used="None"))
    assert enriched.unencrypted is True
    assert "unencrypted_session" in enriched.risk_flags


def test_excessive_failed_logins_flagged() -> None:
    enriched = enrich_record(_make_record(login_attempts=4, failed_logins=3))
    assert enriched.failed_login_ratio == 0.75
    assert enriched.excessive_failed_logins is True
    assert "excessive_failed_logins" in enriched.risk_flags


def test_unusual_time_access_flagged() -> None:
    enriched = enrich_record(_make_record(unusual_time_access=True))
    assert "unusual_time_access" in enriched.risk_flags


def test_zero_login_attempts_with_failed_logins_treated_as_full_ratio() -> None:
    enriched = enrich_record(_make_record(login_attempts=0, failed_logins=2))
    assert enriched.failed_login_ratio == 1.0


def test_zero_login_attempts_and_zero_failed_logins_is_zero_ratio() -> None:
    enriched = enrich_record(_make_record(login_attempts=0, failed_logins=0))
    assert enriched.failed_login_ratio == 0.0


def test_enrich_records_batch() -> None:
    records = [_make_record(), _make_record(session_id="SID_00002", ip_reputation_score=0.9)]
    enriched = enrich_records(records)
    assert len(enriched) == 2
    assert enriched[1].high_ip_reputation_risk is True
