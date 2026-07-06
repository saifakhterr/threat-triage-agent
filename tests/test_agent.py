from pathlib import Path

import pytest

from triage_agent.agent import AgentConfig, AgentError, TriageAgent
from triage_agent.canned import record_response
from triage_agent.enrich import enrich_record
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


def test_offline_agent_uses_recorded_fixture(tmp_path: Path) -> None:
    fixtures_path = tmp_path / "canned.json"
    record_response(
        "SID_00001",
        "escalate",
        {
            "confidence": 95,
            "justification": "Recorded fixture for this exact session.",
            "severity": "critical",
            "key_indicators": ["test"],
        },
        path=fixtures_path,
    )
    config = AgentConfig(model="claude-sonnet-4-6", api_key=None)
    agent = TriageAgent(config, offline=True, canned_responses_path=fixtures_path)

    enriched = enrich_record(_make_record())
    decision = agent.decide(enriched)

    assert decision.tool_name == "escalate"
    assert decision.confidence == 95
    assert decision.session_id == "SID_00001"


def test_offline_agent_falls_back_to_stub_for_unrecorded_session(tmp_path: Path) -> None:
    fixtures_path = tmp_path / "canned.json"
    config = AgentConfig(model="claude-sonnet-4-6", api_key=None)
    agent = TriageAgent(config, offline=True, canned_responses_path=fixtures_path)

    clean_record = enrich_record(_make_record(session_id="SID_UNSEEN"))
    decision = agent.decide(clean_record)

    assert decision.tool_name == "auto_close"


def test_offline_agent_stub_escalates_high_risk_session(tmp_path: Path) -> None:
    config = AgentConfig(model="claude-sonnet-4-6", api_key=None)
    agent = TriageAgent(config, offline=True, canned_responses_path=tmp_path / "canned.json")

    risky_record = enrich_record(
        _make_record(
            session_id="SID_RISKY",
            ip_reputation_score=0.95,
            login_attempts=4,
            failed_logins=4,
        )
    )
    decision = agent.decide(risky_record)

    assert decision.tool_name == "escalate"


def test_online_agent_requires_api_key() -> None:
    config = AgentConfig(model="claude-sonnet-4-6", api_key=None)
    with pytest.raises(AgentError, match="ANTHROPIC_API_KEY"):
        TriageAgent(config, offline=False)


def test_agent_config_default_model_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # load_dotenv() walks up from the caller's directory looking for a .env file, ignoring cwd,
    # so it would otherwise pick up this repo's real .env -- stub it out to isolate the test.
    monkeypatch.setattr("triage_agent.agent.load_dotenv", lambda: None)
    monkeypatch.delenv("ANTHROPIC_MODEL", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    config = AgentConfig.from_env()
    assert config.model == "claude-sonnet-4-6"
    assert config.api_key is None
