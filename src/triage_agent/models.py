"""Typed data models shared across the ingest, enrich, agent, and report stages."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Protocol = Literal["TCP", "UDP", "ICMP"]
Encryption = Literal["AES", "DES", "None"]
Browser = Literal["Chrome", "Edge", "Firefox", "Safari", "Unknown"]
ToolName = Literal["escalate", "auto_close", "request_more_info", "recommend_quarantine"]


class FlowRecord(BaseModel):
    """A single validated row from cybersecurity_intrusion_data.csv."""

    session_id: str
    network_packet_size: int
    protocol_type: Protocol
    login_attempts: int = Field(ge=0)
    session_duration: float = Field(ge=0)
    encryption_used: Encryption
    ip_reputation_score: float = Field(ge=0, le=1)
    failed_logins: int = Field(ge=0)
    browser_type: Browser
    unusual_time_access: bool
    attack_detected: int = Field(ge=0, le=1)


class EnrichedRecord(BaseModel):
    """A FlowRecord plus derived risk signals computed by enrich.py."""

    record: FlowRecord
    failed_login_ratio: float
    high_ip_reputation_risk: bool
    unencrypted: bool
    excessive_failed_logins: bool
    risk_flags: list[str]


class IngestError(BaseModel):
    """A single row that failed validation during CSV ingestion."""

    line_number: int
    session_id: str | None
    error: str


class Decision(BaseModel):
    """The agent's tool-use decision for one record."""

    session_id: str
    tool_name: ToolName
    confidence: int = Field(ge=0, le=100)
    justification: str
    raw_tool_input: dict[str, object]


class IncidentReport(BaseModel):
    """Structured incident summary produced for a single decision."""

    session_id: str
    decision: Decision
    predicted_attack: bool | None
    """True/False for committal decisions, None for request_more_info (abstention)."""
    actual_attack: bool
