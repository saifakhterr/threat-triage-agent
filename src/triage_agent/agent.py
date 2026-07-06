"""The triage agent: builds the per-record prompt and runs the tool-use decision.

In online mode this calls the Anthropic API once per record with
tool_choice forcing exactly one of the four decision tools. In --offline
mode (see canned.py) no network call is made at all.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import anthropic
from dotenv import load_dotenv

from triage_agent.canned import (
    DEFAULT_CANNED_RESPONSES_PATH,
    get_offline_response,
    load_canned_responses,
    record_response,
)
from triage_agent.models import Decision, EnrichedRecord
from triage_agent.tools import TOOL_SCHEMAS, ToolValidationError, validate_tool_input

DEFAULT_MODEL = "claude-sonnet-4-6"
MAX_RETRIES = 3
RETRY_BACKOFF_SECONDS = 2.0

SYSTEM_PROMPT = """\
You are an autonomous security triage agent for network-flow sessions. For \
each session you are given raw flow features plus derived risk signals. \
Reason over the evidence, then commit to exactly one decision by calling \
one of the four available tools:

- escalate: confirmed or high-likelihood attack, needs human analyst review now.
- auto_close: benign, no action needed.
- request_more_info: evidence is genuinely ambiguous -- defer rather than guess.
- recommend_quarantine: a RECOMMENDATION only (you never execute infrastructure \
actions) that the session's source be isolated pending analyst confirmation.

Weigh these signals: ip_reputation_score (0-1, higher is worse), whether the \
session was unencrypted, the failed_logins-to-login_attempts ratio, and \
unusual_time_access. No single signal is automatically disqualifying -- reason \
about the combination. Always give a numeric confidence (0-100) and a concise, \
specific justification citing the actual signals that drove your decision.
"""


class AgentError(RuntimeError):
    """Raised when the agent cannot produce a valid decision (API failure or malformed tool call)."""


class AgentConfig:
    """Runtime configuration for the agent, loaded from environment/.env."""

    def __init__(self, model: str, api_key: str | None) -> None:
        self.model = model
        self.api_key = api_key

    @classmethod
    def from_env(cls) -> "AgentConfig":
        load_dotenv()
        model = os.environ.get("ANTHROPIC_MODEL", DEFAULT_MODEL)
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        return cls(model=model, api_key=api_key)


def build_user_message(enriched: EnrichedRecord) -> str:
    record = enriched.record
    return f"""\
Session: {record.session_id}
Raw flow features:
- protocol_type: {record.protocol_type}
- network_packet_size: {record.network_packet_size}
- login_attempts: {record.login_attempts}
- failed_logins: {record.failed_logins}
- session_duration: {record.session_duration:.2f}
- encryption_used: {record.encryption_used}
- ip_reputation_score: {record.ip_reputation_score:.4f}
- browser_type: {record.browser_type}
- unusual_time_access: {record.unusual_time_access}

Derived risk signals:
- failed_login_ratio: {enriched.failed_login_ratio:.2f}
- high_ip_reputation_risk: {enriched.high_ip_reputation_risk}
- unencrypted: {enriched.unencrypted}
- excessive_failed_logins: {enriched.excessive_failed_logins}
- risk_flags: {enriched.risk_flags or "none"}

Decide how to triage this session by calling exactly one tool.
"""


class TriageAgent:
    """Runs the per-record triage decision, online (Anthropic API) or offline (canned fixtures)."""

    def __init__(
        self,
        config: AgentConfig,
        offline: bool,
        canned_responses_path: Path = DEFAULT_CANNED_RESPONSES_PATH,
        record_live_responses: bool = False,
    ) -> None:
        self._config = config
        self._offline = offline
        self._canned_responses_path = canned_responses_path
        self._record_live_responses = record_live_responses
        self._canned = load_canned_responses(canned_responses_path) if offline else {}
        self._client: anthropic.Anthropic | None = None

        if not offline:
            if not config.api_key:
                raise AgentError(
                    "ANTHROPIC_API_KEY is not set. Set it in .env, or pass --offline to run without the API."
                )
            self._client = anthropic.Anthropic(api_key=config.api_key)

    def decide(self, enriched: EnrichedRecord) -> Decision:
        session_id = enriched.record.session_id

        if self._offline:
            canned = get_offline_response(enriched, self._canned)
            validate_tool_input(canned.tool_name, canned.tool_input)
            return Decision(
                session_id=session_id,
                tool_name=canned.tool_name,
                confidence=int(canned.tool_input["confidence"]),
                justification=str(canned.tool_input["justification"]),
                raw_tool_input=canned.tool_input,
            )

        tool_name, tool_input = self._call_api(enriched)
        validate_tool_input(tool_name, tool_input)

        if self._record_live_responses:
            record_response(session_id, tool_name, tool_input, self._canned_responses_path)  # type: ignore[arg-type]

        return Decision(
            session_id=session_id,
            tool_name=tool_name,  # type: ignore[arg-type]
            confidence=int(str(tool_input["confidence"])),
            justification=str(tool_input["justification"]),
            raw_tool_input=tool_input,
        )

    def _call_api(self, enriched: EnrichedRecord) -> tuple[str, dict[str, object]]:
        assert self._client is not None
        user_message = build_user_message(enriched)

        last_error: Exception | None = None
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                response = self._client.messages.create(  # type: ignore[call-overload]
                    model=self._config.model,
                    max_tokens=1024,
                    system=SYSTEM_PROMPT,
                    tools=TOOL_SCHEMAS,
                    tool_choice={"type": "any"},
                    messages=[{"role": "user", "content": user_message}],
                )
                for block in response.content:
                    if block.type == "tool_use":
                        return block.name, dict(block.input)
                raise AgentError(
                    f"Model response for {enriched.record.session_id} contained no tool_use block."
                )
            except (anthropic.APIConnectionError, anthropic.RateLimitError, anthropic.APIStatusError) as exc:
                last_error = exc
                if attempt < MAX_RETRIES:
                    time.sleep(RETRY_BACKOFF_SECONDS * attempt)
                    continue
                raise AgentError(
                    f"API call failed for session {enriched.record.session_id} after {MAX_RETRIES} attempts: {exc}"
                ) from exc
            except ToolValidationError as exc:
                raise AgentError(f"Model returned an invalid tool call for {enriched.record.session_id}: {exc}") from exc

        raise AgentError(f"Unreachable: exhausted retries for {enriched.record.session_id}") from last_error
