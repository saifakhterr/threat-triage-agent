"""JSON tool schemas for the agent's decision tools, plus typed parsers for their inputs.

The agent never executes infrastructure actions directly — even
recommend_quarantine is a recommendation captured in the report, not an
action taken against real infrastructure.
"""

from __future__ import annotations

from typing import Any, TypedDict

from triage_agent.models import ToolName

_CONFIDENCE_FIELD: dict[str, Any] = {
    "type": "integer",
    "minimum": 0,
    "maximum": 100,
    "description": "Confidence (0-100) that this decision is correct.",
}
_JUSTIFICATION_FIELD: dict[str, Any] = {
    "type": "string",
    "description": "A concise written justification citing the specific flow signals that drove this decision.",
}

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "escalate",
        "description": (
            "Escalate this session as a confirmed or high-likelihood attack "
            "requiring immediate human security analyst review."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "confidence": _CONFIDENCE_FIELD,
                "justification": _JUSTIFICATION_FIELD,
                "severity": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                    "description": "Severity of the suspected attack.",
                },
                "key_indicators": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "The specific signals that drove this escalation.",
                },
            },
            "required": ["confidence", "justification", "severity", "key_indicators"],
        },
    },
    {
        "name": "auto_close",
        "description": "Close this session as benign with no further action needed.",
        "input_schema": {
            "type": "object",
            "properties": {
                "confidence": _CONFIDENCE_FIELD,
                "justification": _JUSTIFICATION_FIELD,
            },
            "required": ["confidence", "justification"],
        },
    },
    {
        "name": "request_more_info",
        "description": (
            "Defer the decision because the available flow features are "
            "insufficient or too ambiguous to confidently classify as attack "
            "or benign. Use this instead of guessing."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "confidence": _CONFIDENCE_FIELD,
                "justification": _JUSTIFICATION_FIELD,
                "missing_context": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "What additional context would resolve the ambiguity.",
                },
            },
            "required": ["confidence", "justification", "missing_context"],
        },
    },
    {
        "name": "recommend_quarantine",
        "description": (
            "Recommend (do not execute) network quarantine/isolation of the "
            "session's source as a precaution, pending analyst confirmation. "
            "This is a recommendation only -- no infrastructure action is taken."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "confidence": _CONFIDENCE_FIELD,
                "justification": _JUSTIFICATION_FIELD,
                "recommended_action": {
                    "type": "string",
                    "description": "The specific quarantine/isolation action recommended to the analyst.",
                },
            },
            "required": ["confidence", "justification", "recommended_action"],
        },
    },
]

TOOL_NAMES: list[ToolName] = ["escalate", "auto_close", "request_more_info", "recommend_quarantine"]

# Tools whose invocation constitutes a committal "predicted attack" call for
# scoring purposes against the ground-truth label.
ATTACK_PREDICTING_TOOLS: frozenset[ToolName] = frozenset({"escalate", "recommend_quarantine"})
BENIGN_PREDICTING_TOOLS: frozenset[ToolName] = frozenset({"auto_close"})
ABSTAINING_TOOLS: frozenset[ToolName] = frozenset({"request_more_info"})


class ToolValidationError(ValueError):
    """Raised when a tool_use input from the model fails required-field validation."""


def validate_tool_input(tool_name: str, tool_input: dict[str, Any]) -> None:
    """Validate that tool_input carries the required fields for tool_name.

    Raises ToolValidationError with a message describing what's missing or
    malformed. This guards against the model emitting a malformed tool call.
    """
    if tool_name not in TOOL_NAMES:
        raise ToolValidationError(f"Unknown tool name: {tool_name!r}")

    schema = next(s for s in TOOL_SCHEMAS if s["name"] == tool_name)
    required_fields: list[str] = schema["input_schema"]["required"]
    missing = [field for field in required_fields if field not in tool_input]
    if missing:
        raise ToolValidationError(f"Tool {tool_name!r} input missing required fields: {missing}")

    confidence = tool_input["confidence"]
    if not isinstance(confidence, int) or not (0 <= confidence <= 100):
        raise ToolValidationError(f"Tool {tool_name!r} confidence must be an int in [0, 100], got {confidence!r}")

    justification = tool_input["justification"]
    if not isinstance(justification, str) or not justification.strip():
        raise ToolValidationError(f"Tool {tool_name!r} justification must be a non-empty string")


def predicted_attack(tool_name: ToolName) -> bool | None:
    """Map a tool call to a predicted attack label for scoring.

    Returns True (predicted attack), False (predicted benign), or None
    (abstained -- excluded from accuracy scoring).
    """
    if tool_name in ATTACK_PREDICTING_TOOLS:
        return True
    if tool_name in BENIGN_PREDICTING_TOOLS:
        return False
    return None


class EscalateInput(TypedDict):
    confidence: int
    justification: str
    severity: str
    key_indicators: list[str]


class AutoCloseInput(TypedDict):
    confidence: int
    justification: str


class RequestMoreInfoInput(TypedDict):
    confidence: int
    justification: str
    missing_context: list[str]


class RecommendQuarantineInput(TypedDict):
    confidence: int
    justification: str
    recommended_action: str
