import pytest

from triage_agent.tools import (
    TOOL_NAMES,
    TOOL_SCHEMAS,
    ToolValidationError,
    predicted_attack,
    validate_tool_input,
)


def test_tool_schemas_cover_all_four_tools() -> None:
    names = {schema["name"] for schema in TOOL_SCHEMAS}
    assert names == set(TOOL_NAMES)
    assert len(TOOL_SCHEMAS) == 4


def test_every_schema_requires_confidence_and_justification() -> None:
    for schema in TOOL_SCHEMAS:
        required = schema["input_schema"]["required"]
        assert "confidence" in required
        assert "justification" in required


def test_validate_tool_input_accepts_valid_auto_close() -> None:
    validate_tool_input("auto_close", {"confidence": 90, "justification": "Benign flow, no risk signals."})


def test_validate_tool_input_rejects_unknown_tool() -> None:
    with pytest.raises(ToolValidationError, match="Unknown tool"):
        validate_tool_input("nuke_from_orbit", {"confidence": 90, "justification": "x"})


def test_validate_tool_input_rejects_missing_required_field() -> None:
    with pytest.raises(ToolValidationError, match="missing required fields"):
        validate_tool_input("escalate", {"confidence": 90, "justification": "x"})


def test_validate_tool_input_rejects_out_of_range_confidence() -> None:
    with pytest.raises(ToolValidationError, match="confidence"):
        validate_tool_input("auto_close", {"confidence": 150, "justification": "x"})


def test_validate_tool_input_rejects_empty_justification() -> None:
    with pytest.raises(ToolValidationError, match="justification"):
        validate_tool_input("auto_close", {"confidence": 50, "justification": "   "})


def test_predicted_attack_mapping() -> None:
    assert predicted_attack("escalate") is True
    assert predicted_attack("recommend_quarantine") is True
    assert predicted_attack("auto_close") is False
    assert predicted_attack("request_more_info") is None
