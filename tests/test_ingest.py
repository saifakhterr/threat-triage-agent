from pathlib import Path

import pytest

from triage_agent.ingest import load_flow_records

HEADER = (
    "session_id,network_packet_size,protocol_type,login_attempts,session_duration,"
    "encryption_used,ip_reputation_score,failed_logins,browser_type,"
    "unusual_time_access,attack_detected\n"
)
GOOD_ROW = "SID_00001,599,TCP,4,492.98,DES,0.6068,1,Edge,0,1\n"
GOOD_ROW_2 = "SID_00002,472,TCP,3,1557.99,AES,0.3015,0,Firefox,0,0\n"
BAD_PROTOCOL_ROW = "SID_00003,629,BOGUS,3,75.04,DES,0.7391,2,Chrome,0,1\n"
BAD_NUMERIC_ROW = "SID_00004,not_a_number,UDP,4,601.24,DES,0.1232,0,Unknown,0,1\n"
OUT_OF_RANGE_ROW = "SID_00005,629,TCP,3,75.04,DES,1.5,2,Chrome,0,1\n"


def _write_csv(tmp_path: Path, body: str) -> Path:
    csv_path = tmp_path / "data.csv"
    csv_path.write_text(HEADER + body, encoding="utf-8")
    return csv_path


def test_loads_valid_rows(tmp_path: Path) -> None:
    csv_path = _write_csv(tmp_path, GOOD_ROW + GOOD_ROW_2)
    result = load_flow_records(csv_path)
    assert len(result.records) == 2
    assert result.errors == []
    assert result.records[0].session_id == "SID_00001"
    assert result.records[0].unusual_time_access is False


def test_limit_stops_after_n_valid_rows(tmp_path: Path) -> None:
    csv_path = _write_csv(tmp_path, GOOD_ROW + GOOD_ROW_2)
    result = load_flow_records(csv_path, limit=1)
    assert len(result.records) == 1


def test_malformed_rows_are_collected_as_errors_not_raised(tmp_path: Path) -> None:
    csv_path = _write_csv(tmp_path, GOOD_ROW + BAD_PROTOCOL_ROW + BAD_NUMERIC_ROW + OUT_OF_RANGE_ROW)
    result = load_flow_records(csv_path)
    assert len(result.records) == 1
    assert len(result.errors) == 3
    assert result.errors[0].session_id == "SID_00003"


def test_limit_only_counts_valid_rows(tmp_path: Path) -> None:
    csv_path = _write_csv(tmp_path, BAD_PROTOCOL_ROW + GOOD_ROW + GOOD_ROW_2)
    result = load_flow_records(csv_path, limit=2)
    assert len(result.records) == 2
    assert len(result.errors) == 1


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_flow_records(tmp_path / "missing.csv")


def test_missing_columns_raises(tmp_path: Path) -> None:
    csv_path = tmp_path / "bad_header.csv"
    csv_path.write_text("session_id,network_packet_size\nSID_1,100\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing required columns"):
        load_flow_records(csv_path)
