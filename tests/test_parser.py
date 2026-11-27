"""Tests for parser.py — alert normalization and ordering."""
import json

from parser import normalize_alert, parse


def test_normalize_alert_maps_fields():
    raw = {
        "alert_id": "A-1",
        "timestamp": "2026-01-01T00:00:00Z",
        "rule": {"level": 12, "description": "Test alert", "mitre": ["T1059.001"]},
        "agent": {"name": "HOST1", "ip": "10.0.0.5"},
        "data": {"user": "alice", "process": "powershell.exe"},
    }
    a = normalize_alert(raw)

    assert a["alert_id"] == "A-1"
    assert a["severity"] == 12
    assert a["description"] == "Test alert"
    assert a["mitre"] == ["T1059.001"]
    assert a["host"] == "HOST1"
    assert a["host_ip"] == "10.0.0.5"
    assert a["user"] == "alice"
    # remaining data fields are kept as details, user is pulled out
    assert a["details"].get("process") == "powershell.exe"


def test_normalize_alert_defaults_are_safe():
    a = normalize_alert({})
    assert a["severity"] == 0
    assert a["host"] == "unknown"
    assert a["mitre"] == []


def test_parse_sorts_by_timestamp(tmp_path):
    data = [
        {"alert_id": "late", "timestamp": "2026-01-01T02:00:00Z",
         "rule": {}, "agent": {}, "data": {}},
        {"alert_id": "early", "timestamp": "2026-01-01T01:00:00Z",
         "rule": {}, "agent": {}, "data": {}},
    ]
    f = tmp_path / "alerts.json"
    f.write_text(json.dumps(data))

    result = parse(str(f))
    assert [r["alert_id"] for r in result] == ["early", "late"]
