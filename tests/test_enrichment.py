"""Tests for enrichment.py — the pure functions (no ATT&CK data file needed)."""
from enrichment import assess_severity, extract_iocs, get_affected_systems


def _alert(host="H", ip="10.0.0.1", user="u", severity=5, details=None):
    return {
        "host": host,
        "host_ip": ip,
        "user": user,
        "severity": severity,
        "details": details or {},
    }


def test_extract_iocs_filters_private_ips_and_groups():
    alerts = [
        _alert(details={"destination_ip": "8.8.8.8", "source_ip": "192.168.1.5"}),
        _alert(details={"destination_domain": "evil.example", "file": "x.docm"}),
    ]
    iocs = extract_iocs(alerts)

    assert "8.8.8.8" in iocs["ips"]          # public IP kept
    assert "192.168.1.5" not in iocs["ips"]  # RFC1918 private IP filtered out
    assert iocs["domains"] == ["evil.example"]
    assert iocs["files"] == ["x.docm"]


def test_assess_severity_thresholds():
    assert assess_severity([_alert(severity=15)])[0] == "Critical"
    assert assess_severity([_alert(severity=11)])[0] == "High"
    assert assess_severity([_alert(severity=8)])[0] == "Medium"
    assert assess_severity([_alert(severity=5)])[0] == "Low"
    assert assess_severity([_alert(severity=2)])[0] == "Informational"
    assert assess_severity([])[0] == "Informational"


def test_get_affected_systems_dedupes_and_keeps_ip():
    alerts = [
        _alert(host="H1", ip="10.0.0.1", user="a"),
        _alert(host="H1", ip="10.0.0.1", user="b"),
        _alert(host="H2", ip="10.0.0.2", user=""),
    ]
    systems = get_affected_systems(alerts)

    assert systems["H1"]["ip"] == "10.0.0.1"
    assert sorted(systems["H1"]["users"]) == ["a", "b"]
    assert systems["H2"]["users"] == []
