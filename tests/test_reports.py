import json

from netscope.reports import (
    generate_json_report,
    generate_html_report
)


def test_json_report_generation(tmp_path):
    output = tmp_path / "report.json"

    results = [
        {
            "ip": "192.168.1.1",
            "port": 23,
            "state": "Open",
            "service": "Telnet"
        }
    ]

    findings = [
        {
            "port": 23,
            "service": "Telnet",
            "severity": "High",
            "title": "Telnet service exposed",
            "description": "Unencrypted remote access.",
            "recommendation": "Use SSH."
        }
    ]

    generate_json_report(
        "192.168.1.1", results, findings, output
    )

    data = json.loads(output.read_text(encoding="utf-8"))

    assert data["target"] == "192.168.1.1"
    assert data["summary"]["open_ports"] == 1
    assert data["summary"]["high_risk"] == 1


def test_html_report_generation(tmp_path):
    output = tmp_path / "report.html"

    generate_html_report(
        "192.168.1.1",
        [],
        [],
        output
    )

    content = output.read_text(encoding="utf-8")

    assert "NetScope Security Report" in content
    assert "192.168.1.1" in content
    assert "No open ports found" in content
