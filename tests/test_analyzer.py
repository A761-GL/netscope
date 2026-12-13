from netscope.analyzer import analyze_ports


def test_detects_telnet():
    results = [
        {"ip": "192.168.1.1", "port": 23,
         "state": "Open", "service": "Telnet"}
    ]

    findings = analyze_ports(results)

    assert len(findings) == 1
    assert findings[0]["severity"] == "High"
    assert findings[0]["service"] == "Telnet"


def test_detects_multiple_risky_services():
    results = [
        {"ip": "192.168.1.1", "port": 23,
         "state": "Open", "service": "Telnet"},
        {"ip": "192.168.1.1", "port": 3389,
         "state": "Open", "service": "RDP"}
    ]

    findings = analyze_ports(results)

    assert len(findings) == 2


def test_ignores_unlisted_ports():
    results = [
        {"ip": "192.168.1.1", "port": 443,
         "state": "Open", "service": "HTTPS"}
    ]

    findings = analyze_ports(results)

    assert findings == []


def test_empty_scan_results():
    assert analyze_ports([]) == []
