from unittest.mock import patch
from netscope.scanner import scan_host


def test_scan_host_returns_open_ports():
    fake_results = [
        {"ip": "192.168.1.1", "port": 22,
         "state": "Open", "service": "SSH"},
        None,
        {"ip": "192.168.1.1", "port": 80,
         "state": "Open", "service": "HTTP"},
    ]

    with patch("netscope.scanner.scan_port",
               side_effect=fake_results):
        results = scan_host(
            "192.168.1.1",
            ports=[22, 23, 80]
        )

    assert len(results) == 2
    assert results[0]["port"] == 22
    assert results[1]["port"] == 80


def test_scan_host_returns_empty_when_no_ports_open():
    with patch("netscope.scanner.scan_port", return_value=None):
        results = scan_host("192.168.1.1", ports=[22, 80])

    assert results == []
