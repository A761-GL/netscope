from unittest.mock import patch

import pytest

from netscope.discovery import discover_devices


def test_discovery_returns_responsive_devices():
    with patch(
        "netscope.discovery.ping_host",
        side_effect=[
            {"ip": "192.168.1.2", "status": "Active", "response_ms": 4.2},
            {"ip": "192.168.1.1", "status": "Active", "response_ms": 2.1},
        ],
    ):
        devices = discover_devices("192.168.1.0/30")

    assert len(devices) == 2
    assert devices[0]["ip"] == "192.168.1.1"
    assert devices[1]["ip"] == "192.168.1.2"


def test_discovery_rejects_public_network():
    with pytest.raises(ValueError):
        discover_devices("8.8.8.0/24")


def test_discovery_rejects_large_network():
    with pytest.raises(ValueError):
        discover_devices("192.168.0.0/16")
