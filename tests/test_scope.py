import pytest
from netscope.scope import validate_network


def test_valid_private_network():
    network = validate_network("192.168.1.0/24")
    assert str(network) == "192.168.1.0/24"


def test_accepts_10_network():
    network = validate_network("10.0.0.0/24")
    assert network.is_private


def test_rejects_public_network():
    with pytest.raises(ValueError):
        validate_network("8.8.8.0/24")


def test_rejects_large_network():
    with pytest.raises(ValueError):
        validate_network("192.168.0.0/16")


def test_rejects_invalid_network():
    with pytest.raises(ValueError):
        validate_network("not-a-network")
