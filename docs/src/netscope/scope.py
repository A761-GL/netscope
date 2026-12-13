
import ipaddress

ALLOWED_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]


def validate_network(value: str):
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as error:
        raise ValueError("Invalid network range.") from error

    if network.version != 4:
        raise ValueError("Only IPv4 networks are supported.")

    if not any(network.subnet_of(allowed) for allowed in ALLOWED_RANGES):
        raise ValueError("Only RFC1918 private IPv4 ranges are allowed.")

    if network.num_addresses > 256:
        raise ValueError("Maximum network size is 256 addresses.")

    return network
