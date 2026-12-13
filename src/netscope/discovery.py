import platform
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from netscope.scope import validate_network


def ping_host(ip: str, timeout_ms: int = 800):
    """Check whether a host responds to an ICMP echo request."""

    system = platform.system().lower()

    if system == "windows":
        command = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    elif system == "linux":
        command = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    elif system == "darwin":
        command = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    else:
        raise RuntimeError(f"Unsupported operating system: {system}")

    start = time.perf_counter()

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=(timeout_ms / 1000) + 2,
            check=False,
        )

        elapsed = round((time.perf_counter() - start) * 1000, 2)

        if result.returncode == 0:
            return {
                "ip": ip,
                "status": "Active",
                "response_ms": elapsed,
            }

    except subprocess.TimeoutExpired:
        pass

    return None


def discover_devices(network_range: str, workers: int = 16):
    """Discover hosts responding to ping on an authorized private network."""

    network = validate_network(network_range)
    hosts = [str(ip) for ip in network.hosts()]

    devices = []

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(ping_host, ip): ip
            for ip in hosts
        }

        for future in as_completed(futures):
            try:
                result = future.result()
                if result:
                    devices.append(result)
            except (OSError, RuntimeError):
                continue

    return sorted(devices, key=lambda device: tuple(
        int(part) for part in device["ip"].split(".")
    ))
