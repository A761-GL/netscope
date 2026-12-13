import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Proxy",
}

def validate_ports(ports):
    if not ports:
        raise ValueError("At least one port must be provided.")

    for port in ports:
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError(f"Invalid TCP port: {port}")

    return ports

def scan_port(ip: str, port: int, timeout: float = 0.5):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))

            if result == 0:
                return {
                    "ip": ip,
                    "port": port,
                    "state": "Open",
                    "service": COMMON_PORTS.get(port, "Unknown")
                }
    except OSError:
        pass

    return None



def scan_host(ip: str, ports=None, workers: int = 20):
    if ports is None:
        ports = list(COMMON_PORTS.keys())

    ports = validate_ports(ports)

    results = []

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(scan_port, ip, port)
            for port in ports
        ]

        for future in as_completed(futures):
            result = future.result()
            if result:
                results.append(result)

    return sorted(results, key=lambda item: item["port"])
