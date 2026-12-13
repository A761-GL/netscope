RISK_DATABASE = {
    21: {
        "service": "FTP",
        "severity": "High",
        "title": "FTP service exposed",
        "description": "FTP may transmit credentials without encryption.",
        "recommendation": "Prefer SFTP or another encrypted file-transfer method."
    },
    23: {
        "service": "Telnet",
        "severity": "High",
        "title": "Telnet service exposed",
        "description": "Telnet does not encrypt remote sessions.",
        "recommendation": "Disable Telnet and use SSH instead."
    },
    445: {
        "service": "SMB",
        "severity": "Medium",
        "title": "SMB service exposed",
        "description": "SMB exposure can increase the attack surface.",
        "recommendation": "Restrict SMB access to trusted devices and networks."
    },
    3389: {
        "service": "RDP",
        "severity": "Medium",
        "title": "Remote Desktop exposed",
        "description": "RDP provides remote access to a system.",
        "recommendation": "Restrict access and use strong authentication."
    },
    3306: {
        "service": "MySQL",
        "severity": "Medium",
        "title": "MySQL service exposed",
        "description": "A database service is accepting network connections.",
        "recommendation": "Restrict database access to trusted hosts."
    },
}


def analyze_ports(scan_results):
    findings = []

    for result in scan_results:
        port = result["port"]

        if port not in RISK_DATABASE:
            continue

        risk = RISK_DATABASE[port]

        findings.append({
            "port": port,
            "service": risk["service"],
            "severity": risk["severity"],
            "title": risk["title"],
            "description": risk["description"],
            "recommendation": risk["recommendation"]
        })

    return findings
