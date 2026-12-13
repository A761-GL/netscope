import json
from datetime import datetime, timezone
from pathlib import Path
from html import escape


def generate_json_report(target, scan_results, findings, output_file):
    report = {
        "tool": "NetScope",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "summary": {
            "open_ports": len(scan_results),
            "security_findings": len(findings),
            "high_risk": sum(
                1 for item in findings
                if item["severity"] == "High"
            ),
            "medium_risk": sum(
                1 for item in findings
                if item["severity"] == "Medium"
            )
        },
        "scan_results": scan_results,
        "security_findings": findings
    }

    Path(output_file).write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    return report


def generate_html_report(target, scan_results, findings, output_file):
    port_rows = ""

    for item in scan_results:
        port_rows += f"""
        <tr>
            <td>{item['port']}</td>
            <td>{escape(str(item['state']))}</td>
            <td>{escape(str(item['service']))}</td>
        </tr>
        """

    finding_rows = ""

    for item in findings:
        severity = escape(str(item["severity"]))

        finding_rows += f"""
        <tr>
            <td>{item['port']}</td>
            <td>{escape(severity)}</td>
            <td>{escape(item['title'])}</td>
            <td>{escape(item['recommendation'])}</td>
        </tr>
        """

    html_content = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>NetScope Security Report</title>
        <style>
            body {{
                font-family: Arial, sans-serif;
                background: #f4f6f9;
                margin: 40px;
                color: #222;
            }}
            .container {{
                max-width: 1000px;
                margin: auto;
                background: white;
                padding: 30px;
                border-radius: 12px;
            }}
            h1 {{ color: #1565c0; }}
            table {{
                width: 100%;
                border-collapse: collapse;
                margin: 20px 0;
            }}
            th, td {{
                padding: 12px;
                border: 1px solid #ddd;
                text-align: left;
            }}
            th {{ background: #1565c0; color: white; }}
            .note {{ color: #666; font-size: 13px; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>NetScope Security Report</h1>
            <p><strong>Target:</strong> {escape(target)}</p>
            <p><strong>Generated:</strong> {datetime.now(timezone.utc).isoformat()}</p>

            <h2>Open Ports</h2>
            <table>
                <tr><th>Port</th><th>State</th><th>Service</th></tr>
                {port_rows or '<tr><td colspan="3">No open ports found</td></tr>'}
            </table>

            <h2>Security Findings</h2>
            <table>
                <tr>
                    <th>Port</th>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Recommendation</th>
                </tr>
                {finding_rows or '<tr><td colspan="4">No known exposure warnings</td></tr>'}
            </table>

            <p class="note">
                Findings are preliminary exposure warnings, not confirmed vulnerabilities.
            </p>
        </div>
    </body>
    </html>
    """

    Path(output_file).write_text(
        html_content,
        encoding="utf-8"
    )
