
import argparse

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from netscope import __version__
from netscope.scope import validate_network
from netscope.discovery import discover_devices
from netscope.scanner import scan_host
from netscope.analyzer import analyze_ports
from netscope.reports import (
    generate_json_report,
    generate_html_report
)

console = Console()


def show_info():
    console.print(
        Panel(
            "[bold cyan]NetScope[/bold cyan]\n"
            "Local Network Security Analysis Tool\n\n"
            "Discover. Analyze. Secure.",
            title="About NetScope"
        )
    )


def check_scope(network_range):
    try:
        network = validate_network(network_range)
        console.print(
            f"[green]Valid private network:[/green] {network}"
        )
    except ValueError as error:
        console.print(f"[red]Error:[/red] {error}")
        raise SystemExit(2)


def discover_network(network_range):
    try:
        network = validate_network(network_range)

        console.print(
            "\n[bold cyan]NetScope Network Discovery[/bold cyan]"
        )
        console.print(f"Network: {network}")
        console.print("Checking hosts responding to ICMP...\n")

        devices = discover_devices(str(network))

        table = Table(title="Discovered Devices")
        table.add_column("IP Address", style="cyan")
        table.add_column("Status", style="green")
        table.add_column("Response Time", justify="right")

        for device in devices:
            table.add_row(
                device["ip"],
                device["status"],
                f'{device["response_ms"]} ms'
            )

        console.print(table)

        console.print(
            f"\n[bold]Responsive devices:[/bold] {len(devices)}"
        )

        console.print(
            "[dim]No response does not necessarily mean "
            "a device is offline.[/dim]"
        )

    except ValueError as error:
        console.print(f"[red]Error:[/red] {error}")
        raise SystemExit(2)


def scan_target(ip, ports=None, report_format=None):
    try:
        # Validate target IP.
        network = validate_network(f"{ip}/32")
        target = str(network.network_address)

        console.print(
            "\n[bold cyan]NetScope TCP Port Scanner[/bold cyan]"
        )
        console.print(f"Target: {target}")
        console.print("Scanning selected TCP ports...\n")

        # Scan target ports.
        results = scan_host(target, ports=ports)

        # Display scan results.
        table = Table(title="TCP Scan Results")
        table.add_column("Port", style="cyan")
        table.add_column("State", style="green")
        table.add_column("Service")

        for result in results:
            table.add_row(
                str(result["port"]),
                result["state"],
                result["service"]
            )

        console.print(table)

        console.print(
            f"\n[bold]Open ports found:[/bold] {len(results)}"
        )

        # Analyze security risks.
        findings = analyze_ports(results)

        if findings:
            console.print(
                "\n[bold red]Security Findings[/bold red]"
            )

            risk_table = Table(title="Security Analysis")

            risk_table.add_column("Port", style="cyan")
            risk_table.add_column("Severity")
            risk_table.add_column("Finding")
            risk_table.add_column("Recommendation")

            for finding in findings:
                severity = finding["severity"]

                severity_style = (
                    "red" if severity == "High"
                    else "yellow"
                )

                risk_table.add_row(
                    str(finding["port"]),
                    f"[{severity_style}]{severity}[/{severity_style}]",
                    finding["title"],
                    finding["recommendation"]
                )

            console.print(risk_table)

        else:
            console.print(
                "\n[green]No known exposure warnings detected.[/green]"
            )

        # Generate report if requested.
        if report_format:
            output_file = f"netscope-report.{report_format}"

            if report_format == "json":
                generate_json_report(
                    target,
                    results,
                    findings,
                    output_file
                )

            elif report_format == "html":
                generate_html_report(
                    target,
                    results,
                    findings,
                    output_file
                )

            console.print(
                f"\n[green]Report generated:[/green] {output_file}"
            )

        console.print(
            "\n[dim]Findings are preliminary exposure warnings, "
            "not confirmed vulnerabilities.[/dim]"
        )

    except ValueError as error:
        console.print(f"[red]Error:[/red] {error}")
        raise SystemExit(2)


def main():
    parser = argparse.ArgumentParser(
        prog="netscope",
        description="Local Network Security Analysis Tool"
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"NetScope {__version__}"
    )

    subparsers = parser.add_subparsers(dest="command")

    # INFO COMMAND
    subparsers.add_parser(
        "info",
        help="Show project information"
    )

    # CHECK-SCOPE COMMAND
    scope_parser = subparsers.add_parser(
        "check-scope",
        help="Validate an authorized private network"
    )

    scope_parser.add_argument("network")

    # DISCOVER COMMAND
    discovery_parser = subparsers.add_parser(
        "discover",
        help="Discover devices responding to ping"
    )

    discovery_parser.add_argument("network")

    # SCAN COMMAND
    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan TCP ports and analyze security exposure"
    )

    scan_parser.add_argument("ip")

    scan_parser.add_argument(
        "--ports",
        nargs="+",
        type=int,
        help="TCP ports to scan (default: common ports)"
    )

    scan_parser.add_argument(
        "--report",
        choices=["json", "html"],
        help="Generate a JSON or HTML security report"
    )

    args = parser.parse_args()

    if args.command == "info":
        show_info()

    elif args.command == "check-scope":
        check_scope(args.network)

    elif args.command == "discover":
        discover_network(args.network)

    elif args.command == "scan":
        scan_target(
            args.ip,
            args.ports,
            args.report
        )

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
