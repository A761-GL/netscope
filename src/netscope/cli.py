import argparse

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from netscope import __version__
from netscope.scope import validate_network
from netscope.discovery import discover_devices

console = Console()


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

    subparsers.add_parser("info", help="Show project information")

    scope_parser = subparsers.add_parser(
        "check-scope",
        help="Validate an authorized private network"
    )
    scope_parser.add_argument("network")

    discovery_parser = subparsers.add_parser(
        "discover",
        help="Discover devices responding to ping"
    )
    discovery_parser.add_argument(
        "network",
        help="Private IPv4 CIDR, e.g. 192.168.1.0/24"
    )

    args = parser.parse_args()

    if args.command == "info":
        console.print(
            Panel(
                "[bold cyan]NetScope[/bold cyan]\n"
                "Local Network Security Analysis Tool\n\n"
                "Discover. Analyze. Secure.",
                title="About NetScope"
            )
        )

    elif args.command == "check-scope":
        try:
            network = validate_network(args.network)
            console.print(
                f"[green]Valid private network:[/green] {network}"
            )
        except ValueError as error:
            console.print(f"[red]Error:[/red] {error}")
            raise SystemExit(2)

    elif args.command == "discover":
        try:
            network = validate_network(args.network)

            console.print(
                f"\n[bold cyan]NetScope Network Discovery[/bold cyan]"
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
                "[dim]No response does not necessarily mean a device is offline.[/dim]"
            )

        except ValueError as error:
            console.print(f"[red]Error:[/red] {error}")
            raise SystemExit(2)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
