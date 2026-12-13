import argparse
from rich.console import Console
from rich.panel import Panel
from netscope import __version__
from netscope.scope import validate_network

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

    scan_parser = subparsers.add_parser(
        "check-scope",
        help="Validate an authorized private network range"
    )
    scan_parser.add_argument(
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

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
