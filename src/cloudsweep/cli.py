import json
from pathlib import Path
import time
from typing import Annotated

from rich.console import Console
import typer

from cloudsweep.demo import build_demo_summary
from cloudsweep.engine import run_scan
from cloudsweep.licensing import LicenseState, LicenseTier, activate_license, get_license_state
from cloudsweep.output.remediation import export_cleanup_script
from cloudsweep.output.terminal import render_summary

app = typer.Typer(
    name="cloudsweep",
    help="Find and eliminate zombie AWS resources in seconds.",
    no_args_is_help=True,
)
console = Console()

READ_ONLY_IAM_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudSweepReadOnlyAudit",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeRegions",
                "ec2:DescribeNatGateways",
                "ec2:DescribeVolumes",
                "ec2:DescribeAddresses",
                "cloudwatch:GetMetricStatistics",
                "logs:DescribeLogGroups",
            ],
            "Resource": "*",
        }
    ],
}


@app.command()
def scan(
    profile: Annotated[str | None, typer.Option("--profile", "-p", help="AWS CLI profile name")] = None,
    region: Annotated[list[str] | None, typer.Option("--region", "-r", help="Specific AWS region(s)")] = None,
    export_fix: Annotated[Path | None, typer.Option("--export-fix", help="Write safe cleanup.sh (Pro)")] = None,
    json_out: Annotated[Path | None, typer.Option("--json-out", help="Export full JSON report (Pro)")] = None,
) -> None:
    """Scan AWS account for idle NAT Gateways, unattached EBS volumes, EIPs, and unexpiring logs."""
    license_state = get_license_state()

    if (export_fix or json_out) and not license_state.is_paid:
        console.print("[bold yellow]Pro license required[/bold yellow] for --export-fix and --json-out.")
        raise typer.Exit(code=2)

    with console.status("[bold cyan]Scanning AWS regions for zombie resources...[/bold cyan]"):
        summary = run_scan(profile=profile, regions=region)

    render_summary(summary, license_state, console)

    if export_fix and summary.findings:
        export_cleanup_script(summary, export_fix)
        console.print(f"[green]Wrote safe remediation script to {export_fix}[/green]")

    if json_out:
        json_out.write_text(summary.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Wrote JSON report to {json_out}[/green]")


@app.command()
def demo(
    pro: Annotated[bool, typer.Option("--pro", help="Preview unlocked Pro output")] = False,
    free: Annotated[bool, typer.Option("--free", help="Force masked Free Preview output")] = False,
    export_fix: Annotated[Path | None, typer.Option("--export-fix", help="Generate sample cleanup.sh (requires Pro or --pro)")] = None,
    fast: Annotated[bool, typer.Option("--fast", help="Skip simulated scan delay")] = False,
) -> None:
    """Run a realistic offline demo scan with zero AWS credentials."""
    if free:
        demo_license = LicenseState(tier=LicenseTier.FREE)
    elif pro:
        demo_license = LicenseState(tier=LicenseTier.PRO)
    else:
        demo_license = get_license_state()

    if export_fix and not demo_license.is_paid:
        console.print("[bold yellow]Pro license required[/bold yellow] for --export-fix. Try adding [bold]--pro[/bold].")
        raise typer.Exit(code=2)

    if not fast:
        with console.status("[bold cyan]Scanning 3 AWS regions for zombie resources (demo)...[/bold cyan]"):
            time.sleep(1.2)

    console.print("[dim]DEMO MODE — simulated AWS account (no credentials used)[/dim]")
    summary = build_demo_summary()
    render_summary(summary, demo_license, console)

    if export_fix:
        export_cleanup_script(summary, export_fix)
        console.print(f"[green]Wrote sample remediation script to {export_fix}[/green]")


@app.command()
def mcp() -> None:
    """Start the CloudSweep read-only MCP server over STDIO for AI coding agents."""
    from cloudsweep.mcp_server import run_mcp_server

    run_mcp_server()


@app.command(name="mcp-config")
def mcp_config() -> None:
    """Print the copy-paste MCP client config JSON for Claude Desktop, Cursor, or Gemini CLI."""
    config = {
        "mcpServers": {
            "cloudsweep": {
                "command": "uvx",
                "args": ["cloudsweep", "mcp"],
            }
        }
    }
    console.print_json(json.dumps(config, indent=2))


@app.command()
def activate(key: Annotated[str, typer.Argument(help="Your Polar license key")]) -> None:
    """Activate a Pro or Guard license key on this machine."""
    try:
        state = activate_license(key)
        console.print(f"[bold green]Activated![/bold green] Tier: [cyan]{state.tier.value.upper()}[/cyan]")
    except Exception as exc:
        console.print(f"[bold red]Activation failed:[/bold red] {exc}")
        raise typer.Exit(code=1)


@app.command()
def policy() -> None:
    """Print the minimal read-only IAM policy required to run CloudSweep."""
    console.print_json(json.dumps(READ_ONLY_IAM_POLICY, indent=2))
