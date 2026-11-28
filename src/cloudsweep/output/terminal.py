from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from cloudsweep.licensing import LicenseState
from cloudsweep.models import ScanSummary, ServiceType

CHECKOUT_URL = "https://buy.polar.sh/polar_cl_BnHKRuw1KemJO7NX0p3720fvxZDfjVdjgd4pi3HygFk"


def render_summary(summary: ScanSummary, license_state: LicenseState, console: Console) -> None:
    annual_waste = round(summary.total_waste_usd * 12, 2)

    if not summary.findings:
        console.print(
            Panel.fit(
                "[bold green]Clean account![/bold green] No zombie resources found across "
                f"{len(summary.regions_scanned)} region(s).",
                border_style="green",
            )
        )
        return

    header = (
        f"[bold red]${summary.total_waste_usd:,.2f}/month[/bold red] estimated waste "
        f"([bold]${annual_waste:,.2f}/year[/bold])\n"
        f"Found [bold]{len(summary.findings)}[/bold] zombie resources across "
        f"[bold]{len(summary.regions_scanned)}[/bold] region(s)."
    )
    console.print(Panel(header, title="CloudSweep Audit Summary", border_style="red"))

    table = Table(show_header=True, header_style="bold cyan", expand=True)
    table.add_column("Service", style="bold")
    table.add_column("Region")
    table.add_column("Resource ID")
    table.add_column("Est. Waste / Mo", justify="right", style="red")
    table.add_column("Reason")

    for finding in summary.findings:
        if license_state.is_paid:
            display_id = finding.resource_id
            display_reason = finding.reason
        else:
            display_id = f"[dim]{finding.masked_resource_id()}[/dim]"
            display_reason = (
                "Unattached Elastic IPv4 (masked in Free mode)"
                if finding.service == ServiceType.IPV4
                else finding.reason
            )

        table.add_row(
            finding.service.value,
            finding.region,
            display_id,
            f"${finding.monthly_waste_usd:,.2f}",
            display_reason,
        )

    console.print(table)

    if not license_state.is_paid:
        console.print(
            Panel(
                "Resource IDs are masked in Free Preview mode.\n"
                f"Unlock exact IDs, CSV/JSON export, and safe cleanup scripts for $49 one-time:\n"
                f"[bold cyan]{CHECKOUT_URL}[/bold cyan]\n"
                "Already purchased? Run [bold]cloudsweep activate YOUR-KEY[/bold]",
                title="Unlock Full Report",
                border_style="yellow",
            )
        )
