from pathlib import Path
from cloudsweep.models import ScanSummary


def export_cleanup_script(summary: ScanSummary, output_path: Path) -> Path:
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        f"# CloudSweep remediation script — Est. savings: ${summary.total_waste_usd:,.2f}/month",
        "# SAFETY: All commands are commented out by default. Review and uncomment lines before running.",
        "",
    ]
    for finding in summary.findings:
        lines.append(
            f"# [{finding.service.value}] {finding.region} | "
            f"${finding.monthly_waste_usd:.2f}/mo — {finding.reason}"
        )
        lines.append(f"# {finding.remediation_cmd}")
        lines.append("")

    output_path.write_text("\n".join(lines), encoding="utf-8")
    output_path.chmod(0o755)
    return output_path
