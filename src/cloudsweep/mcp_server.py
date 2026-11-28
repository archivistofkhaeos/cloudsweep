from typing import Any

from fastmcp import FastMCP

from cloudsweep.demo import build_demo_summary
from cloudsweep.engine import run_scan
from cloudsweep.licensing import LicenseState, LicenseTier, get_license_state
from cloudsweep.models import ScanSummary
from cloudsweep.output.terminal import CHECKOUT_URL

mcp = FastMCP(
    name="cloudsweep",
    instructions=(
        "Read-only AWS zombie resource and cloud waste auditor. "
        "Never runs destructive actions; returns estimated monthly waste and safe remediation commands."
    ),
)

READ_ONLY_IAM_POLICY: dict[str, Any] = {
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


def _serialize_summary(summary: ScanSummary, license_state: LicenseState) -> dict[str, Any]:
    findings_payload: list[dict[str, Any]] = []
    for f in summary.findings:
        if license_state.is_paid:
            findings_payload.append(
                {
                    "service": f.service.value,
                    "region": f.region,
                    "resource_id": f.resource_id,
                    "monthly_waste_usd": f.monthly_waste_usd,
                    "reason": f.reason,
                    "remediation_cmd": f.remediation_cmd,
                }
            )
        else:
            findings_payload.append(
                {
                    "service": f.service.value,
                    "region": f.region,
                    "resource_id": f.masked_resource_id(),
                    "monthly_waste_usd": f.monthly_waste_usd,
                    "reason": "Unattached Elastic IPv4 (masked in Free mode)"
                    if f.service.value == "Elastic IPv4"
                    else f.reason,
                    "remediation_cmd": "LOCKED — Upgrade to CloudSweep Pro to unlock cleanup commands",
                }
            )

    payload: dict[str, Any] = {
        "tier": license_state.tier.value,
        "total_monthly_waste_usd": summary.total_waste_usd,
        "total_annual_waste_usd": round(summary.total_waste_usd * 12, 2),
        "regions_scanned": summary.regions_scanned,
        "finding_count": len(summary.findings),
        "findings": findings_payload,
    }
    if not license_state.is_paid:
        payload["upgrade_url"] = CHECKOUT_URL
        payload["note"] = "Resource IDs and remediation commands are masked in Free Preview mode."
    return payload


@mcp.tool
def scan_aws_waste(
    profile: str | None = None,
    regions: list[str] | None = None,
) -> dict[str, Any]:
    """Scan an AWS account (read-only) for idle NAT Gateways, unattached EBS volumes, orphaned EIPs, and unexpiring CloudWatch Logs."""
    license_state = get_license_state()
    summary = run_scan(profile=profile, regions=regions)
    return _serialize_summary(summary, license_state)


@mcp.tool
def demo_aws_waste(pro_preview: bool = False) -> dict[str, Any]:
    """Run a realistic offline demo AWS waste audit (~$214.60/mo) with zero AWS credentials."""
    demo_license = LicenseState(tier=LicenseTier.PRO if pro_preview else LicenseTier.FREE)
    summary = build_demo_summary()
    return _serialize_summary(summary, demo_license)


@mcp.tool
def get_iam_policy() -> dict[str, Any]:
    """Return the minimal read-only AWS IAM policy JSON required to run CloudSweep safely."""
    return READ_ONLY_IAM_POLICY


def run_mcp_server() -> None:
    mcp.run()
