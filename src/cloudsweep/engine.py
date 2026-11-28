from concurrent.futures import ThreadPoolExecutor, as_completed
import boto3
from botocore.exceptions import ClientError

from cloudsweep.models import Finding, ScanSummary
from cloudsweep.scanners.aws_ebs import EbsVolumeScanner
from cloudsweep.scanners.aws_ipv4 import ElasticIpScanner
from cloudsweep.scanners.aws_logs import CloudWatchLogsScanner
from cloudsweep.scanners.aws_nat import NatGatewayScanner

SCANNER_CLASSES = [
    NatGatewayScanner,
    EbsVolumeScanner,
    ElasticIpScanner,
    CloudWatchLogsScanner,
]


def get_enabled_regions(session: boto3.Session) -> list[str]:
    ec2 = session.client("ec2", region_name=session.region_name or "us-east-1")
    resp = ec2.describe_regions(AllRegions=False)
    return [r["RegionName"] for r in resp.get("Regions", [])]


def _scan_region(session: boto3.Session, region: str) -> list[Finding]:
    region_findings: list[Finding] = []
    for scanner_cls in SCANNER_CLASSES:
        try:
            scanner = scanner_cls(session=session, region=region)
            region_findings.extend(scanner.scan())
        except ClientError:
            continue
    return region_findings


def run_scan(
    profile: str | None = None,
    regions: list[str] | None = None,
    max_workers: int = 8,
) -> ScanSummary:
    session = boto3.Session(profile_name=profile)
    target_regions = regions or get_enabled_regions(session)

    summary = ScanSummary(regions_scanned=target_regions)
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(_scan_region, session, region): region
            for region in target_regions
        }
        for future in as_completed(futures):
            summary.findings.extend(future.result())

    summary.findings.sort(key=lambda f: f.monthly_waste_usd, reverse=True)
    summary.calculate_total()
    return summary
