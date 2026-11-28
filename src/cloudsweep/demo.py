from cloudsweep.models import Finding, ScanSummary, ServiceType


def build_demo_summary() -> ScanSummary:
    """Returns a realistic synthetic AWS waste audit (~$214.60/mo) with zero credentials."""
    findings = [
        Finding(
            service=ServiceType.EBS,
            region="us-east-1",
            resource_id="vol-0a8f92e14b7c3d102",
            monthly_waste_usd=48.00,
            reason="Unattached 600GB gp3 volume",
            remediation_cmd="aws ec2 delete-volume --volume-id vol-0a8f92e14b7c3d102 --region us-east-1",
        ),
        Finding(
            service=ServiceType.EBS,
            region="us-west-2",
            resource_id="vol-0c3d71f95a2e8b441",
            monthly_waste_usd=36.00,
            reason="Unattached 360GB gp2 volume",
            remediation_cmd="aws ec2 delete-volume --volume-id vol-0c3d71f95a2e8b441 --region us-west-2",
        ),
        Finding(
            service=ServiceType.NAT_GATEWAY,
            region="us-east-1",
            resource_id="nat-04c1a8b92f3e71d04",
            monthly_waste_usd=32.85,
            reason="Zero outbound bytes over the past 7 days",
            remediation_cmd="aws ec2 delete-nat-gateway --nat-gateway-id nat-04c1a8b92f3e71d04 --region us-east-1",
        ),
        Finding(
            service=ServiceType.NAT_GATEWAY,
            region="us-west-2",
            resource_id="nat-09f8d2c17a4b5e310",
            monthly_waste_usd=32.85,
            reason="Zero outbound bytes over the past 7 days",
            remediation_cmd="aws ec2 delete-nat-gateway --nat-gateway-id nat-09f8d2c17a4b5e310 --region us-west-2",
        ),
        Finding(
            service=ServiceType.NAT_GATEWAY,
            region="eu-west-1",
            resource_id="nat-02e7b4a81c9d6f205",
            monthly_waste_usd=32.85,
            reason="Zero outbound bytes over the past 7 days",
            remediation_cmd="aws ec2 delete-nat-gateway --nat-gateway-id nat-02e7b4a81c9d6f205 --region eu-west-1",
        ),
        Finding(
            service=ServiceType.LOGS,
            region="us-east-1",
            resource_id="/aws/lambda/legacy-checkout-worker",
            monthly_waste_usd=14.75,
            reason="No retention policy configured (491.7GB accumulated)",
            remediation_cmd=(
                "aws logs put-retention-policy "
                "--log-group-name '/aws/lambda/legacy-checkout-worker' "
                "--retention-in-days 30 --region us-east-1"
            ),
        ),
        Finding(
            service=ServiceType.EBS,
            region="us-east-1",
            resource_id="vol-07e4b2a19d6c5f803",
            monthly_waste_usd=10.00,
            reason="gp2 volume eligible for 20% gp3 upgrade savings (500GB)",
            remediation_cmd="aws ec2 modify-volume --volume-id vol-07e4b2a19d6c5f803 --volume-type gp3 --region us-east-1",
        ),
        Finding(
            service=ServiceType.IPV4,
            region="us-east-1",
            resource_id="eipalloc-09f2a1c4b8e7d3612",
            resource_name="54.210.88.142",
            monthly_waste_usd=3.65,
            reason="Unattached Elastic IPv4 (54.210.88.142)",
            remediation_cmd="aws ec2 release-address --allocation-id eipalloc-09f2a1c4b8e7d3612 --region us-east-1",
        ),
        Finding(
            service=ServiceType.IPV4,
            region="us-west-2",
            resource_id="eipalloc-03b8c7d1a5f4e9208",
            resource_name="34.219.44.19",
            monthly_waste_usd=3.65,
            reason="Unattached Elastic IPv4 (34.219.44.19)",
            remediation_cmd="aws ec2 release-address --allocation-id eipalloc-03b8c7d1a5f4e9208 --region us-west-2",
        ),
    ]

    summary = ScanSummary(
        findings=findings,
        regions_scanned=["us-east-1", "us-west-2", "eu-west-1"],
    )
    summary.calculate_total()
    return summary
