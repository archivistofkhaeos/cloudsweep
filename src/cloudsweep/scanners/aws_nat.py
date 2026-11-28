from datetime import datetime, timedelta, timezone
from cloudsweep.models import Finding, ServiceType
from cloudsweep.scanners.base import BaseScanner


class NatGatewayScanner(BaseScanner):
    def __init__(self, session, region: str, min_age_days: int = 7):
        super().__init__(session, region)
        self.min_age_days = min_age_days

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        ec2 = self.session.client("ec2", region_name=self.region)
        cw = self.session.client("cloudwatch", region_name=self.region)
        paginator = ec2.get_paginator("describe_nat_gateways")

        now = datetime.now(timezone.utc)
        start_time = now - timedelta(days=7)
        min_created_cutoff = now - timedelta(days=self.min_age_days)

        for page in paginator.paginate(
            Filter=[{"Name": "state", "Values": ["available"]}]
        ):
            for gw in page.get("NatGateways", []):
                create_time = gw.get("CreateTime")
                if create_time and create_time > min_created_cutoff:
                    continue

                gw_id = gw["NatGatewayId"]
                stats = cw.get_metric_statistics(
                    Namespace="AWS/NATGateway",
                    MetricName="BytesOutToDestination",
                    Dimensions=[{"Name": "NatGatewayId", "Value": gw_id}],
                    StartTime=start_time,
                    EndTime=now,
                    Period=86400,
                    Statistics=["Sum"],
                )

                datapoints = stats.get("Datapoints", [])
                total_bytes = sum(dp.get("Sum", 0.0) for dp in datapoints)

                if total_bytes == 0.0:
                    findings.append(
                        Finding(
                            service=ServiceType.NAT_GATEWAY,
                            region=self.region,
                            resource_id=gw_id,
                            monthly_waste_usd=32.85,
                            reason="Zero outbound bytes over the past 7 days",
                            remediation_cmd=(
                                f"aws ec2 delete-nat-gateway "
                                f"--nat-gateway-id {gw_id} --region {self.region}"
                            ),
                        )
                    )

        return findings
