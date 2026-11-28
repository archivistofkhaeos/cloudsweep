from cloudsweep.models import Finding, ServiceType
from cloudsweep.scanners.base import BaseScanner


class EbsVolumeScanner(BaseScanner):
    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        ec2 = self.session.client("ec2", region_name=self.region)
        paginator = ec2.get_paginator("describe_volumes")

        for page in paginator.paginate():
            for vol in page.get("Volumes", []):
                vol_id = vol["VolumeId"]
                size_gb = vol["Size"]
                vol_type = vol["VolumeType"]
                state = vol["State"]

                if state == "available":
                    rate_per_gb = 0.08 if vol_type == "gp3" else 0.10
                    waste = round(size_gb * rate_per_gb, 2)
                    findings.append(
                        Finding(
                            service=ServiceType.EBS,
                            region=self.region,
                            resource_id=vol_id,
                            monthly_waste_usd=waste,
                            reason=f"Unattached {size_gb}GB {vol_type} volume",
                            remediation_cmd=(
                                f"aws ec2 delete-volume "
                                f"--volume-id {vol_id} --region {self.region}"
                            ),
                        )
                    )
                elif state == "in-use" and vol_type == "gp2" and size_gb <= 1000:
                    monthly_savings = round(size_gb * 0.02, 2)
                    if monthly_savings >= 1.0:
                        findings.append(
                            Finding(
                                service=ServiceType.EBS,
                                region=self.region,
                                resource_id=vol_id,
                                monthly_waste_usd=monthly_savings,
                                reason=f"gp2 volume eligible for 20% gp3 upgrade savings ({size_gb}GB)",
                                remediation_cmd=(
                                    f"aws ec2 modify-volume "
                                    f"--volume-id {vol_id} --volume-type gp3 --region {self.region}"
                                ),
                            )
                        )

        return findings
