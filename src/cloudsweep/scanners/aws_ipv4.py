from cloudsweep.models import Finding, ServiceType
from cloudsweep.scanners.base import BaseScanner


class ElasticIpScanner(BaseScanner):
    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        ec2 = self.session.client("ec2", region_name=self.region)
        addresses = ec2.describe_addresses().get("Addresses", [])

        for addr in addresses:
            if "AssociationId" not in addr:
                alloc_id = addr.get("AllocationId", addr.get("PublicIp", "unknown"))
                ip = addr.get("PublicIp", "unknown")
                findings.append(
                    Finding(
                        service=ServiceType.IPV4,
                        region=self.region,
                        resource_id=alloc_id,
                        resource_name=ip,
                        monthly_waste_usd=3.65,
                        reason=f"Unattached Elastic IPv4 ({ip})",
                        remediation_cmd=(
                            f"aws ec2 release-address "
                            f"--allocation-id {alloc_id} --region {self.region}"
                        ),
                    )
                )

        return findings
