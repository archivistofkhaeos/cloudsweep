import shlex
from cloudsweep.models import Finding, ServiceType
from cloudsweep.scanners.base import BaseScanner


class CloudWatchLogsScanner(BaseScanner):
    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        logs = self.session.client("logs", region_name=self.region)
        paginator = logs.get_paginator("describe_log_groups")

        for page in paginator.paginate():
            for group in page.get("logGroups", []):
                group_name = group["logGroupName"]
                stored_bytes = group.get("storedBytes", 0)
                size_gb = stored_bytes / (1024**3)

                if "retentionInDays" not in group and size_gb >= 1.0:
                    waste = round(size_gb * 0.03, 2)
                    findings.append(
                        Finding(
                            service=ServiceType.LOGS,
                            region=self.region,
                            resource_id=group_name,
                            monthly_waste_usd=waste,
                            reason=f"No retention policy configured ({size_gb:.1f}GB accumulated)",
                            remediation_cmd=(
                                f"aws logs put-retention-policy "
                                f"--log-group-name {shlex.quote(group_name)} "
                                f"--retention-in-days 30 --region {self.region}"
                            ),
                        )
                    )

        return findings
