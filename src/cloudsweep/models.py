from enum import Enum
from pydantic import BaseModel, Field


class ServiceType(str, Enum):
    NAT_GATEWAY = "NAT Gateway"
    EBS = "EBS Volume"
    IPV4 = "Elastic IPv4"
    LOGS = "CloudWatch Logs"


class Finding(BaseModel):
    service: ServiceType
    region: str
    resource_id: str
    resource_name: str | None = None
    monthly_waste_usd: float = Field(ge=0.0)
    reason: str
    remediation_cmd: str

    def masked_resource_id(self) -> str:
        """Masks resource ID for free preview tier."""
        if len(self.resource_id) <= 8:
            return self.resource_id[:3] + "****"
        return f"{self.resource_id[:8]}****"


class ScanSummary(BaseModel):
    findings: list[Finding] = []
    total_waste_usd: float = 0.0
    regions_scanned: list[str] = []

    def calculate_total(self) -> None:
        self.total_waste_usd = round(sum(f.monthly_waste_usd for f in self.findings), 2)
