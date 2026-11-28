from abc import ABC, abstractmethod
import boto3
from cloudsweep.models import Finding


class BaseScanner(ABC):
    def __init__(self, session: boto3.Session, region: str):
        self.session = session
        self.region = region

    @abstractmethod
    def scan(self) -> list[Finding]:
        """Audit the given region and return detected zombie findings."""
        pass
