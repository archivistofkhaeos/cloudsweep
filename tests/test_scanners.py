import boto3
from moto import mock_aws

from cloudsweep.models import ServiceType
from cloudsweep.scanners.aws_ebs import EbsVolumeScanner
from cloudsweep.scanners.aws_ipv4 import ElasticIpScanner
from cloudsweep.scanners.aws_nat import NatGatewayScanner


@mock_aws
def test_ebs_scanner_flags_unattached_volume():
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2", region_name="us-east-1")
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=100, VolumeType="gp3")

    findings = EbsVolumeScanner(session, "us-east-1").scan()

    assert len(findings) == 1
    assert findings[0].service == ServiceType.EBS
    assert findings[0].monthly_waste_usd == 8.00


@mock_aws
def test_eip_scanner_flags_unassociated_ip():
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2", region_name="us-east-1")
    ec2.allocate_address(Domain="vpc")

    findings = ElasticIpScanner(session, "us-east-1").scan()

    assert len(findings) == 1
    assert findings[0].service == ServiceType.IPV4
    assert findings[0].monthly_waste_usd == 3.65


@mock_aws
def test_nat_scanner_flags_idle_gateway():
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2", region_name="us-east-1")

    vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.0.1.0/24")["Subnet"]["SubnetId"]
    alloc_id = ec2.allocate_address(Domain="vpc")["AllocationId"]
    ec2.create_nat_gateway(SubnetId=subnet_id, AllocationId=alloc_id)

    findings = NatGatewayScanner(session, "us-east-1", min_age_days=0).scan()

    assert len(findings) == 1
    assert findings[0].service == ServiceType.NAT_GATEWAY
    assert findings[0].monthly_waste_usd == 32.85
