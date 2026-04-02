"""
tests/test_ec2.py — moto-based tests for scanner/ec2.py
"""
import boto3
import pytest
from moto import mock_aws

from scanner.ec2 import scan_ec2


@mock_aws
def test_se020_ssh_open_to_world(aws_session):
    """SE-020: SG with SSH open to 0.0.0.0/0 should produce CRITICAL finding."""
    ec2 = aws_session.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(
        GroupName="open-ssh", Description="test", VpcId=_get_default_vpc(ec2)
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    findings = scan_ec2(aws_session, ["us-east-1"])
    se020 = [f for f in findings if f.rule_id == "SE-020"]
    assert len(se020) >= 1
    assert se020[0].severity == "CRITICAL"
    assert se020[0].severity_score == 9.2


@mock_aws
def test_se020_restricted_ssh_no_finding(aws_session):
    """SE-020: SG with SSH restricted to 10.0.0.0/8 should NOT trigger."""
    ec2 = aws_session.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(
        GroupName="restricted-ssh", Description="test", VpcId=_get_default_vpc(ec2)
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
            }
        ],
    )

    findings = scan_ec2(aws_session, ["us-east-1"])
    assert not any(f.rule_id == "SE-020" for f in findings)


@mock_aws
def test_se021_rdp_open_to_world(aws_session):
    """SE-021: SG with RDP open to 0.0.0.0/0 should produce CRITICAL finding."""
    ec2 = aws_session.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(
        GroupName="open-rdp", Description="test", VpcId=_get_default_vpc(ec2)
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 3389,
                "ToPort": 3389,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    findings = scan_ec2(aws_session, ["us-east-1"])
    assert any(f.rule_id == "SE-021" for f in findings)


@mock_aws
def test_se024_all_ports_open(aws_session):
    """SE-024: SG with all traffic from 0.0.0.0/0 should produce CRITICAL finding."""
    ec2 = aws_session.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(
        GroupName="open-all", Description="test", VpcId=_get_default_vpc(ec2)
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    findings = scan_ec2(aws_session, ["us-east-1"])
    assert any(f.rule_id == "SE-024" for f in findings)


@mock_aws
def test_scan_returns_list(aws_session):
    """Basic sanity: scan_ec2 always returns a list."""
    findings = scan_ec2(aws_session, ["us-east-1"])
    assert isinstance(findings, list)


# ---- Helpers ----

def _get_default_vpc(ec2_client) -> str:
    """Return the default VPC ID created by moto."""
    vpcs = ec2_client.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])
    return vpcs["Vpcs"][0]["VpcId"]
