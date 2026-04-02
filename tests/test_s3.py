"""
tests/test_s3.py — moto-based tests for scanner/s3.py
"""
import boto3
import pytest
from moto import mock_aws

from scanner.s3 import scan_s3


@mock_aws
def test_se001_public_acl_detected(aws_session):
    """SE-001: Public ACL bucket should produce a CRITICAL finding."""
    s3 = aws_session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="test-public-bucket")
    s3.put_bucket_acl(Bucket="test-public-bucket", ACL="public-read")

    findings = scan_s3(aws_session, ["us-east-1"])
    se001 = [f for f in findings if f.rule_id == "SE-001"]
    assert len(se001) >= 1
    assert se001[0].severity == "CRITICAL"
    assert se001[0].severity_score == 9.5


@mock_aws
def test_se001_private_bucket_no_finding(aws_session):
    """SE-001: Private bucket should NOT produce a public-ACL finding."""
    s3 = aws_session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="test-private-bucket")

    findings = scan_s3(aws_session, ["us-east-1"])
    assert not any(f.rule_id == "SE-001" for f in findings)


@mock_aws
def test_se002_block_public_access_disabled(aws_session):
    """SE-002: Disabling Block Public Access should produce a finding."""
    s3 = aws_session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="bpa-off-bucket")
    s3.put_public_access_block(
        Bucket="bpa-off-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )

    findings = scan_s3(aws_session, ["us-east-1"])
    assert any(f.rule_id == "SE-002" for f in findings)


@mock_aws
def test_se003_encryption_missing(aws_session):
    """SE-003: Bucket without encryption config should produce a finding."""
    s3 = aws_session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="no-encryption-bucket")

    findings = scan_s3(aws_session, ["us-east-1"])
    assert any(f.rule_id == "SE-003" for f in findings)


@mock_aws
def test_se004_versioning_disabled(aws_session):
    """SE-004: Bucket without versioning should produce a finding."""
    s3 = aws_session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="no-version-bucket")

    findings = scan_s3(aws_session, ["us-east-1"])
    assert any(f.rule_id == "SE-004" for f in findings)


@mock_aws
def test_se005_logging_disabled(aws_session):
    """SE-005: Bucket without access logging should produce a finding."""
    s3 = aws_session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="no-logging-bucket")

    findings = scan_s3(aws_session, ["us-east-1"])
    assert any(f.rule_id == "SE-005" for f in findings)


@mock_aws
def test_findings_have_remediation(aws_session):
    """All findings must include non-empty remediation fields."""
    s3 = aws_session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="check-remediation")

    findings = scan_s3(aws_session, ["us-east-1"])
    for f in findings:
        assert f.remediation_steps, f"Missing remediation_steps in {f.rule_id}"
        assert f.remediation_terraform, f"Missing remediation_terraform in {f.rule_id}"
        assert f.remediation_cli, f"Missing remediation_cli in {f.rule_id}"
