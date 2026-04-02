"""
tests/test_cloudtrail.py - moto-based tests for scanner/cloudtrail.py
"""
import pytest
from moto import mock_aws

from scanner.cloudtrail import scan_cloudtrail


@mock_aws
def test_se040_no_multiregion_trail(aws_session):
    """SE-040: No multi-region trail should produce a HIGH finding."""
    findings = scan_cloudtrail(aws_session, ["us-east-1"])
    assert any(f.rule_id == "SE-040" for f in findings)
    se040 = [f for f in findings if f.rule_id == "SE-040"]
    assert se040[0].severity == "HIGH"


@mock_aws
def test_se041_log_validation_disabled(aws_session):
    """SE-041: Trail without log file validation should produce a finding."""
    import boto3
    s3 = aws_session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="ct-test-bucket")

    ct = aws_session.client("cloudtrail", region_name="us-east-1")
    ct.create_trail(
        Name="test-trail",
        S3BucketName="ct-test-bucket",
        EnableLogFileValidation=False,
    )
    ct.start_logging(Name="test-trail")

    findings = scan_cloudtrail(aws_session, ["us-east-1"])
    assert any(f.rule_id == "SE-041" for f in findings)


@mock_aws
def test_se040_resolved_with_multiregion_trail(aws_session):
    """SE-040: A valid multi-region trail that is logging should clear the finding."""
    s3 = aws_session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="ct-mr-bucket")

    ct = aws_session.client("cloudtrail", region_name="us-east-1")
    ct.create_trail(
        Name="mr-trail",
        S3BucketName="ct-mr-bucket",
        IsMultiRegionTrail=True,
        EnableLogFileValidation=True,
    )
    ct.start_logging(Name="mr-trail")

    findings = scan_cloudtrail(aws_session, ["us-east-1"])
    assert not any(f.rule_id == "SE-040" for f in findings)


@mock_aws
def test_scan_returns_list(aws_session):
    findings = scan_cloudtrail(aws_session, ["us-east-1"])
    assert isinstance(findings, list)
