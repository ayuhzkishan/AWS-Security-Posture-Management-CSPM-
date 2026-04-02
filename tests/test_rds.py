"""
tests/test_rds.py - moto-based tests for scanner/rds.py
"""
import pytest
from moto import mock_aws

from scanner.rds import scan_rds


@mock_aws
def test_se030_publicly_accessible(aws_session):
    rds = aws_session.client("rds", region_name="us-east-1")
    rds.create_db_instance(
        DBInstanceIdentifier="public-db",
        DBInstanceClass="db.t3.micro",
        Engine="mysql",
        MasterUsername="admin",
        MasterUserPassword="Password123!",
        PubliclyAccessible=True,
    )
    findings = scan_rds(aws_session, ["us-east-1"])
    se030 = [f for f in findings if f.rule_id == "SE-030"]
    assert len(se030) >= 1
    assert se030[0].severity == "CRITICAL"


@mock_aws
def test_se031_unencrypted_storage(aws_session):
    rds = aws_session.client("rds", region_name="us-east-1")
    rds.create_db_instance(
        DBInstanceIdentifier="unencrypted-db",
        DBInstanceClass="db.t3.micro",
        Engine="mysql",
        MasterUsername="admin",
        MasterUserPassword="Password123!",
        StorageEncrypted=False,
    )
    findings = scan_rds(aws_session, ["us-east-1"])
    assert any(f.rule_id == "SE-031" for f in findings)


@mock_aws
def test_se032_no_backup(aws_session):
    rds = aws_session.client("rds", region_name="us-east-1")
    rds.create_db_instance(
        DBInstanceIdentifier="no-backup-db",
        DBInstanceClass="db.t3.micro",
        Engine="mysql",
        MasterUsername="admin",
        MasterUserPassword="Password123!",
        BackupRetentionPeriod=0,
    )
    findings = scan_rds(aws_session, ["us-east-1"])
    assert any(f.rule_id == "SE-032" for f in findings)


@mock_aws
def test_se030_private_db_no_finding(aws_session):
    rds = aws_session.client("rds", region_name="us-east-1")
    rds.create_db_instance(
        DBInstanceIdentifier="private-db",
        DBInstanceClass="db.t3.micro",
        Engine="mysql",
        MasterUsername="admin",
        MasterUserPassword="Password123!",
        PubliclyAccessible=False,
    )
    findings = scan_rds(aws_session, ["us-east-1"])
    assert not any(f.rule_id == "SE-030" for f in findings)


@mock_aws
def test_scan_returns_list(aws_session):
    findings = scan_rds(aws_session, ["us-east-1"])
    assert isinstance(findings, list)
