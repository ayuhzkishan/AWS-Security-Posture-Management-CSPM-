"""
tests/test_iam.py — moto-based tests for scanner/iam.py
"""
import boto3
import pytest
from moto import mock_aws

from scanner.iam import scan_iam


@mock_aws
def test_se010_direct_admin_policy(aws_session):
    """SE-010: User with AdministratorAccess directly attached should trigger finding."""
    iam = aws_session.client("iam")
    iam.create_user(UserName="test-admin")
    iam.attach_user_policy(
        UserName="test-admin",
        PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess",
    )

    findings = scan_iam(aws_session, ["us-east-1"])
    se010 = [f for f in findings if f.rule_id == "SE-010"]
    assert len(se010) >= 1
    assert se010[0].severity == "CRITICAL"


@mock_aws
def test_se012_root_access_key(aws_session):
    """SE-012: Root access key check should run without error."""
    findings = scan_iam(aws_session, ["us-east-1"])
    # moto may or may not trigger this; just ensure no crash
    assert isinstance(findings, list)


@mock_aws
def test_se014_weak_password_policy(aws_session):
    """SE-014: Weak password policy should produce a finding."""
    iam = aws_session.client("iam")
    iam.update_account_password_policy(
        MinimumPasswordLength=8,
        RequireSymbols=False,
        RequireNumbers=True,
        RequireUppercaseCharacters=True,
        RequireLowercaseCharacters=True,
    )

    findings = scan_iam(aws_session, ["us-east-1"])
    assert any(f.rule_id == "SE-014" for f in findings)


@mock_aws
def test_se014_strong_password_policy_no_finding(aws_session):
    """SE-014: Strong password policy should NOT trigger a finding."""
    iam = aws_session.client("iam")
    iam.update_account_password_policy(
        MinimumPasswordLength=14,
        RequireSymbols=True,
        RequireNumbers=True,
        RequireUppercaseCharacters=True,
        RequireLowercaseCharacters=True,
    )

    findings = scan_iam(aws_session, ["us-east-1"])
    assert not any(f.rule_id == "SE-014" for f in findings)


@mock_aws
def test_se010_no_admin_policy_no_finding(aws_session):
    """SE-010: User with no admin policy should NOT trigger SE-010."""
    iam = aws_session.client("iam")
    # Create a user with no policies attached at all
    iam.create_user(UserName="regular-user")
    findings = scan_iam(aws_session, ["us-east-1"])
    assert not any(f.rule_id == "SE-010" for f in findings)


@mock_aws
def test_scan_returns_list(aws_session):
    """Basic sanity: scan_iam always returns a list."""
    findings = scan_iam(aws_session, ["us-east-1"])
    assert isinstance(findings, list)
