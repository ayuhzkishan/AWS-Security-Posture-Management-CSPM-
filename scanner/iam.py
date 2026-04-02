"""
scanner/iam.py — 7 IAM security checks (SE-010 through SE-016).
Each check catches ClientError individually.
"""
from __future__ import annotations

import csv
import io
import logging
import time
from datetime import datetime, timezone, timedelta
from typing import TYPE_CHECKING

import boto3
from botocore.exceptions import ClientError

if TYPE_CHECKING:
    from scanner.engine import Finding

logger = logging.getLogger(__name__)

_ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
_90_DAYS = timedelta(days=90)


def _make_finding(**kwargs) -> "Finding":
    from scanner.engine import Finding
    return Finding(**kwargs)


def _iam_arn(account_id: str, resource_type: str, name: str) -> str:
    return f"arn:aws:iam::{account_id}:{resource_type}/{name}"


def scan_iam(session: boto3.Session, regions: list[str]) -> list["Finding"]:
    """Run all 7 IAM security checks."""
    findings: list = []
    iam = session.client("iam")
    now = datetime.now(timezone.utc)

    # Fetch account ID once for ARN construction
    try:
        sts = session.client("sts")
        account_id = sts.get_caller_identity()["Account"]
    except Exception:
        account_id = "unknown"

    # Fetch all users once — reused by multiple checks
    all_users: list[dict] = []
    try:
        paginator = iam.get_paginator("list_users")
        for page in paginator.paginate():
            all_users.extend(page["Users"])
    except ClientError as e:
        logger.error(f"[IAM] list_users failed: {e}")

    # ── SE-010: Direct AdministratorAccess Policy ─────────────────────────
    for user in all_users:
        uname = user["UserName"]
        try:
            paginator = iam.get_paginator("list_attached_user_policies")
            for page in paginator.paginate(UserName=uname):
                for policy in page["AttachedPolicies"]:
                    if policy["PolicyArn"] == _ADMIN_POLICY_ARN:
                        findings.append(_make_finding(
                            rule_id="SE-010",
                            title=f"IAM user '{uname}' has AdministratorAccess directly attached",
                            description=(
                                f"IAM user '{uname}' has the AWS-managed AdministratorAccess policy "
                                "directly attached. This grants unrestricted access to all AWS services "
                                "and violates the principle of least privilege."
                            ),
                            severity="CRITICAL",
                            severity_score=9.8,
                            service="IAM",
                            resource_id=uname,
                            resource_arn=_iam_arn(account_id, "user", uname),
                            region="global",
                            cis_control_ids=["1.16"],
                            nist_control_ids=["AC-6"],
                            remediation_steps=(
                                "1. Detach the AdministratorAccess policy from the user.\n"
                                "2. Create an IAM group with the minimum required permissions.\n"
                                "3. Add the user to the group instead.\n"
                                "4. Review and follow the principle of least privilege.\n"
                                "5. Use permission boundaries for additional guardrails."
                            ),
                            remediation_terraform=(
                                '# Detach admin policy from user — use group-based access instead\n'
                                'resource "aws_iam_group_policy_attachment" "limited_access" {\n'
                                '  group      = aws_iam_group.security_group.name\n'
                                '  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"\n'
                                '}'
                            ),
                            remediation_cli=(
                                f"aws iam detach-user-policy --user-name {uname} "
                                f"--policy-arn {_ADMIN_POLICY_ARN}"
                            ),
                        ))
        except ClientError as e:
            logger.warning(f"[IAM] SE-010 list_attached_user_policies({uname}): {e}")

    # ── SE-011: Access Keys Older Than 90 Days ────────────────────────────
    for user in all_users:
        uname = user["UserName"]
        try:
            keys = iam.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
            for key in keys:
                if key["Status"] != "Active":
                    continue
                age = now - key["CreateDate"]
                if age > _90_DAYS:
                    key_id = key["AccessKeyId"]
                    findings.append(_make_finding(
                        rule_id="SE-011",
                        title=f"IAM user '{uname}' has an access key older than 90 days",
                        description=(
                            f"Access key '{key_id}' for IAM user '{uname}' was created "
                            f"{age.days} days ago and is still active. "
                            "Stale credentials increase the risk of compromise from undetected leaks."
                        ),
                        severity="HIGH",
                        severity_score=7.8,
                        service="IAM",
                        resource_id=uname,
                        resource_arn=_iam_arn(account_id, "user", uname),
                        region="global",
                        cis_control_ids=["1.14"],
                        nist_control_ids=["IA-5"],
                        remediation_steps=(
                            "1. Create a new access key for the user.\n"
                            "2. Update all services/applications to use the new key.\n"
                            "3. Deactivate the old key and monitor for any usage.\n"
                            "4. Delete the old key after confirming no usage.\n"
                            "5. Set up a rotation reminder or automate via AWS Config."
                        ),
                        remediation_terraform=(
                            '# Rotate access keys via IAM; Terraform can manage new keys\n'
                            'resource "aws_iam_access_key" "rotated" {\n'
                            f'  user = "{uname}"\n'
                            '}'
                        ),
                        remediation_cli=(
                            f"aws iam update-access-key --user-name {uname} "
                            f"--access-key-id {key_id} --status Inactive\n"
                            f"# Then: aws iam delete-access-key --user-name {uname} "
                            f"--access-key-id {key_id}"
                        ),
                    ))
        except ClientError as e:
            logger.warning(f"[IAM] SE-011 list_access_keys({uname}): {e}")

    # ── SE-012: Root Account Has Active Access Keys ───────────────────────
    try:
        summary = iam.get_account_summary().get("SummaryMap", {})
        if summary.get("AccountAccessKeysPresent", 0) > 0:
            findings.append(_make_finding(
                rule_id="SE-012",
                title="Root account has active access keys",
                description=(
                    "The AWS root account has one or more active programmatic access keys. "
                    "Root access keys grant unrestricted access to the entire account and "
                    "should never exist — use IAM roles instead."
                ),
                severity="CRITICAL",
                severity_score=10.0,
                service="IAM",
                resource_id="root-account",
                resource_arn=f"arn:aws:iam::{account_id}:root",
                region="global",
                cis_control_ids=["1.4"],
                nist_control_ids=["AC-2"],
                remediation_steps=(
                    "1. Log in to the AWS Management Console as the root user.\n"
                    "2. Navigate to My Security Credentials → Access keys.\n"
                    "3. Delete ALL root access keys immediately.\n"
                    "4. Create an IAM user or assume a role with required permissions instead.\n"
                    "5. Enable MFA on the root account."
                ),
                remediation_terraform=(
                    '# Root access keys cannot be managed via Terraform.\n'
                    '# Delete them manually through the AWS console.'
                ),
                remediation_cli=(
                    "# List root access keys:\n"
                    "aws iam list-access-keys\n"
                    "# Delete the root key (you must be logged in as root):\n"
                    "aws iam delete-access-key --access-key-id ROOT_KEY_ID"
                ),
            ))
    except ClientError as e:
        logger.warning(f"[IAM] SE-012 get_account_summary: {e}")

    # ── SE-013: IAM Users Without MFA ────────────────────────────────────
    users_no_mfa: list[str] = []
    for user in all_users:
        uname = user["UserName"]
        # Only check users who have console access (PasswordLastUsed set)
        if not user.get("PasswordLastUsed"):
            continue
        try:
            mfa_devices = iam.list_mfa_devices(UserName=uname).get("MFADevices", [])
            if not mfa_devices:
                users_no_mfa.append(uname)
        except ClientError as e:
            logger.warning(f"[IAM] SE-013 list_mfa_devices({uname}): {e}")

    if users_no_mfa:
        count = len(users_no_mfa)
        sample = ", ".join(users_no_mfa[:5])
        findings.append(_make_finding(
            rule_id="SE-013",
            title=f"{count} IAM user(s) with console access do not have MFA enabled",
            description=(
                f"{count} IAM user(s) have console access but no MFA device registered. "
                f"Sample affected users: {sample}. "
                "Without MFA, a compromised password alone is sufficient to gain access."
            ),
            severity="HIGH",
            severity_score=8.0,
            service="IAM",
            resource_id=f"{count}-users-no-mfa",
            resource_arn=f"arn:aws:iam::{account_id}:user/*",
            region="global",
            cis_control_ids=["1.10"],
            nist_control_ids=["IA-2"],
            remediation_steps=(
                "1. Identify all IAM users without MFA: aws iam list-users then check each.\n"
                "2. For each user, go to IAM → Users → Security credentials → MFA device.\n"
                "3. Assign a virtual, hardware, or FIDO2 MFA device.\n"
                "4. Enforce MFA via an IAM policy condition (aws:MultiFactorAuthPresent).\n"
                "5. Consider using AWS SSO with MFA for centralized management."
            ),
            remediation_terraform=(
                '# Enforce MFA via IAM policy condition\n'
                'data "aws_iam_policy_document" "require_mfa" {\n'
                '  statement {\n'
                '    effect    = "Deny"\n'
                '    actions   = ["*"]\n'
                '    resources = ["*"]\n'
                '    condition {\n'
                '      test     = "BoolIfExists"\n'
                '      variable = "aws:MultiFactorAuthPresent"\n'
                '      values   = ["false"]\n'
                '    }\n'
                '  }\n'
                '}'
            ),
            remediation_cli=(
                "# List users without MFA:\n"
                "aws iam list-users --query 'Users[*].UserName' --output text | \\\n"
                "  xargs -I{} aws iam list-mfa-devices --user-name {}"
            ),
        ))

    # ── SE-014: Weak Password Policy ─────────────────────────────────────
    try:
        policy = iam.get_account_password_policy().get("PasswordPolicy", {})
        weak = (
            policy.get("MinimumPasswordLength", 0) < 14
            or not policy.get("RequireSymbols", False)
            or not policy.get("RequireNumbers", False)
            or not policy.get("RequireUppercaseCharacters", False)
            or not policy.get("RequireLowercaseCharacters", False)
        )
        if weak:
            findings.append(_make_finding(
                rule_id="SE-014",
                title="IAM account password policy does not meet minimum security requirements",
                description=(
                    "The account-level IAM password policy does not enforce minimum length of 14 "
                    "or is missing complexity requirements (symbols, numbers, upper/lower case). "
                    "Weak password policies increase brute-force risk."
                ),
                severity="MEDIUM",
                severity_score=6.0,
                service="IAM",
                resource_id="account-password-policy",
                resource_arn=f"arn:aws:iam::{account_id}:account-password-policy",
                region="global",
                cis_control_ids=["1.8"],
                nist_control_ids=["IA-5"],
                remediation_steps=(
                    "1. Go to IAM → Account settings → Password policy.\n"
                    "2. Set minimum password length to 14 or more.\n"
                    "3. Enable all complexity requirements: uppercase, lowercase, numbers, symbols.\n"
                    "4. Set a password expiration of 90 days.\n"
                    "5. Prevent password reuse for at least 24 previous passwords."
                ),
                remediation_terraform=(
                    'resource "aws_iam_account_password_policy" "strict" {\n'
                    '  minimum_password_length        = 14\n'
                    '  require_symbols                = true\n'
                    '  require_numbers                = true\n'
                    '  require_uppercase_characters   = true\n'
                    '  require_lowercase_characters   = true\n'
                    '  allow_users_to_change_password = true\n'
                    '  max_password_age               = 90\n'
                    '  password_reuse_prevention      = 24\n'
                    '}'
                ),
                remediation_cli=(
                    "aws iam update-account-password-policy "
                    "--minimum-password-length 14 "
                    "--require-symbols --require-numbers "
                    "--require-uppercase-characters --require-lowercase-characters "
                    "--max-password-age 90 --password-reuse-prevention 24"
                ),
            ))
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "NoSuchEntity":
            # No password policy set at all
            findings.append(_make_finding(
                rule_id="SE-014",
                title="No IAM account password policy is configured",
                description=(
                    "No custom password policy is set for this AWS account. "
                    "AWS applies an extremely permissive default, which allows weak passwords."
                ),
                severity="MEDIUM",
                severity_score=6.0,
                service="IAM",
                resource_id="account-password-policy",
                resource_arn=f"arn:aws:iam::{account_id}:account-password-policy",
                region="global",
                cis_control_ids=["1.8"],
                nist_control_ids=["IA-5"],
                remediation_steps=(
                    "1. Go to IAM → Account settings → Password policy.\n"
                    "2. Set minimum password length to 14 or more.\n"
                    "3. Enable all complexity requirements.\n"
                    "4. Set password expiration to 90 days.\n"
                    "5. Prevent password reuse."
                ),
                remediation_terraform=(
                    'resource "aws_iam_account_password_policy" "strict" {\n'
                    '  minimum_password_length      = 14\n'
                    '  require_symbols              = true\n'
                    '  require_numbers              = true\n'
                    '  require_uppercase_characters = true\n'
                    '  require_lowercase_characters = true\n'
                    '  max_password_age             = 90\n'
                    '  password_reuse_prevention    = 24\n'
                    '}'
                ),
                remediation_cli=(
                    "aws iam update-account-password-policy "
                    "--minimum-password-length 14 --require-symbols "
                    "--require-numbers --require-uppercase-characters "
                    "--require-lowercase-characters"
                ),
            ))
        else:
            logger.warning(f"[IAM] SE-014 get_account_password_policy: {e}")

    # ── SE-015: Wildcard Action in IAM Role Inline Policy ────────────────
    try:
        role_paginator = iam.get_paginator("list_roles")
        for role_page in role_paginator.paginate():
            for role in role_page["Roles"]:
                rname = role["RoleName"]
                try:
                    policy_paginator = iam.get_paginator("list_role_policies")
                    for policy_page in policy_paginator.paginate(RoleName=rname):
                        for pname in policy_page["PolicyNames"]:
                            try:
                                inline = iam.get_role_policy(RoleName=rname, PolicyName=pname)
                                doc = inline.get("PolicyDocument", {})
                                stmts = doc.get("Statement", [])
                                for stmt in stmts:
                                    effect = stmt.get("Effect", "")
                                    action = stmt.get("Action", [])
                                    if isinstance(action, str):
                                        action = [action]
                                    if effect == "Allow" and "*" in action:
                                        findings.append(_make_finding(
                                            rule_id="SE-015",
                                            title=f"IAM role '{rname}' inline policy '{pname}' uses wildcard Action:*",
                                            description=(
                                                f"The inline policy '{pname}' on IAM role '{rname}' contains "
                                                "a statement with Effect=Allow and Action='*'. "
                                                "This grants the role unrestricted access to all AWS APIs."
                                            ),
                                            severity="HIGH",
                                            severity_score=8.2,
                                            service="IAM",
                                            resource_id=rname,
                                            resource_arn=role["Arn"],
                                            region="global",
                                            cis_control_ids=[],
                                            nist_control_ids=["AC-6"],
                                            remediation_steps=(
                                                "1. Identify which services this role actually needs access to.\n"
                                                "2. Replace the wildcard Action:* with specific actions.\n"
                                                "3. Use AWS Policy Generator or IAM Access Analyzer to right-size.\n"
                                                "4. Update the inline policy or replace with a managed policy.\n"
                                                "5. Test the role's functionality after restricting permissions."
                                            ),
                                            remediation_terraform=(
                                                '# Replace wildcard with least-privilege actions\n'
                                                'data "aws_iam_policy_document" "least_privilege" {\n'
                                                '  statement {\n'
                                                '    effect    = "Allow"\n'
                                                '    actions   = ["s3:GetObject", "s3:PutObject"]  # example\n'
                                                '    resources = ["arn:aws:s3:::my-bucket/*"]\n'
                                                '  }\n'
                                                '}'
                                            ),
                                            remediation_cli=(
                                                f"# Delete the overly permissive inline policy:\n"
                                                f"aws iam delete-role-policy --role-name {rname} --policy-name {pname}\n"
                                                f"# Then attach a least-privilege managed policy."
                                            ),
                                        ))
                                        break
                            except ClientError as e:
                                logger.warning(f"[IAM] SE-015 get_role_policy({rname},{pname}): {e}")
                except ClientError as e:
                    logger.warning(f"[IAM] SE-015 list_role_policies({rname}): {e}")
    except ClientError as e:
        logger.warning(f"[IAM] SE-015 list_roles: {e}")

    # ── SE-016: Unused Credentials (90+ Days) ────────────────────────────
    try:
        # generate_credential_report may need a retry
        for attempt in range(3):
            resp = iam.generate_credential_report()
            if resp.get("State") == "COMPLETE":
                break
            time.sleep(2)

        report = iam.get_credential_report()
        content = report["Content"].decode("utf-8")
        reader = csv.DictReader(io.StringIO(content))
        for row in reader:
            if row.get("user") == "<root_account>":
                continue
            if row.get("password_enabled", "false").lower() != "true":
                continue
            last_used_str = row.get("password_last_used", "N/A")
            if last_used_str in ("N/A", "no_information", ""):
                continue
            try:
                last_used = datetime.fromisoformat(last_used_str.replace("Z", "+00:00"))
                if (now - last_used) > _90_DAYS:
                    uname = row["user"]
                    findings.append(_make_finding(
                        rule_id="SE-016",
                        title=f"IAM user '{uname}' has not used their credentials in 90+ days",
                        description=(
                            f"IAM user '{uname}' has a console password enabled but has not "
                            f"logged in since {last_used_str}. Stale accounts increase the attack surface."
                        ),
                        severity="MEDIUM",
                        severity_score=5.5,
                        service="IAM",
                        resource_id=uname,
                        resource_arn=_iam_arn(account_id, "user", uname),
                        region="global",
                        cis_control_ids=["1.12"],
                        nist_control_ids=["AC-2"],
                        remediation_steps=(
                            "1. Confirm the user account is no longer needed.\n"
                            "2. If inactive, disable the console password: deactivate the login profile.\n"
                            "3. Deactivate or delete any active access keys.\n"
                            "4. If the account is needed, have the user log in and rotate credentials.\n"
                            "5. Periodically audit unused accounts with the credential report."
                        ),
                        remediation_terraform=(
                            '# No Terraform resource exists; use CLI to disable.\n'
                            '# Remove the user if confirmed inactive:\n'
                            f'# resource "aws_iam_user" "deprecated" {{ name = "{uname}" }}'
                        ),
                        remediation_cli=(
                            f"aws iam delete-login-profile --user-name {uname}\n"
                            f"# Or disable their access keys:\n"
                            f"aws iam list-access-keys --user-name {uname}"
                        ),
                    ))
            except ValueError:
                continue
    except ClientError as e:
        logger.warning(f"[IAM] SE-016 credential report: {e}")

    return findings
