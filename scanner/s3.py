"""
scanner/s3.py — 5 S3 security checks (SE-001 through SE-005).
Each check catches ClientError individually so one failure doesn't abort the rest.
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import boto3
from botocore.exceptions import ClientError

if TYPE_CHECKING:
    from scanner.engine import Finding

logger = logging.getLogger(__name__)


def _make_finding(**kwargs) -> "Finding":
    from scanner.engine import Finding
    return Finding(**kwargs)


def _bucket_arn(bucket_name: str) -> str:
    return f"arn:aws:s3:::{bucket_name}"


def scan_s3(session: boto3.Session, regions: list[str]) -> list["Finding"]:
    """Run all 5 S3 security checks and return a list of Findings."""
    findings: list = []
    s3 = session.client("s3")

    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except ClientError as e:
        logger.error(f"[S3] list_buckets failed: {e}")
        return findings

    for bucket in buckets:
        name = bucket["Name"]
        arn = _bucket_arn(name)

        # ── SE-001: Public ACL ────────────────────────────────────────────
        try:
            acl = s3.get_bucket_acl(Bucket=name)
            public_uris = {
                "http://acs.amazonaws.com/groups/global/AllUsers",
                "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
            }
            for grant in acl.get("Grants", []):
                grantee = grant.get("Grantee", {})
                if grantee.get("URI") in public_uris:
                    findings.append(_make_finding(
                        rule_id="SE-001",
                        title=f"S3 Bucket '{name}' grants public ACL access",
                        description=(
                            f"The S3 bucket '{name}' has an ACL that grants access to "
                            "AllUsers or AuthenticatedUsers, making it publicly readable or writable."
                        ),
                        severity="CRITICAL",
                        severity_score=9.5,
                        service="S3",
                        resource_id=name,
                        resource_arn=arn,
                        region="global",
                        cis_control_ids=["2.1.1"],
                        nist_control_ids=["SC-7", "AC-3"],
                        remediation_steps=(
                            "1. Open the AWS S3 console and navigate to the bucket.\n"
                            "2. Go to the Permissions tab.\n"
                            "3. Under Access control list (ACL), click Edit.\n"
                            "4. Remove all grants to 'Everyone (public access)' and 'Authenticated users group'.\n"
                            "5. Save changes. Enable Block Public Access for additional protection."
                        ),
                        remediation_terraform=(
                            'resource "aws_s3_bucket_acl" "example" {\n'
                            f'  bucket = "{name}"\n'
                            '  acl    = "private"\n'
                            '}'
                        ),
                        remediation_cli=(
                            f"aws s3api put-bucket-acl --bucket {name} --acl private"
                        ),
                    ))
                    break
        except ClientError as e:
            logger.warning(f"[S3] SE-001 get_bucket_acl({name}): {e}")

        # ── SE-002: Block Public Access ───────────────────────────────────
        try:
            bpa = s3.get_public_access_block(Bucket=name)
            config = bpa.get("PublicAccessBlockConfiguration", {})
            if not all([
                config.get("BlockPublicAcls", False),
                config.get("IgnorePublicAcls", False),
                config.get("BlockPublicPolicy", False),
                config.get("RestrictPublicBuckets", False),
            ]):
                findings.append(_make_finding(
                    rule_id="SE-002",
                    title=f"S3 Bucket '{name}' Block Public Access is not fully enabled",
                    description=(
                        f"The S3 bucket '{name}' does not have all four Block Public Access "
                        "settings enabled. This may allow public objects or policies."
                    ),
                    severity="HIGH",
                    severity_score=8.5,
                    service="S3",
                    resource_id=name,
                    resource_arn=arn,
                    region="global",
                    cis_control_ids=["2.1.2"],
                    nist_control_ids=["SC-7"],
                    remediation_steps=(
                        "1. Open the AWS S3 console and navigate to the bucket.\n"
                        "2. Go to Permissions → Block public access.\n"
                        "3. Enable all four settings:\n"
                        "   - Block public ACLs\n"
                        "   - Ignore public ACLs\n"
                        "   - Block public bucket policies\n"
                        "   - Restrict public buckets\n"
                        "4. Save changes."
                    ),
                    remediation_terraform=(
                        'resource "aws_s3_bucket_public_access_block" "example" {\n'
                        f'  bucket                  = "{name}"\n'
                        '  block_public_acls       = true\n'
                        '  ignore_public_acls      = true\n'
                        '  block_public_policy     = true\n'
                        '  restrict_public_buckets = true\n'
                        '}'
                    ),
                    remediation_cli=(
                        f"aws s3api put-public-access-block --bucket {name} "
                        "--public-access-block-configuration "
                        "BlockPublicAcls=true,IgnorePublicAcls=true,"
                        "BlockPublicPolicy=true,RestrictPublicBuckets=true"
                    ),
                ))
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "NoSuchPublicAccessBlockConfiguration":
                # No BPA config means it's disabled
                findings.append(_make_finding(
                    rule_id="SE-002",
                    title=f"S3 Bucket '{name}' has no Block Public Access configuration",
                    description=(
                        f"The S3 bucket '{name}' has no Block Public Access configuration set, "
                        "meaning all public-access settings default to disabled."
                    ),
                    severity="HIGH",
                    severity_score=8.5,
                    service="S3",
                    resource_id=name,
                    resource_arn=arn,
                    region="global",
                    cis_control_ids=["2.1.2"],
                    nist_control_ids=["SC-7"],
                    remediation_steps=(
                        "1. Open the AWS S3 console and navigate to the bucket.\n"
                        "2. Go to Permissions → Block public access.\n"
                        "3. Enable all four Block Public Access settings.\n"
                        "4. Save changes."
                    ),
                    remediation_terraform=(
                        'resource "aws_s3_bucket_public_access_block" "example" {\n'
                        f'  bucket                  = "{name}"\n'
                        '  block_public_acls       = true\n'
                        '  ignore_public_acls      = true\n'
                        '  block_public_policy     = true\n'
                        '  restrict_public_buckets = true\n'
                        '}'
                    ),
                    remediation_cli=(
                        f"aws s3api put-public-access-block --bucket {name} "
                        "--public-access-block-configuration "
                        "BlockPublicAcls=true,IgnorePublicAcls=true,"
                        "BlockPublicPolicy=true,RestrictPublicBuckets=true"
                    ),
                ))
            else:
                logger.warning(f"[S3] SE-002 get_public_access_block({name}): {e}")

        # ── SE-003: Encryption ────────────────────────────────────────────
        try:
            s3.get_bucket_encryption(Bucket=name)
            # If no exception, encryption is configured — pass
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in ("NoSuchServerSideEncryptionConfiguration", "ServerSideEncryptionConfigurationNotFoundError"):
                findings.append(_make_finding(
                    rule_id="SE-003",
                    title=f"S3 Bucket '{name}' does not have server-side encryption enabled",
                    description=(
                        f"The S3 bucket '{name}' has no server-side encryption configuration. "
                        "Data at rest is not encrypted."
                    ),
                    severity="HIGH",
                    severity_score=7.5,
                    service="S3",
                    resource_id=name,
                    resource_arn=arn,
                    region="global",
                    cis_control_ids=["2.1.3"],
                    nist_control_ids=["SC-28"],
                    remediation_steps=(
                        "1. Open the AWS S3 console and navigate to the bucket.\n"
                        "2. Go to Properties → Default encryption.\n"
                        "3. Click Edit and select SSE-S3 or SSE-KMS.\n"
                        "4. Save changes.\n"
                        "5. Consider using aws:kms for stronger control."
                    ),
                    remediation_terraform=(
                        'resource "aws_s3_bucket_server_side_encryption_configuration" "example" {\n'
                        f'  bucket = "{name}"\n'
                        '  rule {\n'
                        '    apply_server_side_encryption_by_default {\n'
                        '      sse_algorithm = "AES256"\n'
                        '    }\n'
                        '  }\n'
                        '}'
                    ),
                    remediation_cli=(
                        f"aws s3api put-bucket-encryption --bucket {name} "
                        '--server-side-encryption-configuration \'{"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}}]}\''
                    ),
                ))
            else:
                logger.warning(f"[S3] SE-003 get_bucket_encryption({name}): {e}")

        # ── SE-004: Versioning ────────────────────────────────────────────
        try:
            versioning = s3.get_bucket_versioning(Bucket=name)
            status = versioning.get("Status", "")
            if status != "Enabled":
                findings.append(_make_finding(
                    rule_id="SE-004",
                    title=f"S3 Bucket '{name}' does not have versioning enabled",
                    description=(
                        f"The S3 bucket '{name}' has versioning status '{status or 'Disabled'}'. "
                        "Without versioning, accidental deletes or overwrites cannot be recovered."
                    ),
                    severity="MEDIUM",
                    severity_score=5.0,
                    service="S3",
                    resource_id=name,
                    resource_arn=arn,
                    region="global",
                    cis_control_ids=[],
                    nist_control_ids=["CP-9"],
                    remediation_steps=(
                        "1. Open the AWS S3 console and navigate to the bucket.\n"
                        "2. Go to Properties → Bucket Versioning.\n"
                        "3. Click Edit and select Enable.\n"
                        "4. Save changes.\n"
                        "5. Optionally configure lifecycle rules to manage version retention costs."
                    ),
                    remediation_terraform=(
                        'resource "aws_s3_bucket_versioning" "example" {\n'
                        f'  bucket = "{name}"\n'
                        '  versioning_configuration {\n'
                        '    status = "Enabled"\n'
                        '  }\n'
                        '}'
                    ),
                    remediation_cli=(
                        f"aws s3api put-bucket-versioning --bucket {name} "
                        '--versioning-configuration Status=Enabled'
                    ),
                ))
        except ClientError as e:
            logger.warning(f"[S3] SE-004 get_bucket_versioning({name}): {e}")

        # ── SE-005: Access Logging ────────────────────────────────────────
        try:
            logging_config = s3.get_bucket_logging(Bucket=name)
            if not logging_config.get("LoggingEnabled"):
                findings.append(_make_finding(
                    rule_id="SE-005",
                    title=f"S3 Bucket '{name}' does not have access logging enabled",
                    description=(
                        f"The S3 bucket '{name}' does not have server access logging configured. "
                        "Without logging, API activity on the bucket is unauditable."
                    ),
                    severity="LOW",
                    severity_score=3.0,
                    service="S3",
                    resource_id=name,
                    resource_arn=arn,
                    region="global",
                    cis_control_ids=["2.1.5"],
                    nist_control_ids=["AU-2"],
                    remediation_steps=(
                        "1. Create or designate a target S3 bucket for access logs.\n"
                        "2. Open the source bucket in the S3 console.\n"
                        "3. Go to Properties → Server access logging.\n"
                        "4. Enable logging and specify the target bucket and prefix.\n"
                        "5. Save changes."
                    ),
                    remediation_terraform=(
                        'resource "aws_s3_bucket_logging" "example" {\n'
                        f'  bucket        = "{name}"\n'
                        '  target_bucket = aws_s3_bucket.log_bucket.id\n'
                        f'  target_prefix = "{name}-logs/"\n'
                        '}'
                    ),
                    remediation_cli=(
                        f"aws s3api put-bucket-logging --bucket {name} "
                        '--bucket-logging-status \'{"LoggingEnabled": {"TargetBucket": "YOUR-LOG-BUCKET", "TargetPrefix": "logs/"}}\''
                    ),
                ))
        except ClientError as e:
            logger.warning(f"[S3] SE-005 get_bucket_logging({name}): {e}")

    return findings
