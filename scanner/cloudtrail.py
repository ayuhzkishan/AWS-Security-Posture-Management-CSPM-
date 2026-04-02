"""
scanner/cloudtrail.py — 5 CloudTrail / CloudWatch security checks.

SE-040  No multi-region CloudTrail trail is actively logging       (CIS 3.1)
SE-041  CloudTrail log file validation disabled                     (CIS 3.2)
SE-042  CloudTrail S3 bucket publicly accessible                    (CIS 3.3)
SE-043  No CloudWatch Metric Filter for root account usage          (CIS 4.3)  ← real CIS 4.3
SE-044  CloudTrail management events not logged                     (NIST AU-2)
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


def _check_bucket_public(s3_client, bucket_name: str) -> bool:
    """Return True if the S3 bucket has a public ACL grant."""
    public_uris = {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }
    try:
        acl = s3_client.get_bucket_acl(Bucket=bucket_name)
        for grant in acl.get("Grants", []):
            if grant.get("Grantee", {}).get("URI") in public_uris:
                return True
    except ClientError:
        pass
    return False


def scan_cloudtrail(session: boto3.Session, regions: list[str]) -> list["Finding"]:
    """Run all 5 CloudTrail / CloudWatch security checks (SE-040 – SE-044)."""
    findings: list = []

    # CloudTrail describe_trails is global but we call in us-east-1 (or first region)
    primary_region = regions[0] if regions else "us-east-1"
    ct = session.client("cloudtrail", region_name=primary_region)
    s3 = session.client("s3")

    try:
        sts = session.client("sts")
        account_id = sts.get_caller_identity()["Account"]
    except Exception:
        account_id = "unknown"

    try:
        trails_resp = ct.describe_trails(includeShadowTrails=True)
        trails = trails_resp.get("trailList", [])
    except ClientError as e:
        logger.error(f"[CloudTrail] describe_trails failed: {e}")
        return findings

    # ── SE-040: CloudTrail Not Enabled in All Regions ─────────────────────
    has_multiregion_active = False
    for trail in trails:
        if not trail.get("IsMultiRegionTrail", False):
            continue
        trail_arn = trail.get("TrailARN", "")
        trail_region = trail.get("HomeRegion", primary_region)
        try:
            trail_ct = session.client("cloudtrail", region_name=trail_region)
            status = trail_ct.get_trail_status(Name=trail_arn)
            if status.get("IsLogging", False):
                has_multiregion_active = True
                break
        except ClientError as e:
            logger.warning(f"[CloudTrail] SE-040 get_trail_status({trail_arn}): {e}")

    if not has_multiregion_active:
        findings.append(_make_finding(
            rule_id="SE-040",
            title="No multi-region CloudTrail trail is actively logging",
            description=(
                "No CloudTrail trail with IsMultiRegionTrail=True and IsLogging=True was found. "
                "API activity in some AWS regions is not being audited, creating blind spots "
                "for threat detection and compliance."
            ),
            severity="HIGH",
            severity_score=8.5,
            service="CLOUDTRAIL",
            resource_id="cloudtrail-multi-region",
            resource_arn=f"arn:aws:cloudtrail:{primary_region}:{account_id}:trail/*",
            region=primary_region,
            cis_control_ids=["3.1"],
            nist_control_ids=["AU-2"],
            remediation_steps=(
                "1. Open the CloudTrail console and click Create Trail.\n"
                "2. Select 'Apply trail to all regions' option.\n"
                "3. Configure an S3 bucket for log storage with appropriate bucket policy.\n"
                "4. Enable log file validation.\n"
                "5. Optionally, send logs to CloudWatch Logs for real-time alerting."
            ),
            remediation_terraform=(
                'resource "aws_cloudtrail" "all_regions" {\n'
                '  name                          = "cloudtrail-all-regions"\n'
                '  s3_bucket_name                = aws_s3_bucket.cloudtrail_logs.id\n'
                '  is_multi_region_trail         = true\n'
                '  enable_log_file_validation    = true\n'
                '  include_global_service_events = true\n'
                '}'
            ),
            remediation_cli=(
                "aws cloudtrail create-trail "
                "--name all-regions-trail "
                "--s3-bucket-name YOUR-CLOUDTRAIL-BUCKET "
                "--is-multi-region-trail "
                "--enable-log-file-validation\n"
                "aws cloudtrail start-logging --name all-regions-trail"
            ),
        ))

    # ── SE-041 & SE-042 & SE-043: Per-trail checks ────────────────────────
    for trail in trails:
        trail_name = trail.get("Name", "unknown")
        trail_arn = trail.get("TrailARN", f"arn:aws:cloudtrail:{primary_region}:{account_id}:trail/{trail_name}")
        trail_region = trail.get("HomeRegion", primary_region)
        s3_bucket = trail.get("S3BucketName", "")

        # SE-041: Log File Validation Disabled
        if not trail.get("LogFileValidationEnabled", False):
            findings.append(_make_finding(
                rule_id="SE-041",
                title=f"CloudTrail trail '{trail_name}' has log file validation disabled",
                description=(
                    f"CloudTrail trail '{trail_name}' does not have log file validation enabled. "
                    "Without validation, there is no way to detect if log files have been tampered "
                    "with or deleted after delivery."
                ),
                severity="HIGH",
                severity_score=7.0,
                service="CLOUDTRAIL",
                resource_id=trail_name,
                resource_arn=trail_arn,
                region=trail_region,
                cis_control_ids=["3.2"],
                nist_control_ids=["AU-9"],
                remediation_steps=(
                    "1. Open the CloudTrail console and select the trail.\n"
                    "2. Click Edit and enable 'Log file validation'.\n"
                    "3. Save changes.\n"
                    "4. AWS will generate a digest file every hour in the S3 bucket.\n"
                    "5. Use 'aws cloudtrail validate-logs' to verify log integrity."
                ),
                remediation_terraform=(
                    'resource "aws_cloudtrail" "validated" {\n'
                    f'  name                       = "{trail_name}"\n'
                    '  enable_log_file_validation = true\n'
                    '  s3_bucket_name             = var.cloudtrail_bucket\n'
                    '}'
                ),
                remediation_cli=(
                    f"aws cloudtrail update-trail "
                    f"--name {trail_name} "
                    "--enable-log-file-validation"
                ),
            ))

        # SE-042: CloudTrail S3 Bucket is Public
        if s3_bucket:
            try:
                if _check_bucket_public(s3, s3_bucket):
                    findings.append(_make_finding(
                        rule_id="SE-042",
                        title=f"CloudTrail S3 bucket '{s3_bucket}' is publicly accessible",
                        description=(
                            f"The S3 bucket '{s3_bucket}' storing CloudTrail logs for trail "
                            f"'{trail_name}' has a public ACL. This exposes all audit logs — "
                            "including API call history — to the public internet."
                        ),
                        severity="CRITICAL",
                        severity_score=9.8,
                        service="CLOUDTRAIL",
                        resource_id=s3_bucket,
                        resource_arn=f"arn:aws:s3:::{s3_bucket}",
                        region="global",
                        cis_control_ids=["3.3"],
                        nist_control_ids=["AU-9"],
                        remediation_steps=(
                            "1. Immediately go to S3 and set the bucket ACL to private.\n"
                            "2. Enable Block Public Access on the CloudTrail log bucket.\n"
                            "3. Review the bucket policy and remove any public Allow statements.\n"
                            "4. Rotate any credentials that may have been exposed in the logs.\n"
                            "5. Investigate who created the public ACL and when."
                        ),
                        remediation_terraform=(
                            'resource "aws_s3_bucket_public_access_block" "cloudtrail_logs" {\n'
                            f'  bucket                  = "{s3_bucket}"\n'
                            '  block_public_acls       = true\n'
                            '  ignore_public_acls      = true\n'
                            '  block_public_policy     = true\n'
                            '  restrict_public_buckets = true\n'
                            '}'
                        ),
                        remediation_cli=(
                            f"aws s3api put-bucket-acl --bucket {s3_bucket} --acl private\n"
                            f"aws s3api put-public-access-block --bucket {s3_bucket} "
                            "--public-access-block-configuration "
                            "BlockPublicAcls=true,IgnorePublicAcls=true,"
                            "BlockPublicPolicy=true,RestrictPublicBuckets=true"
                        ),
                    ))
            except ClientError as e:
                logger.warning(f"[CloudTrail] SE-042 bucket check ({s3_bucket}): {e}")

        # SE-044: Management Events Not Logged (NIST AU-2)
        try:
            trail_ct = session.client("cloudtrail", region_name=trail_region)
            selectors_resp = trail_ct.get_event_selectors(TrailName=trail_arn)
            event_selectors = selectors_resp.get("EventSelectors", [])
            mgmt_logged = any(
                sel.get("IncludeManagementEvents", False)
                for sel in event_selectors
            )
            if not mgmt_logged:
                findings.append(_make_finding(
                    rule_id="SE-044",
                    title=f"CloudTrail trail '{trail_name}' is not logging management events",
                    description=(
                        f"CloudTrail trail '{trail_name}' does not have IncludeManagementEvents=True "
                        "in its event selectors. Management (control plane) events like IAM changes, "
                        "security group modifications, and S3 policy updates will not be logged."
                    ),
                    severity="MEDIUM",
                    severity_score=6.0,
                    service="CLOUDTRAIL",
                    resource_id=trail_name,
                    resource_arn=trail_arn,
                    region=trail_region,
                    cis_control_ids=["3.4"],
                    nist_control_ids=["AU-2"],
                    remediation_steps=(
                        "1. Open the CloudTrail console and select the trail.\n"
                        "2. Under Event type, ensure 'Management events' is checked.\n"
                        "3. Select 'Read' and 'Write' to capture all management API calls.\n"
                        "4. Save changes.\n"
                        "5. Verify logging resumes by checking the S3 bucket for new log files."
                    ),
                    remediation_terraform=(
                        'resource "aws_cloudtrail" "with_mgmt_events" {\n'
                        f'  name           = "{trail_name}"\n'
                        '  s3_bucket_name = var.cloudtrail_bucket\n'
                        '  event_selector {\n'
                        '    include_management_events = true\n'
                        '    read_write_type           = "All"\n'
                        '  }\n'
                        '}'
                    ),
                    remediation_cli=(
                        f"aws cloudtrail put-event-selectors "
                        f"--trail-name {trail_name} "
                        "--event-selectors '[{\"ReadWriteType\": \"All\", \"IncludeManagementEvents\": true}]'"
                    ),
                ))
        except ClientError as e:
            logger.warning(f"[CloudTrail] SE-044 get_event_selectors({trail_name}): {e}")

    # ── SE-043: CloudWatch Metric Filter for Root Account Usage (CIS 4.3) ──
    # CIS 4.3 requires a CloudWatch alarm backed by a metric filter that fires
    # whenever the root account is used. Check all log groups for a filter whose
    # pattern captures root account logins/activity.
    _ROOT_PATTERN_KEYWORDS = [
        '$.userIdentity.type = "Root"',
        "userIdentity.type=\"Root\"",
        "Root",
    ]

    try:
        logs_client = session.client("logs", region_name=primary_region)
        paginator = logs_client.get_paginator("describe_metric_filters")
        all_filters = []
        for page in paginator.paginate():
            all_filters.extend(page.get("metricFilters", []))

        has_root_filter = any(
            any(kw in f.get("filterPattern", "") for kw in _ROOT_PATTERN_KEYWORDS)
            for f in all_filters
        )

        if not has_root_filter:
            findings.append(_make_finding(
                rule_id="SE-043",
                title="No CloudWatch Metric Filter exists for root account usage (CIS 4.3)",
                description=(
                    "CIS Benchmark 4.3 requires a CloudWatch metric filter and alarm that fires "
                    "whenever the root account is used. No metric filter matching root account "
                    "activity was found in any CloudWatch Log Group. Root account usage is a "
                    "critical security event that must be detected in real time."
                ),
                severity="MEDIUM",
                severity_score=6.5,
                service="CLOUDTRAIL",
                resource_id="cloudwatch-metric-filters",
                resource_arn=f"arn:aws:logs:{primary_region}:{account_id}:log-group:*",
                region=primary_region,
                cis_control_ids=["4.3"],
                nist_control_ids=["AC-2", "AU-6"],
                remediation_steps=(
                    "1. Ensure CloudTrail is sending logs to a CloudWatch Logs group.\n"
                    "2. Create a metric filter on that log group with this pattern:\n"
                    '   { $.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS '
                    '&& $.eventType != "AwsServiceEvent" }\n'
                    "3. Create a CloudWatch metric from the filter.\n"
                    "4. Create a CloudWatch alarm on the metric with threshold ≥ 1.\n"
                    "5. Configure the alarm to notify an SNS topic and subscriber."
                ),
                remediation_terraform=(
                    'resource "aws_cloudwatch_log_metric_filter" "root_usage" {\n'
                    '  name           = "RootAccountUsage"\n'
                    '  pattern        = "{ $.userIdentity.type = \\"Root\\" }"\n'
                    '  log_group_name = aws_cloudwatch_log_group.cloudtrail.name\n'
                    '  metric_transformation {\n'
                    '    name      = "RootAccountUsageCount"\n'
                    '    namespace = "CloudSentry/CIS"\n'
                    '    value     = "1"\n'
                    '  }\n'
                    '}'
                ),
                remediation_cli=(
                    "aws logs put-metric-filter \\\n"
                    '  --log-group-name YOUR-CLOUDTRAIL-LOG-GROUP \\\n'
                    '  --filter-name RootAccountUsage \\\n'
                    '  --filter-pattern \'{ $.userIdentity.type = "Root" }\' \\\n'
                    "  --metric-transformations metricName=RootAccountUsageCount,"
                    "metricNamespace=CloudSentry/CIS,metricValue=1"
                ),
            ))
    except ClientError as e:
        logger.warning(f"[CloudTrail] SE-043 describe_metric_filters: {e}")

    return findings
