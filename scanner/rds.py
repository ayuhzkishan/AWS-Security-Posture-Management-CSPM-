"""
scanner/rds.py — 4 RDS security checks (SE-030 through SE-033).
Iterates over all regions passed in.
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


def scan_rds(session: boto3.Session, regions: list[str]) -> list["Finding"]:
    """Run all 4 RDS security checks across all specified regions."""
    findings: list = []

    for region in regions:
        rds = session.client("rds", region_name=region)

        try:
            paginator = rds.get_paginator("describe_db_instances")
            for page in paginator.paginate():
                for db in page["DBInstances"]:
                    db_id = db["DBInstanceIdentifier"]
                    db_arn = db.get("DBInstanceArn", f"arn:aws:rds:{region}:unknown:db:{db_id}")

                    # ── SE-030: Publicly Accessible ───────────────────────
                    if db.get("PubliclyAccessible", False):
                        findings.append(_make_finding(
                            rule_id="SE-030",
                            title=f"RDS instance '{db_id}' is publicly accessible",
                            description=(
                                f"RDS instance '{db_id}' in {region} has PubliclyAccessible=true. "
                                "This assigns the instance a public IP, making the database endpoint "
                                "reachable from the internet."
                            ),
                            severity="CRITICAL",
                            severity_score=9.0,
                            service="RDS",
                            resource_id=db_id,
                            resource_arn=db_arn,
                            region=region,
                            cis_control_ids=["2.3.1"],
                            nist_control_ids=["SC-7"],
                            remediation_steps=(
                                "1. Modify the RDS instance to set PubliclyAccessible=false.\n"
                                "2. Ensure the instance is in a private subnet with no internet gateway route.\n"
                                "3. Use a VPC security group to allow only application servers to connect.\n"
                                "4. Access the database via a bastion host or AWS Systems Manager if needed.\n"
                                "5. Enable RDS Enhanced Monitoring and CloudWatch to detect anomalies."
                            ),
                            remediation_terraform=(
                                'resource "aws_db_instance" "secure" {\n'
                                f'  identifier         = "{db_id}"\n'
                                '  publicly_accessible = false\n'
                                '  # Ensure db_subnet_group_name points to private subnets\n'
                                '}'
                            ),
                            remediation_cli=(
                                f"aws rds modify-db-instance "
                                f"--db-instance-identifier {db_id} "
                                "--no-publicly-accessible "
                                "--apply-immediately "
                                f"--region {region}"
                            ),
                        ))

                    # ── SE-031: Encryption Disabled ───────────────────────
                    if not db.get("StorageEncrypted", False):
                        findings.append(_make_finding(
                            rule_id="SE-031",
                            title=f"RDS instance '{db_id}' storage is not encrypted",
                            description=(
                                f"RDS instance '{db_id}' in {region} does not have storage encryption enabled. "
                                "Unencrypted RDS storage exposes database files, automated backups, "
                                "and snapshots to unauthorized access."
                            ),
                            severity="HIGH",
                            severity_score=8.0,
                            service="RDS",
                            resource_id=db_id,
                            resource_arn=db_arn,
                            region=region,
                            cis_control_ids=["2.3.2"],
                            nist_control_ids=["SC-28"],
                            remediation_steps=(
                                "1. Note: Encryption cannot be enabled on an existing RDS instance directly.\n"
                                "2. Create an encrypted snapshot of the existing instance.\n"
                                "3. Restore a new instance from the encrypted snapshot.\n"
                                "4. Update application connection strings to point to the new instance.\n"
                                "5. Delete the old unencrypted instance after confirming the new one works."
                            ),
                            remediation_terraform=(
                                'resource "aws_db_instance" "encrypted" {\n'
                                f'  identifier        = "{db_id}-encrypted"\n'
                                '  storage_encrypted = true\n'
                                '  kms_key_id        = aws_kms_key.rds_key.arn\n'
                                '  # Restore from snapshot with encrypt=true\n'
                                '}'
                            ),
                            remediation_cli=(
                                f"# Step 1: Create snapshot\n"
                                f"aws rds create-db-snapshot --db-instance-identifier {db_id} "
                                f"--db-snapshot-identifier {db_id}-snapshot --region {region}\n"
                                f"# Step 2: Copy with encryption\n"
                                f"aws rds copy-db-snapshot --source-db-snapshot-identifier {db_id}-snapshot "
                                f"--target-db-snapshot-identifier {db_id}-encrypted-snapshot "
                                f"--kms-key-id YOUR-KMS-KEY-ARN --region {region}"
                            ),
                        ))

                    # ── SE-032: Automated Backups Disabled ────────────────
                    if db.get("BackupRetentionPeriod", 0) == 0:
                        findings.append(_make_finding(
                            rule_id="SE-032",
                            title=f"RDS instance '{db_id}' has automated backups disabled",
                            description=(
                                f"RDS instance '{db_id}' in {region} has BackupRetentionPeriod=0, "
                                "meaning automated backups are disabled. "
                                "Without backups, data cannot be recovered after accidental deletion or corruption."
                            ),
                            severity="MEDIUM",
                            severity_score=5.0,
                            service="RDS",
                            resource_id=db_id,
                            resource_arn=db_arn,
                            region=region,
                            cis_control_ids=[],
                            nist_control_ids=["CP-9"],
                            remediation_steps=(
                                "1. Modify the RDS instance to set BackupRetentionPeriod to at least 7 days.\n"
                                "2. Set a backup window during low-traffic hours.\n"
                                "3. Review and test restore procedures regularly.\n"
                                "4. Consider also creating manual snapshots for long-term retention.\n"
                                "5. Use AWS Backup for centralized backup policy management."
                            ),
                            remediation_terraform=(
                                'resource "aws_db_instance" "with_backup" {\n'
                                f'  identifier              = "{db_id}"\n'
                                '  backup_retention_period = 7\n'
                                '  backup_window           = "03:00-04:00"\n'
                                '}'
                            ),
                            remediation_cli=(
                                f"aws rds modify-db-instance "
                                f"--db-instance-identifier {db_id} "
                                "--backup-retention-period 7 "
                                "--apply-immediately "
                                f"--region {region}"
                            ),
                        ))

                    # ── SE-033: Deletion Protection Disabled ──────────────
                    if not db.get("DeletionProtection", False):
                        findings.append(_make_finding(
                            rule_id="SE-033",
                            title=f"RDS instance '{db_id}' does not have deletion protection enabled",
                            description=(
                                f"RDS instance '{db_id}' in {region} has DeletionProtection=false. "
                                "Without deletion protection, the database can be accidentally or "
                                "maliciously deleted without additional confirmation."
                            ),
                            severity="MEDIUM",
                            severity_score=4.5,
                            service="RDS",
                            resource_id=db_id,
                            resource_arn=db_arn,
                            region=region,
                            cis_control_ids=[],
                            nist_control_ids=["CP-10"],
                            remediation_steps=(
                                "1. Modify the RDS instance to enable DeletionProtection.\n"
                                "2. For production databases, enable deletion protection immediately.\n"
                                "3. Use IAM policies to restrict who can disable deletion protection.\n"
                                "4. Document the process for deliberately deleting an instance.\n"
                                "5. Enable CloudTrail to audit modification events."
                            ),
                            remediation_terraform=(
                                'resource "aws_db_instance" "protected" {\n'
                                f'  identifier         = "{db_id}"\n'
                                '  deletion_protection = true\n'
                                '}'
                            ),
                            remediation_cli=(
                                f"aws rds modify-db-instance "
                                f"--db-instance-identifier {db_id} "
                                "--deletion-protection "
                                "--apply-immediately "
                                f"--region {region}"
                            ),
                        ))
        except ClientError as e:
            logger.warning(f"[RDS] describe_db_instances in {region}: {e}")

    return findings
