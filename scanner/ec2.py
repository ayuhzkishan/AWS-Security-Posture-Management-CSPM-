"""
scanner/ec2.py — 5 EC2/Security Group checks (SE-020 through SE-024).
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


def _is_open_to_world(ip_ranges: list[dict]) -> bool:
    """Return True if any IP range is 0.0.0.0/0 or ::/0."""
    for r in ip_ranges:
        if r.get("CidrIp") in ("0.0.0.0/0",) or r.get("CidrIpv6") in ("::/0",):
            return True
    return False


def scan_ec2(session: boto3.Session, regions: list[str]) -> list["Finding"]:
    """Run all 5 EC2 security checks across all specified regions."""
    findings: list = []

    for region in regions:
        ec2 = session.client("ec2", region_name=region)

        # ── SE-020 & SE-021 & SE-024: Security Group checks ──────────────
        try:
            paginator = ec2.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                for sg in page["SecurityGroups"]:
                    sg_id = sg["GroupId"]
                    sg_name = sg.get("GroupName", sg_id)
                    arn = f"arn:aws:ec2:{region}:{sg.get('OwnerId', 'unknown')}:security-group/{sg_id}"

                    for perm in sg.get("IpPermissions", []):
                        ip_ranges = perm.get("IpRanges", []) + [
                            {"CidrIpv6": r.get("CidrIpv6")}
                            for r in perm.get("Ipv6Ranges", [])
                        ]
                        from_port = perm.get("FromPort", -1)
                        to_port = perm.get("ToPort", -1)
                        proto = perm.get("IpProtocol", "")

                        if not _is_open_to_world(ip_ranges):
                            continue

                        # SE-020: SSH open to world
                        if proto in ("tcp", "-1") and from_port <= 22 <= to_port:
                            findings.append(_make_finding(
                                rule_id="SE-020",
                                title=f"Security group '{sg_name}' allows SSH (port 22) from 0.0.0.0/0",
                                description=(
                                    f"Security group '{sg_id}' in {region} allows inbound TCP port 22 "
                                    "from 0.0.0.0/0. This exposes SSH to brute-force attacks from the internet."
                                ),
                                severity="CRITICAL",
                                severity_score=9.2,
                                service="EC2",
                                resource_id=sg_id,
                                resource_arn=arn,
                                region=region,
                                cis_control_ids=["5.2"],
                                nist_control_ids=["SC-7"],
                                remediation_steps=(
                                    "1. Identify which instances use this security group.\n"
                                    "2. Replace 0.0.0.0/0 with your corporate IP range or a VPN CIDR.\n"
                                    "3. Consider using AWS Systems Manager Session Manager instead of SSH.\n"
                                    "4. Remove port 22 from the inbound rules entirely if SSM is available.\n"
                                    "5. Monitor SSH access attempts via CloudTrail and VPC Flow Logs."
                                ),
                                remediation_terraform=(
                                    'resource "aws_security_group_rule" "restrict_ssh" {\n'
                                    '  type              = "ingress"\n'
                                    '  from_port         = 22\n'
                                    '  to_port           = 22\n'
                                    '  protocol          = "tcp"\n'
                                    '  cidr_blocks       = ["10.0.0.0/8"]  # Replace with your CIDR\n'
                                    f'  security_group_id = "{sg_id}"\n'
                                    '}'
                                ),
                                remediation_cli=(
                                    f"aws ec2 revoke-security-group-ingress "
                                    f"--group-id {sg_id} "
                                    "--protocol tcp --port 22 --cidr 0.0.0.0/0 "
                                    f"--region {region}"
                                ),
                            ))

                        # SE-021: RDP open to world
                        if proto in ("tcp", "-1") and from_port <= 3389 <= to_port:
                            findings.append(_make_finding(
                                rule_id="SE-021",
                                title=f"Security group '{sg_name}' allows RDP (port 3389) from 0.0.0.0/0",
                                description=(
                                    f"Security group '{sg_id}' in {region} allows inbound TCP port 3389 "
                                    "from 0.0.0.0/0. This exposes Windows Remote Desktop to the internet."
                                ),
                                severity="CRITICAL",
                                severity_score=9.2,
                                service="EC2",
                                resource_id=sg_id,
                                resource_arn=arn,
                                region=region,
                                cis_control_ids=["5.3"],
                                nist_control_ids=["SC-7"],
                                remediation_steps=(
                                    "1. Identify which Windows instances use this security group.\n"
                                    "2. Replace 0.0.0.0/0 with your corporate IP or VPN CIDR.\n"
                                    "3. Use AWS Systems Manager Fleet Manager for remote desktop.\n"
                                    "4. Remove port 3389 from inbound rules if SSM is available.\n"
                                    "5. Enable CloudTrail and VPC Flow Logs to monitor access."
                                ),
                                remediation_terraform=(
                                    'resource "aws_security_group_rule" "restrict_rdp" {\n'
                                    '  type              = "ingress"\n'
                                    '  from_port         = 3389\n'
                                    '  to_port           = 3389\n'
                                    '  protocol          = "tcp"\n'
                                    '  cidr_blocks       = ["10.0.0.0/8"]  # Replace with your CIDR\n'
                                    f'  security_group_id = "{sg_id}"\n'
                                    '}'
                                ),
                                remediation_cli=(
                                    f"aws ec2 revoke-security-group-ingress "
                                    f"--group-id {sg_id} "
                                    "--protocol tcp --port 3389 --cidr 0.0.0.0/0 "
                                    f"--region {region}"
                                ),
                            ))

                        # SE-024: All ports open to world
                        if proto == "-1" or (from_port == 0 and to_port == 65535):
                            findings.append(_make_finding(
                                rule_id="SE-024",
                                title=f"Security group '{sg_name}' allows ALL traffic from 0.0.0.0/0",
                                description=(
                                    f"Security group '{sg_id}' in {region} has a rule allowing "
                                    "all traffic on all ports from 0.0.0.0/0. "
                                    "This completely disables network-level perimeter protection."
                                ),
                                severity="CRITICAL",
                                severity_score=9.5,
                                service="EC2",
                                resource_id=sg_id,
                                resource_arn=arn,
                                region=region,
                                cis_control_ids=["5.4"],
                                nist_control_ids=["SC-7"],
                                remediation_steps=(
                                    "1. Immediately audit which instances use this security group.\n"
                                    "2. Remove all permissive 0.0.0.0/0 rules.\n"
                                    "3. Add only specific ports and protocols needed.\n"
                                    "4. Apply the principle of deny-all, allow-specific.\n"
                                    "5. Enable VPC Flow Logs to detect unauthorized traffic."
                                ),
                                remediation_terraform=(
                                    '# Remove all-traffic rule and replace with specific rules\n'
                                    'resource "aws_security_group" "restricted" {\n'
                                    '  name   = "restricted-sg"\n'
                                    '  vpc_id = var.vpc_id\n'
                                    '  # Add only specific ingress rules below\n'
                                    '}'
                                ),
                                remediation_cli=(
                                    f"aws ec2 revoke-security-group-ingress "
                                    f"--group-id {sg_id} "
                                    "--protocol -1 --cidr 0.0.0.0/0 "
                                    f"--region {region}"
                                ),
                            ))
        except ClientError as e:
            logger.warning(f"[EC2] SE-020/021/024 describe_security_groups in {region}: {e}")

        # ── SE-022: EC2 Instance Without IAM Instance Profile ─────────────
        try:
            paginator = ec2.get_paginator("describe_instances")
            for page in paginator.paginate(Filters=[{"Name": "instance-state-name", "Values": ["running", "stopped"]}]):
                for reservation in page["Reservations"]:
                    for instance in reservation["Instances"]:
                        iid = instance["InstanceId"]
                        if not instance.get("IamInstanceProfile"):
                            findings.append(_make_finding(
                                rule_id="SE-022",
                                title=f"EC2 instance '{iid}' has no IAM instance profile attached",
                                description=(
                                    f"EC2 instance '{iid}' in {region} does not have an IAM instance profile. "
                                    "Without an instance profile, applications running on the instance "
                                    "cannot use IAM roles and may rely on hardcoded credentials."
                                ),
                                severity="MEDIUM",
                                severity_score=5.0,
                                service="EC2",
                                resource_id=iid,
                                resource_arn=f"arn:aws:ec2:{region}:{instance.get('OwnerId', 'unknown')}:instance/{iid}",
                                region=region,
                                cis_control_ids=[],
                                nist_control_ids=["AC-3"],
                                remediation_steps=(
                                    "1. Create an IAM role with the minimum permissions needed.\n"
                                    "2. Create an instance profile and attach the role to it.\n"
                                    "3. Associate the instance profile with the EC2 instance.\n"
                                    "4. Update application code to use the instance metadata service (IMDS).\n"
                                    "5. Remove any hardcoded credentials from the application."
                                ),
                                remediation_terraform=(
                                    'resource "aws_iam_instance_profile" "app_profile" {\n'
                                    '  name = "app-instance-profile"\n'
                                    '  role = aws_iam_role.app_role.name\n'
                                    '}\n\n'
                                    'resource "aws_instance" "app" {\n'
                                    '  # ...\n'
                                    '  iam_instance_profile = aws_iam_instance_profile.app_profile.name\n'
                                    '}'
                                ),
                                remediation_cli=(
                                    f"aws ec2 associate-iam-instance-profile "
                                    f"--instance-id {iid} "
                                    '--iam-instance-profile Name=YourInstanceProfileName '
                                    f"--region {region}"
                                ),
                            ))
        except ClientError as e:
            logger.warning(f"[EC2] SE-022 describe_instances in {region}: {e}")

        # ── SE-023: Unencrypted EBS Volume ────────────────────────────────
        try:
            paginator = ec2.get_paginator("describe_volumes")
            for page in paginator.paginate():
                for volume in page["Volumes"]:
                    if not volume.get("Encrypted", False):
                        vol_id = volume["VolumeId"]
                        findings.append(_make_finding(
                            rule_id="SE-023",
                            title=f"EBS volume '{vol_id}' is not encrypted",
                            description=(
                                f"EBS volume '{vol_id}' in {region} is not encrypted. "
                                "Unencrypted volumes expose data at rest to risk if the underlying "
                                "hardware is compromised or the snapshot is shared."
                            ),
                            severity="HIGH",
                            severity_score=7.5,
                            service="EC2",
                            resource_id=vol_id,
                            resource_arn=f"arn:aws:ec2:{region}:{volume.get('OwnerId', 'unknown')}:volume/{vol_id}",
                            region=region,
                            cis_control_ids=["2.2.1"],
                            nist_control_ids=["SC-28"],
                            remediation_steps=(
                                "1. Create a snapshot of the unencrypted EBS volume.\n"
                                "2. Copy the snapshot with encryption enabled (specify KMS key).\n"
                                "3. Create a new encrypted volume from the encrypted snapshot.\n"
                                "4. Stop the instance, detach the old volume, attach the new one.\n"
                                "5. Enable 'EBS encryption by default' in EC2 settings to prevent future issues."
                            ),
                            remediation_terraform=(
                                'resource "aws_ebs_volume" "encrypted" {\n'
                                f'  availability_zone = "{volume.get("AvailabilityZone", "us-east-1a")}"\n'
                                f'  size              = {volume.get("Size", 8)}\n'
                                '  encrypted         = true\n'
                                '  kms_key_id        = aws_kms_key.ebs_key.arn\n'
                                '}'
                            ),
                            remediation_cli=(
                                f"# Create encrypted snapshot copy:\n"
                                f"aws ec2 create-snapshot --volume-id {vol_id} --description 'pre-encryption' --region {region}\n"
                                f"aws ec2 copy-snapshot --source-snapshot-id SNAPSHOT_ID "
                                f"--source-region {region} --encrypted --region {region}"
                            ),
                        ))
        except ClientError as e:
            logger.warning(f"[EC2] SE-023 describe_volumes in {region}: {e}")

    return findings
