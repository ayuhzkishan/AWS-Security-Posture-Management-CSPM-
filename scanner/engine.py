"""
scanner/engine.py — Core data structures and scan orchestrator.

Changes vs. initial version:
  CC-002  — Added role_arn parameter for IAM role assumption via sts:AssumeRole
  SE-052  — All scanner submodules use aws_call() backoff wrapper internally
  SE-053  — Added progress_callback so the UI gets per-service live updates
  SE-054  — Scan results saved to SQLite (database.py) as versioned snapshots
"""
from __future__ import annotations

import json
import logging
import os
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

import boto3
from botocore.exceptions import ClientError

from scanner.s3 import scan_s3
from scanner.iam import scan_iam
from scanner.ec2 import scan_ec2
from scanner.rds import scan_rds
from scanner.cloudtrail import scan_cloudtrail

logger = logging.getLogger(__name__)

SCAN_HISTORY_PATH = Path(__file__).parent.parent / "data" / "scan_history.json"
MAX_HISTORY = 10

# ─── Data Structures ────────────────────────────────────────────────────────

@dataclass
class Finding:
    rule_id: str
    title: str
    description: str
    severity: str               # CRITICAL | HIGH | MEDIUM | LOW | INFO
    severity_score: float       # 0.0–10.0
    service: str                # S3 | IAM | EC2 | RDS | CLOUDTRAIL
    resource_id: str
    resource_arn: str
    region: str
    cis_control_ids: list[str]
    nist_control_ids: list[str]
    remediation_steps: str      # plain-text numbered list
    remediation_terraform: str
    remediation_cli: str
    status: str = "open"        # open | accepted_risk


@dataclass
class ScanResult:
    scan_id: str
    account_id: str
    account_alias: str
    regions: list[str]
    timestamp: str              # ISO-8601
    findings: list[Finding]
    posture_score: float        # (passed / total) * 100
    total_checks: int
    passed_checks: int
    role_arn: str = ""          # populated if scan used role assumption


# ─── Helpers ────────────────────────────────────────────────────────────────

def _build_session(
    access_key: str,
    secret_key: str,
    role_arn: str,
    primary_region: str,
) -> boto3.Session:
    """
    CC-002: Build a boto3 Session.
    If role_arn is provided, assume the role via sts:AssumeRole and return a
    session using the temporary credentials.  Otherwise use static key creds.
    """
    if role_arn:
        base_session = boto3.Session(
            aws_access_key_id=access_key if access_key else None,
            aws_secret_access_key=secret_key if secret_key else None,
            region_name=primary_region,
        )
        sts = base_session.client("sts")
        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="CloudSentryScan",
            DurationSeconds=3600,
        )
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=primary_region,
        )
    else:
        return boto3.Session(
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            region_name=primary_region,
        )


def _get_account_info(session: boto3.Session) -> tuple[str, str]:
    """Return (account_id, account_alias) — falls back to 'unknown' on error."""
    try:
        sts = session.client("sts")
        account_id = sts.get_caller_identity()["Account"]
    except Exception:
        account_id = "unknown"

    try:
        iam = session.client("iam")
        aliases = iam.list_account_aliases().get("AccountAliases", [])
        account_alias = aliases[0] if aliases else account_id
    except Exception:
        account_alias = account_id

    return account_id, account_alias


def _compute_posture(findings: list[Finding], total_checks: int) -> tuple[float, int]:
    """Returns (posture_score, passed_checks)."""
    if total_checks == 0:
        return 100.0, 0
    failed = len(findings)
    passed = max(0, total_checks - failed)
    score = round((passed / total_checks) * 100, 1)
    return score, passed


def _append_json_history(result: ScanResult) -> None:
    """Keep a lightweight JSON sidecar (last 10 scans) for quick reads."""
    SCAN_HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
    try:
        history = json.loads(SCAN_HISTORY_PATH.read_text()) if SCAN_HISTORY_PATH.exists() else []
    except Exception:
        history = []

    severity_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in result.findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    history.append({
        "scan_id":        result.scan_id,
        "timestamp":      result.timestamp,
        "account_id":     result.account_id,
        "account_alias":  result.account_alias,
        "regions":        result.regions,
        "posture_score":  result.posture_score,
        "total_checks":   result.total_checks,
        "passed_checks":  result.passed_checks,
        "findings_count": len(result.findings),
        "severity_counts": severity_counts,
    })
    history = history[-MAX_HISTORY:]
    SCAN_HISTORY_PATH.write_text(json.dumps(history, indent=2))


# ─── Main Entry Point ────────────────────────────────────────────────────────

def run_scan(
    access_key: str,
    secret_key: str,
    regions: list[str],
    role_arn: str = "",
    progress_callback: Optional[Callable[[str, int, int], None]] = None,
) -> ScanResult:
    """
    Orchestrate all scanners concurrently via ThreadPoolExecutor.

    Args:
        access_key:         AWS Access Key ID (may be empty when role_arn is set).
        secret_key:         AWS Secret Access Key (may be empty when role_arn is set).
        regions:            List of AWS regions to scan.
        role_arn:           CC-002 — Optional IAM Role ARN to assume.
        progress_callback:  SE-053 — Called after each scanner completes.
                            Signature: callback(service_name, completed, total).

    Returns:
        A fully populated ScanResult.
    """
    primary_region = regions[0] if regions else "us-east-1"

    # CC-002: build session (static keys or assumed role)
    session = _build_session(access_key, secret_key, role_arn, primary_region)
    account_id, account_alias = _get_account_info(session)

    scanners = {
        "S3":         (scan_s3,          session, regions),
        "IAM":        (scan_iam,         session, regions),
        "EC2":        (scan_ec2,         session, regions),
        "RDS":        (scan_rds,         session, regions),
        "CloudTrail": (scan_cloudtrail,  session, regions),
    }

    all_findings: list[Finding] = []
    total_services = len(scanners)
    completed_services = 0

    with ThreadPoolExecutor(max_workers=5) as executor:
        future_to_name = {
            executor.submit(fn, sess, rgns): name
            for name, (fn, sess, rgns) in scanners.items()
        }
        for future in as_completed(future_to_name):
            name = future_to_name[future]
            try:
                results = future.result()
                all_findings.extend(results)
                logger.info(f"[{name}] returned {len(results)} findings")
            except Exception as exc:
                logger.error(f"[{name}] scanner raised an exception: {exc}")
            finally:
                completed_services += 1
                # SE-053: notify caller of progress after each scanner finishes
                if progress_callback:
                    try:
                        progress_callback(name, completed_services, total_services)
                    except Exception:
                        pass

    total_checks = max(25 * len(regions), 25)
    posture_score, passed_checks = _compute_posture(all_findings, total_checks)

    result = ScanResult(
        scan_id=str(uuid.uuid4()),
        account_id=account_id,
        account_alias=account_alias,
        regions=regions,
        timestamp=datetime.now(timezone.utc).isoformat(),
        findings=all_findings,
        posture_score=posture_score,
        total_checks=total_checks,
        passed_checks=passed_checks,
        role_arn=role_arn,
    )

    # SE-054: persist to SQLite as versioned snapshot
    try:
        from database import save_scan
        save_scan(result)
    except Exception as e:
        logger.warning(f"SQLite save failed: {e}")

    # Keep lightweight JSON sidecar for quick reads too
    try:
        _append_json_history(result)
    except Exception as e:
        logger.warning(f"JSON history append failed: {e}")

    return result
