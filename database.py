"""
database.py — SQLite-backed versioned scan storage.

SE-054: Every completed scan is saved as a versioned snapshot with its
        full findings payload. Supports historical comparison and trend
        reporting.

Schema (table: scans)
    scan_id        TEXT PRIMARY KEY    — UUID v4
    account_id     TEXT
    account_alias  TEXT
    regions        TEXT                — JSON array
    timestamp      TEXT                — ISO-8601
    posture_score  REAL
    total_checks   INTEGER
    passed_checks  INTEGER
    findings_count INTEGER
    severity_counts TEXT              — JSON object
    findings_json  TEXT              — Full findings list serialised as JSON
"""
from __future__ import annotations

import json
import logging
import sqlite3
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from scanner.engine import ScanResult, Finding

logger = logging.getLogger(__name__)

_DB_PATH = Path(__file__).parent / "data" / "cloudsentry.db"

_DDL = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id        TEXT PRIMARY KEY,
    account_id     TEXT NOT NULL,
    account_alias  TEXT,
    regions        TEXT,
    timestamp      TEXT,
    posture_score  REAL,
    total_checks   INTEGER,
    passed_checks  INTEGER,
    findings_count INTEGER,
    severity_counts TEXT,
    findings_json  TEXT
);
"""


# ─── Helpers ────────────────────────────────────────────────────────────────

def _get_conn() -> sqlite3.Connection:
    _DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(_DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def _finding_to_dict(f: "Finding") -> dict:
    return {
        "rule_id":              f.rule_id,
        "title":                f.title,
        "description":          f.description,
        "severity":             f.severity,
        "severity_score":       f.severity_score,
        "service":              f.service,
        "resource_id":          f.resource_id,
        "resource_arn":         f.resource_arn,
        "region":               f.region,
        "cis_control_ids":      f.cis_control_ids,
        "nist_control_ids":     f.nist_control_ids,
        "remediation_steps":    f.remediation_steps,
        "remediation_terraform": f.remediation_terraform,
        "remediation_cli":      f.remediation_cli,
        "status":               f.status,
    }


# ─── Public API ──────────────────────────────────────────────────────────────

def init_db() -> None:
    """Create the scans table if it does not already exist."""
    conn = _get_conn()
    try:
        conn.execute(_DDL)
        conn.commit()
    finally:
        conn.close()


def save_scan(result: "ScanResult") -> None:
    """
    Persist a completed scan as a versioned snapshot.
    Silently no-ops on error so a DB failure never crashes the scan.
    """
    try:
        init_db()
        severity_counts: dict[str, int] = {
            "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0
        }
        for f in result.findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        findings_dicts = [_finding_to_dict(f) for f in result.findings]

        conn = _get_conn()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans
                (scan_id, account_id, account_alias, regions, timestamp,
                 posture_score, total_checks, passed_checks,
                 findings_count, severity_counts, findings_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.scan_id,
                    result.account_id,
                    result.account_alias,
                    json.dumps(result.regions),
                    result.timestamp,
                    result.posture_score,
                    result.total_checks,
                    result.passed_checks,
                    len(result.findings),
                    json.dumps(severity_counts),
                    json.dumps(findings_dicts),
                ),
            )
            conn.commit()
            logger.info(f"[DB] Saved scan {result.scan_id}")
        finally:
            conn.close()
    except Exception as exc:
        logger.warning(f"[DB] Could not save scan snapshot: {exc}")


def load_history(limit: int = 50) -> list[dict]:
    """
    Return scan summary rows (no findings_json) ordered newest first.
    """
    try:
        init_db()
        conn = _get_conn()
        try:
            rows = conn.execute(
                """
                SELECT scan_id, account_id, account_alias, regions,
                       timestamp, posture_score, total_checks, passed_checks,
                       findings_count, severity_counts
                FROM scans
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            result = []
            for row in rows:
                d = dict(row)
                d["regions"] = json.loads(d["regions"] or "[]")
                d["severity_counts"] = json.loads(d["severity_counts"] or "{}")
                result.append(d)
            return result
        finally:
            conn.close()
    except Exception as exc:
        logger.warning(f"[DB] Could not load history: {exc}")
        return []


def load_scan_findings(scan_id: str) -> list[dict]:
    """Return the full findings list for a specific scan_id."""
    try:
        init_db()
        conn = _get_conn()
        try:
            row = conn.execute(
                "SELECT findings_json FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
            if row:
                return json.loads(row["findings_json"] or "[]")
            return []
        finally:
            conn.close()
    except Exception as exc:
        logger.warning(f"[DB] Could not load findings for {scan_id}: {exc}")
        return []


def load_last_scan_as_result() -> "ScanResult | None":
    """
    NFR-021: Reconstruct the most recent ScanResult from SQLite so that a
    browser refresh does not permanently lose scan results.

    Returns:
        A fully populated ScanResult if a previous scan exists, otherwise None.
    """
    try:
        from scanner.engine import Finding, ScanResult

        init_db()
        conn = _get_conn()
        try:
            row = conn.execute(
                """
                SELECT scan_id, account_id, account_alias, regions,
                       timestamp, posture_score, total_checks, passed_checks,
                       findings_json
                FROM scans
                ORDER BY timestamp DESC
                LIMIT 1
                """
            ).fetchone()
            if not row:
                return None

            findings_dicts = json.loads(row["findings_json"] or "[]")
            findings = [
                Finding(
                    rule_id=d["rule_id"],
                    title=d["title"],
                    description=d["description"],
                    severity=d["severity"],
                    severity_score=d["severity_score"],
                    service=d["service"],
                    resource_id=d["resource_id"],
                    resource_arn=d["resource_arn"],
                    region=d["region"],
                    cis_control_ids=d.get("cis_control_ids", []),
                    nist_control_ids=d.get("nist_control_ids", []),
                    remediation_steps=d.get("remediation_steps", ""),
                    remediation_terraform=d.get("remediation_terraform", ""),
                    remediation_cli=d.get("remediation_cli", ""),
                    status=d.get("status", "open"),
                )
                for d in findings_dicts
            ]

            return ScanResult(
                scan_id=row["scan_id"],
                account_id=row["account_id"],
                account_alias=row["account_alias"] or row["account_id"],
                regions=json.loads(row["regions"] or '["us-east-1"]'),
                timestamp=row["timestamp"],
                findings=findings,
                posture_score=row["posture_score"],
                total_checks=row["total_checks"],
                passed_checks=row["passed_checks"],
                role_arn="",
            )
        finally:
            conn.close()
    except Exception as exc:
        logger.warning(f"[DB] Could not restore last scan: {exc}")
        return None

