"""
reports/csv_report.py — CSV export for CloudSentry scan results.
"""
from __future__ import annotations

import csv
import io
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from scanner.engine import ScanResult


def generate_csv(scan_result: "ScanResult") -> str:
    """
    Generate a CSV string from the scan result.
    Returns a string suitable for st.download_button with mime='text/csv'.
    """
    fieldnames = [
        "rule_id",
        "title",
        "severity",
        "severity_score",
        "service",
        "resource_id",
        "resource_arn",
        "region",
        "cis_controls",
        "nist_controls",
        "status",
        "remediation_steps",
        "remediation_cli",
    ]

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()

    for finding in sorted(scan_result.findings, key=lambda f: -f.severity_score):
        writer.writerow({
            "rule_id":          finding.rule_id,
            "title":            finding.title,
            "severity":         finding.severity,
            "severity_score":   finding.severity_score,
            "service":          finding.service,
            "resource_id":      finding.resource_id,
            "resource_arn":     finding.resource_arn,
            "region":           finding.region,
            "cis_controls":     "; ".join(finding.cis_control_ids),
            "nist_controls":    "; ".join(finding.nist_control_ids),
            "status":           finding.status,
            "remediation_steps": finding.remediation_steps.replace("\n", " | "),
            "remediation_cli":  finding.remediation_cli.replace("\n", " | "),
        })

    return output.getvalue()
