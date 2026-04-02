"""
compliance/engine.py — Maps findings to CIS/NIST controls and computes compliance scores.
JSON files are loaded relative to this file's location.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from scanner.engine import Finding

_HERE = Path(__file__).parent


def _load_cis() -> dict:
    with open(_HERE / "cis_mapping.json") as f:
        return json.load(f)


def _load_nist() -> dict:
    with open(_HERE / "nist_mapping.json") as f:
        return json.load(f)


def build_compliance_report(findings: list["Finding"]) -> dict:
    """
    Map findings → CIS and NIST controls.

    Returns:
    {
      "cis": {
        "score": float,
        "controls": [{"id", "title", "section", "status", "findings": [...]}]
      },
      "nist": {
        "score": float,
        "families": [{"id", "name", "status", "controls": [...]}]
      }
    }
    """
    cis_mapping = _load_cis()
    nist_mapping = _load_nist()

    # Collect all failing CIS/NIST control IDs from findings
    failing_cis: dict[str, list] = {}   # control_id → list of finding titles
    failing_nist: dict[str, list] = {}  # control_id → list of finding titles

    for finding in findings:
        for cid in finding.cis_control_ids:
            failing_cis.setdefault(cid, []).append(finding.title)
        for nid in finding.nist_control_ids:
            failing_nist.setdefault(nid, []).append(finding.title)

    # ── CIS Report ─────────────────────────────────────────────────────────
    cis_controls = []
    for ctrl_id, ctrl_info in cis_mapping.items():
        if ctrl_id in failing_cis:
            status = "FAIL"
            linked_findings = failing_cis[ctrl_id]
        else:
            status = "PASS"
            linked_findings = []
        cis_controls.append({
            "id": ctrl_id,
            "title": ctrl_info["title"],
            "section": ctrl_info["section"],
            "status": status,
            "findings": linked_findings,
        })

    passing_cis = sum(1 for c in cis_controls if c["status"] == "PASS")
    total_cis = len(cis_controls)
    cis_score = round((passing_cis / total_cis) * 100, 1) if total_cis > 0 else 100.0

    # ── NIST Report ────────────────────────────────────────────────────────
    # Group controls by family
    families: dict[str, dict] = {}
    for ctrl_id, ctrl_info in nist_mapping.items():
        family_id = ctrl_info["family"]
        if family_id not in families:
            families[family_id] = {
                "id": family_id,
                "name": ctrl_info["family_name"],
                "controls": [],
                "status": "PASS",
            }
        ctrl_status = "FAIL" if ctrl_id in failing_nist else "PASS"
        if ctrl_status == "FAIL":
            families[family_id]["status"] = "FAIL"
        families[family_id]["controls"].append({
            "id": ctrl_id,
            "title": ctrl_info["title"],
            "status": ctrl_status,
            "findings": failing_nist.get(ctrl_id, []),
        })

    nist_families = list(families.values())
    passing_families = sum(1 for fam in nist_families if fam["status"] == "PASS")
    total_families = len(nist_families)
    nist_score = round((passing_families / total_families) * 100, 1) if total_families > 0 else 100.0

    return {
        "cis": {
            "score": cis_score,
            "passing": passing_cis,
            "total": total_cis,
            "controls": cis_controls,
        },
        "nist": {
            "score": nist_score,
            "passing_families": passing_families,
            "total_families": total_families,
            "families": nist_families,
        },
    }
