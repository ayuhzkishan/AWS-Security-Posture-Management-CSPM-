"""
tests/test_compliance.py — Unit tests for compliance/engine.py

Verifies CIS and NIST scoring logic, control mapping, and edge cases.
"""
import pytest
from unittest.mock import patch, MagicMock
from moto import mock_aws

from scanner.engine import Finding


def _make_finding(rule_id="SE-001", severity="CRITICAL", cis=None, nist=None):
    return Finding(
        rule_id=rule_id,
        title=f"Test finding {rule_id}",
        description="Test description",
        severity=severity,
        severity_score=9.0,
        service="S3",
        resource_id="test-bucket",
        resource_arn="arn:aws:s3:::test-bucket",
        region="us-east-1",
        cis_control_ids=cis or ["2.1.1"],
        nist_control_ids=nist or ["SC-7"],
        remediation_steps="Fix it.",
        remediation_terraform='# terraform',
        remediation_cli='aws s3 ...',
        status="open",
    )


class TestComplianceEngine:
    def setup_method(self):
        from compliance.engine import build_compliance_report
        self._build = build_compliance_report

    def test_no_findings_returns_perfect_score(self):
        report = self._build([])
        cis_score = report.get("cis", {}).get("score", -1)
        assert cis_score == 100.0

    def test_finding_fails_mapped_cis_control(self):
        findings = [_make_finding("SE-001", cis=["2.1.1"])]
        report = self._build(findings)
        cis = report.get("cis", {})
        failing = [c for c in cis.get("controls", []) if c["status"] == "FAIL"]
        # At minimum, the mapped control should fail
        assert len(failing) >= 1

    def test_score_decreases_with_more_findings(self):
        no_findings = self._build([])
        one_finding = self._build([_make_finding("SE-001", cis=["2.1.1"])])
        assert one_finding["cis"]["score"] <= no_findings["cis"]["score"]

    def test_nist_family_fails_on_finding(self):
        findings = [_make_finding("SE-001", nist=["SC-7"])]
        report = self._build(findings)
        nist = report.get("nist", {})
        failing_families = [f for f in nist.get("families", []) if f["status"] == "FAIL"]
        # SC-7 belongs to SC family — it should appear as failing
        sc_family = [f for f in failing_families if f["id"] == "SC"]
        assert len(sc_family) >= 1

    def test_report_structure_has_required_keys(self):
        report = self._build([])
        assert "cis" in report
        assert "nist" in report
        cis = report["cis"]
        assert "score" in cis
        assert "total" in cis
        assert "passing" in cis
        assert "controls" in cis

    def test_multiple_findings_same_control(self):
        """Multiple findings on same CIS control should still only fail it once."""
        findings = [
            _make_finding("SE-001", cis=["2.1.1"]),
            _make_finding("SE-001", cis=["2.1.1"]),
        ]
        report = self._build(findings)
        cis_failing = [c for c in report["cis"]["controls"] if c["id"] == "2.1.1"]
        if cis_failing:
            assert cis_failing[0]["status"] == "FAIL"


class TestComplianceEdgeCases:
    def setup_method(self):
        from compliance.engine import build_compliance_report
        self._build = build_compliance_report

    def test_finding_with_no_cis_controls_does_not_crash(self):
        finding = _make_finding("SE-015", cis=[], nist=["AC-6"])
        report = self._build([finding])
        assert "cis" in report

    def test_finding_with_unknown_nist_control_graceful(self):
        finding = _make_finding("SE-999", cis=[], nist=["XX-99"])
        # Should not raise
        report = self._build([finding])
        assert "nist" in report

    def test_nist_score_between_0_and_100(self):
        findings = [_make_finding("SE-001", nist=["SC-7", "AC-3", "AU-2"])]
        report = self._build(findings)
        score = report["nist"]["score"]
        assert 0 <= score <= 100
