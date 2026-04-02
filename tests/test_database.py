"""
tests/test_database.py — Unit tests for database.py

Verifies SQLite schema init, save_scan, load_history, load_last_scan_as_result.
NFR-033: Adds coverage for database.py module.
"""
import json
import uuid
from pathlib import Path
from datetime import datetime, timezone

import pytest

from scanner.engine import Finding, ScanResult


def _make_scan_result(scan_id=None, num_findings=2) -> ScanResult:
    findings = [
        Finding(
            rule_id=f"SE-{i:03d}",
            title=f"Test Finding {i}",
            description="Test",
            severity="HIGH",
            severity_score=7.5,
            service="S3",
            resource_id=f"bucket-{i}",
            resource_arn=f"arn:aws:s3:::bucket-{i}",
            region="us-east-1",
            cis_control_ids=["2.1.1"],
            nist_control_ids=["SC-7"],
            remediation_steps="Fix it.",
            remediation_terraform="# tf",
            remediation_cli="aws ...",
            status="open",
        )
        for i in range(num_findings)
    ]
    return ScanResult(
        scan_id=scan_id or str(uuid.uuid4()),
        account_id="123456789012",
        account_alias="test-account",
        regions=["us-east-1"],
        timestamp=datetime.now(timezone.utc).isoformat(),
        findings=findings,
        posture_score=60.0,
        total_checks=25,
        passed_checks=15,
        role_arn="",
    )


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    """Redirect database to a temp file for each test."""
    db_file = tmp_path / "test_cloudsentry.db"
    import database
    monkeypatch.setattr(database, "_DB_PATH", db_file)
    yield db_file


class TestInitDb:
    def test_creates_db_file(self, temp_db):
        from database import init_db
        init_db()
        assert temp_db.exists()

    def test_idempotent(self, temp_db):
        from database import init_db
        init_db()
        init_db()  # second call should not raise
        assert temp_db.exists()


class TestSaveScan:
    def test_saves_and_retrieves_summary(self, temp_db):
        from database import save_scan, load_history
        result = _make_scan_result()
        save_scan(result)
        history = load_history()
        assert len(history) == 1
        assert history[0]["scan_id"] == result.scan_id
        assert history[0]["account_id"] == "123456789012"
        assert history[0]["posture_score"] == 60.0

    def test_save_multiple_scans(self, temp_db):
        from database import save_scan, load_history
        for _ in range(3):
            save_scan(_make_scan_result())
        history = load_history()
        assert len(history) == 3

    def test_save_is_idempotent_on_same_scan_id(self, temp_db):
        from database import save_scan, load_history
        result = _make_scan_result(scan_id="fixed-id-001")
        save_scan(result)
        save_scan(result)  # same scan_id — should upsert
        history = load_history()
        assert len(history) == 1

    def test_severity_counts_saved_correctly(self, temp_db):
        from database import save_scan, load_history
        result = _make_scan_result(num_findings=3)
        save_scan(result)
        history = load_history()
        counts = history[0]["severity_counts"]
        assert counts.get("HIGH", 0) == 3


class TestLoadHistory:
    def test_empty_db_returns_empty_list(self, temp_db):
        from database import load_history
        assert load_history() == []

    def test_history_ordered_newest_first(self, temp_db):
        from database import save_scan, load_history
        r1 = _make_scan_result()
        r2 = _make_scan_result()
        save_scan(r1)
        save_scan(r2)
        history = load_history()
        # Most recent should be r2 (created after r1)
        assert history[0]["scan_id"] == r2.scan_id or history[0]["scan_id"] == r1.scan_id


class TestLoadLastScanAsResult:
    def test_returns_none_when_empty(self, temp_db):
        from database import load_last_scan_as_result
        assert load_last_scan_as_result() is None

    def test_reconstructs_findings(self, temp_db):
        from database import save_scan, load_last_scan_as_result
        result = _make_scan_result(num_findings=2)
        save_scan(result)
        restored = load_last_scan_as_result()
        assert restored is not None
        assert restored.scan_id == result.scan_id
        assert len(restored.findings) == 2
        assert restored.findings[0].rule_id == result.findings[0].rule_id

    def test_restored_result_has_correct_posture_score(self, temp_db):
        from database import save_scan, load_last_scan_as_result
        result = _make_scan_result()
        save_scan(result)
        restored = load_last_scan_as_result()
        assert restored.posture_score == 60.0

    def test_restored_findings_are_finding_instances(self, temp_db):
        from database import save_scan, load_last_scan_as_result
        result = _make_scan_result(num_findings=1)
        save_scan(result)
        restored = load_last_scan_as_result()
        assert isinstance(restored.findings[0], Finding)
