"""
tests/test_utils.py — Unit tests for scanner/utils.py

Covers NFR-010 (CredentialScrubFilter), NFR-013 (input validators),
and SE-052 (aws_call exponential backoff).
"""
import logging
import re
import pytest
from unittest.mock import MagicMock, patch
from botocore.exceptions import ClientError

from scanner.utils import (
    CredentialScrubFilter,
    install_log_scrubber,
    validate_access_key,
    validate_role_arn,
    validate_regions,
    aws_call,
)


# ─── NFR-010: Credential Log Scrubbing ────────────────────────────────────────

class TestCredentialScrubFilter:
    def _make_record(self, msg: str) -> logging.LogRecord:
        record = logging.LogRecord(
            name="test", level=logging.INFO, pathname="", lineno=0,
            msg=msg, args=(), exc_info=None,
        )
        return record

    def test_redacts_access_key_id(self):
        f = CredentialScrubFilter()
        record = self._make_record("Key is AKIAIOSFODNN7EXAMPLE in the log")
        f.filter(record)
        assert "AKIAIOSFODNN7EXAMPLE" not in record.msg
        assert "[REDACTED_ACCESS_KEY]" in record.msg

    def test_allows_normal_messages(self):
        f = CredentialScrubFilter()
        record = self._make_record("Scan completed with 5 findings")
        f.filter(record)
        assert record.msg == "Scan completed with 5 findings"

    def test_filter_returns_true(self):
        """Filter must always return True (don't suppress the record)."""
        f = CredentialScrubFilter()
        record = self._make_record("hello")
        result = f.filter(record)
        assert result is True

    def test_install_log_scrubber_idempotent(self):
        """install_log_scrubber should not add duplicate filters."""
        root = logging.getLogger()
        before_count = len([f for f in root.filters if isinstance(f, CredentialScrubFilter)])
        install_log_scrubber()
        install_log_scrubber()  # call twice
        after_count = len([f for f in root.filters if isinstance(f, CredentialScrubFilter)])
        # Should have exactly one (or the same count as before + 1 if not installed)
        assert after_count <= before_count + 1


# ─── NFR-013: Input Validation ────────────────────────────────────────────────

class TestValidateAccessKey:
    def test_valid_key_returns_none(self):
        assert validate_access_key("AKIAIOSFODNN7EXAMPLE") is None

    def test_empty_key_returns_error(self):
        assert validate_access_key("") is not None

    def test_short_key_returns_error(self):
        assert validate_access_key("AKIA12345") is not None

    def test_wrong_prefix_returns_error(self):
        assert validate_access_key("ASIA12345678901234") is not None  # ASIA not AKIA

    def test_lowercase_prefix_returns_error(self):
        assert validate_access_key("akiaiosfodnn7EXAMPLE") is not None


class TestValidateRoleArn:
    def test_valid_arn_returns_none(self):
        assert validate_role_arn("arn:aws:iam::123456789012:role/MyRole") is None

    def test_empty_returns_none(self):
        """An empty ARN is valid (field is optional)."""
        assert validate_role_arn("") is None

    def test_invalid_format_returns_error(self):
        assert validate_role_arn("not-an-arn") is not None

    def test_missing_account_id_returns_error(self):
        assert validate_role_arn("arn:aws:iam:::role/MyRole") is not None

    def test_govcloud_arn_returns_none(self):
        assert validate_role_arn("arn:aws-us-gov:iam::123456789012:role/AuditRole") is None


class TestValidateRegions:
    def test_valid_regions_return_none(self):
        assert validate_regions(["us-east-1", "eu-west-1"]) is None

    def test_empty_list_returns_error(self):
        assert validate_regions([]) is not None

    def test_unknown_region_returns_error(self):
        err = validate_regions(["us-east-1", "mars-north-1"])
        assert err is not None
        assert "mars-north-1" in err

    def test_all_unknown_returns_error(self):
        assert validate_regions(["fake-region-99"]) is not None


# ─── SE-052: Exponential Backoff ──────────────────────────────────────────────

def _make_client_error(code: str):
    return ClientError(
        {"Error": {"Code": code, "Message": "Throttled"}},
        "TestOperation",
    )


class TestAwsCall:
    def test_success_on_first_try(self):
        mock_fn = MagicMock(return_value={"Result": "ok"})
        result = aws_call(mock_fn, "arg1")
        assert result == {"Result": "ok"}
        assert mock_fn.call_count == 1

    def test_retries_on_throttle_then_succeeds(self):
        mock_fn = MagicMock(
            side_effect=[
                _make_client_error("Throttling"),
                _make_client_error("Throttling"),
                {"Result": "ok"},
            ]
        )
        with patch("scanner.utils.time.sleep"):
            result = aws_call(mock_fn, max_retries=3, base_delay=0.0)
        assert result == {"Result": "ok"}
        assert mock_fn.call_count == 3

    def test_raises_after_max_retries(self):
        mock_fn = MagicMock(side_effect=_make_client_error("Throttling"))
        with patch("scanner.utils.time.sleep"):
            with pytest.raises(ClientError) as exc_info:
                aws_call(mock_fn, max_retries=2, base_delay=0.0)
        assert mock_fn.call_count == 3  # initial + 2 retries

    def test_non_throttle_error_raises_immediately(self):
        mock_fn = MagicMock(side_effect=_make_client_error("AccessDenied"))
        with pytest.raises(ClientError):
            aws_call(mock_fn, max_retries=3, base_delay=0.0)
        assert mock_fn.call_count == 1  # no retry on non-throttle

    def test_kwargs_forwarded(self):
        mock_fn = MagicMock(return_value="done")
        aws_call(mock_fn, Bucket="my-bucket", Key="my-key")
        mock_fn.assert_called_once_with(Bucket="my-bucket", Key="my-key")
