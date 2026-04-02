"""
scanner/utils.py — Shared utilities for all scanner modules.

SE-052    aws_call()               Exponential backoff on AWS throttling
NFR-010   CredentialScrubFilter    Scrubs AWS credentials from all log output
NFR-013   validate_*               Input validation helpers (ARN, key format, region)
"""
from __future__ import annotations

import logging
import re
import random
import time
from typing import Any, Callable

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)

# ─── NFR-010: Credential Log Scrubbing ──────────────────────────────────────

# Patterns that could expose credentials in log messages
_ACCESS_KEY_RE = re.compile(r"AKIA[0-9A-Z]{16}", re.IGNORECASE)
_SECRET_RE = re.compile(
    r"(?i)(aws.{0,20}secret.{0,20}[=:\s]+)[A-Za-z0-9+/]{40}"
)
_SESSION_TOKEN_RE = re.compile(
    r"(?i)(session.token.{0,10}[=:\s]+)[A-Za-z0-9+/]{100,}"
)


class CredentialScrubFilter(logging.Filter):
    """
    NFR-010: Logging filter that redacts AWS credentials from all log records.
    Scrubs Access Key IDs, Secret Access Keys, and Session Tokens.
    Install on the root logger (or specific loggers) via install_log_scrubber().
    """

    def filter(self, record: logging.LogRecord) -> bool:
        msg = str(record.getMessage())
        msg = _ACCESS_KEY_RE.sub("[REDACTED_ACCESS_KEY]", msg)
        msg = _SECRET_RE.sub(r"\1[REDACTED_SECRET]", msg)
        msg = _SESSION_TOKEN_RE.sub(r"\1[REDACTED_TOKEN]", msg)
        record.msg = msg
        record.args = ()  # args already baked in above
        return True


def install_log_scrubber() -> None:
    """
    Attach CredentialScrubFilter to the root logger so no child logger can
    accidentally emit AWS credentials, regardless of log level.
    Call once at application startup.
    """
    root = logging.getLogger()
    if not any(isinstance(f, CredentialScrubFilter) for f in root.filters):
        root.addFilter(CredentialScrubFilter())
        logger.debug("[utils] Credential log scrubber installed on root logger")


# ─── NFR-013: Input Validation ───────────────────────────────────────────────

# Valid AWS region list — used to reject arbitrary strings
VALID_REGIONS = frozenset({
    "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "ca-central-1", "eu-west-1", "eu-west-2", "eu-west-3",
    "eu-central-1", "eu-north-1", "eu-south-1",
    "ap-southeast-1", "ap-southeast-2", "ap-southeast-3",
    "ap-northeast-1", "ap-northeast-2", "ap-northeast-3",
    "ap-south-1", "ap-east-1",
    "sa-east-1", "me-south-1", "af-south-1",
    "us-gov-east-1", "us-gov-west-1",
})

_ACCESS_KEY_FORMAT = re.compile(r"^AKIA[0-9A-Z]{16}$")
_IAM_ROLE_ARN_FORMAT = re.compile(
    r"^arn:aws(-cn|-us-gov)?:iam::\d{12}:role/[\w+=,.@/-]{1,512}$"
)


def validate_access_key(key: str) -> str | None:
    """
    NFR-013: Validate AWS Access Key ID format.
    Returns None if valid, or an error message string if invalid.
    """
    if not key:
        return "Access Key ID is required."
    if not _ACCESS_KEY_FORMAT.match(key.strip()):
        return (
            "Invalid Access Key ID format. "
            "Must start with 'AKIA' followed by 16 uppercase alphanumeric characters."
        )
    return None


def validate_role_arn(arn: str) -> str | None:
    """
    NFR-013: Validate IAM Role ARN format.
    Returns None if valid, or an error message string if invalid.
    """
    if not arn:
        return None  # optional field
    arn = arn.strip()
    if not _IAM_ROLE_ARN_FORMAT.match(arn):
        return (
            "Invalid Role ARN format. "
            "Expected: arn:aws:iam::<12-digit-account-id>:role/<role-name>"
        )
    return None


def validate_regions(regions: list[str]) -> str | None:
    """
    NFR-013: Validate that all requested regions are known AWS regions.
    Returns None if valid, or an error message string listing unknowns.
    """
    if not regions:
        return "At least one region must be selected."
    unknown = [r for r in regions if r not in VALID_REGIONS]
    if unknown:
        return f"Unknown region(s): {', '.join(unknown)}. Please select valid AWS regions."
    return None


# ─── SE-052: Exponential Backoff ─────────────────────────────────────────────

# AWS error codes that indicate throttling / rate limiting
_THROTTLE_CODES = frozenset({
    "Throttling",
    "ThrottlingException",
    "RequestLimitExceeded",
    "RequestThrottled",
    "ProvisionedThroughputExceededException",
    "TransactionInProgressException",
    "TooManyRequestsException",
})


def aws_call(
    func: Callable,
    *args: Any,
    max_retries: int = 3,
    base_delay: float = 1.0,
    **kwargs: Any,
) -> Any:
    """
    Execute a boto3 API call with exponential backoff on throttling.

    Args:
        func:        The boto3 client method to call (e.g. s3.list_buckets).
        *args:       Positional arguments forwarded to func.
        max_retries: Maximum number of retry attempts (default 3).
        base_delay:  Base delay in seconds for the backoff (default 1.0).
        **kwargs:    Keyword arguments forwarded to func.

    Returns:
        The return value of func(*args, **kwargs).

    Raises:
        ClientError: Re-raised after max_retries exhausted, or if the error
                     is not a throttling error.
    """
    for attempt in range(max_retries + 1):
        try:
            return func(*args, **kwargs)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in _THROTTLE_CODES and attempt < max_retries:
                jitter = random.uniform(0.0, 0.5)
                delay = base_delay * (2 ** attempt) + jitter
                logger.info(
                    f"[aws_call] Throttled on {func.__name__!r} "
                    f"(attempt {attempt + 1}/{max_retries}). "
                    f"Retrying in {delay:.2f}s…"
                )
                time.sleep(delay)
            else:
                raise
