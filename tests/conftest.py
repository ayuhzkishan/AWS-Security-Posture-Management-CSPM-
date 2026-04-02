"""
tests/conftest.py — Shared pytest fixtures for all scanner tests.
Sets dummy AWS credentials so moto doesn't reach real AWS.
"""
import os
import pytest
import boto3

# Ensure moto never reaches real AWS
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
os.environ["AWS_ACCESS_KEY_ID"] = "testing"
os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
os.environ["AWS_SECURITY_TOKEN"] = "testing"
os.environ["AWS_SESSION_TOKEN"] = "testing"


@pytest.fixture
def aws_session():
    """Return a boto3 Session with dummy credentials for moto tests."""
    return boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )
