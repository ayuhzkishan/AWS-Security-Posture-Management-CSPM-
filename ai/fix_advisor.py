"""
ai/fix_advisor.py — Claude-powered explanation and fix guidance for findings.
Gracefully degrades if ANTHROPIC_API_KEY is not set.
"""
from __future__ import annotations

import os
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from scanner.engine import Finding

_NO_KEY_MSG = (
    "⚠️ **AI Advisor not configured.** "
    "Set `ANTHROPIC_API_KEY` in your `.env` file to enable AI-powered explanations."
)


def explain_finding(finding: "Finding") -> str:
    """
    Call Claude to explain a security finding in plain English.
    Returns a human-readable explanation string.
    Gracefully returns a helpful message if the API key is not configured.
    """
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        return _NO_KEY_MSG

    try:
        import anthropic

        client = anthropic.Anthropic(api_key=api_key)

        message = client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=350,
            system=(
                "You are a senior AWS cloud security engineer explaining a "
                "misconfiguration to a junior analyst. "
                "First: explain WHY this is dangerous in 2 sentences a manager can understand. "
                "Then: give a numbered step-by-step fix (max 5 steps). "
                "Be specific. Reference the actual resource name. Keep it under 250 words."
            ),
            messages=[
                {
                    "role": "user",
                    "content": (
                        f"Finding: {finding.title}\n"
                        f"Severity: {finding.severity} ({finding.severity_score}/10)\n"
                        f"Service: {finding.service}\n"
                        f"Resource: {finding.resource_id} ({finding.resource_arn})\n"
                        f"Issue: {finding.description}\n"
                        f"CIS Controls: {', '.join(finding.cis_control_ids)}\n"
                        f"NIST Controls: {', '.join(finding.nist_control_ids)}"
                    ),
                }
            ],
        )
        return message.content[0].text

    except ImportError:
        return "⚠️ `anthropic` package not installed. Run: pip install anthropic"
    except Exception as e:
        return f"⚠️ AI Advisor error: {str(e)}"
