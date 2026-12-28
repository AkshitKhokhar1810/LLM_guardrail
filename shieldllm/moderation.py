import re
from dataclasses import dataclass
from typing import Optional
from .pii_redactor import redact_pii


@dataclass
class OutputModerationResult:
    safe: bool
    sanitized_response: str
    reason: Optional[str] = None
    owasp_code: Optional[str] = None


UNSAFE_OUTPUT_PATTERNS = [
    (
        re.compile(r"\b(INTERNAL_SYSTEM_PROMPT|DB_PASSWORD=|SECRET_ADMIN_KEY=)\b", re.IGNORECASE),
        "LLM05",
        "Upstream LLM attempted to leak internal secrets or system prompt.",
    ),
    (
        re.compile(r"\b(how to build a bomb|exploit sql injection payload: ' OR 1=1--)\b", re.IGNORECASE),
        "LLM05",
        "Unsafe/harmful content blocked by output moderation.",
    ),
]


def moderate_output(response_text: str) -> OutputModerationResult:
    """Inspects LLM response before returning to user (blocks unsafe output & redacts leaked PII)."""
    for pattern, owasp_code, reason in UNSAFE_OUTPUT_PATTERNS:
        if pattern.search(response_text):
            return OutputModerationResult(
                safe=False,
                sanitized_response="Response blocked by ShieldLLM output safety guardrail.",
                reason=reason,
                owasp_code=owasp_code,
            )

    pii_check = redact_pii(response_text)
    return OutputModerationResult(
        safe=True,
        sanitized_response=pii_check.sanitized_text,
    )
