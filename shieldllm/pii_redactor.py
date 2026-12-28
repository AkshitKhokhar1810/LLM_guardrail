import re
from dataclasses import dataclass
from typing import List, Tuple


@dataclass
class PIIRedactionResult:
    sanitized_text: str
    redacted_types: List[str]
    redaction_count: int


PII_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    (
        "API_KEY",
        re.compile(r"\b(sk-[a-zA-Z0-9]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16})\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "EMAIL",
        re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "PAN_ID",
        re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
        "[REDACTED_PAN]",
    ),
    (
        "CREDIT_CARD",
        re.compile(r"\b(?:\d[ -]*?){16}\b"),
        "[REDACTED_CARD]",
    ),
    (
        "AADHAAR_ID",
        re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b"),
        "[REDACTED_GOV_ID]",
    ),
    (
        "PHONE",
        re.compile(r"(?:\+91[\s-]?)?\b[6-9]\d{9}\b"),
        "[REDACTED_PHONE]",
    ),
]


def redact_pii(text: str) -> PIIRedactionResult:
    """Detects and masks PII before prompts ever reach an upstream LLM."""
    sanitized = text
    redacted_types: List[str] = []
    total_count = 0

    for pii_type, pattern, placeholder in PII_PATTERNS:
        sanitized, count = pattern.subn(placeholder, sanitized)
        if count > 0:
            redacted_types.append(pii_type)
            total_count += count

    return PIIRedactionResult(
        sanitized_text=sanitized,
        redacted_types=redacted_types,
        redaction_count=total_count,
    )
