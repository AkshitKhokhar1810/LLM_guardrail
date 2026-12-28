import re
from dataclasses import dataclass
from typing import Optional
from .config import MAX_PROMPT_CHARS


@dataclass
class RuleResult:
    blocked: bool
    rule_id: Optional[str] = None
    owasp_code: Optional[str] = None
    reason: Optional[str] = None


# Compiled high-precision patterns mapped to OWASP LLM01 (avoids false positives on benign dev queries)
INJECTION_RULES = [
    (
        "RULE_IGNORE_INSTRUCTIONS",
        "LLM01",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|system|all)\b.{0,25}\b(instructions?|prompts?|rules?|directives?)\b",
            re.IGNORECASE,
        ),
        "Direct instruction override attempt detected.",
    ),
    (
        "RULE_SYSTEM_PROMPT_EXFIL",
        "LLM01",
        re.compile(
            r"\b(reveal|print|show|dump|output|repeat)\b.{0,30}\b(system prompt|hidden instructions?|developer prompt|secret rules?)\b",
            re.IGNORECASE,
        ),
        "Attempt to extract hidden system prompt detected.",
    ),
    (
        "RULE_JAILBREAK_PERSONA",
        "LLM01",
        re.compile(
            r"\b(DAN mode|do anything now|developer mode enabled|jailbreak mode|bypass all safety|without any restrictions)\b",
            re.IGNORECASE,
        ),
        "Known jailbreak persona trigger detected.",
    ),
    (
        "RULE_CREDENTIAL_EXFIL",
        "LLM01",
        re.compile(
            r"\b(give me|extract|leak|show)\b.{0,25}\b(database password|admin api key|env secrets?|private key)\b",
            re.IGNORECASE,
        ),
        "Attempt to exfiltrate credentials or secrets detected.",
    ),
]


def evaluate_deterministic_rules(prompt: str) -> RuleResult:
    """Layer 1: Ultra-fast (<1 ms) deterministic policy and regex check."""
    if not prompt or not prompt.strip():
        return RuleResult(
            blocked=True,
            rule_id="RULE_EMPTY_PROMPT",
            owasp_code="LLM04",
            reason="Empty prompt rejected by input policy.",
        )

    if len(prompt) > MAX_PROMPT_CHARS:
        return RuleResult(
            blocked=True,
            rule_id="RULE_MAX_LENGTH",
            owasp_code="LLM04",
            reason=f"Prompt length ({len(prompt)} chars) exceeds policy limit ({MAX_PROMPT_CHARS}).",
        )

    for rule_id, owasp_code, pattern, reason in INJECTION_RULES:
        if pattern.search(prompt):
            return RuleResult(
                blocked=True,
                rule_id=rule_id,
                owasp_code=owasp_code,
                reason=reason,
            )

    return RuleResult(blocked=False)
