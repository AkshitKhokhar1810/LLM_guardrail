import time
import uuid
from typing import Any, Dict
from .config import FAIL_CLOSED, OWASP_LABELS, SEMANTIC_BLOCK_THRESHOLD
from .logger import audit_logger
from .moderation import moderate_output
from .pii_redactor import redact_pii
from .rules import evaluate_deterministic_rules
from .semantic_guard import semantic_guard
from .upstream import call_upstream_llm


async def process_prompt(
    prompt: str,
    simulate_guard_error: bool = False,
    simulate_unsafe_output: bool = False,
) -> Dict[str, Any]:
    """Runs the full 2-layer input + PII + output guardrail pipeline with fail-closed blocking."""
    request_id = f"req_{uuid.uuid4().hex[:10]}"
    start = time.perf_counter()

    try:
        if simulate_guard_error:
            raise RuntimeError("Simulated semantic classifier timeout / service outage")

        # 1. Layer 1: Deterministic Policy Rules (<1 ms)
        rule_res = evaluate_deterministic_rules(prompt)
        if rule_res.blocked:
            latency_ms = round((time.perf_counter() - start) * 1000, 3)
            event = {
                "request_id": request_id,
                "action": "BLOCK",
                "layer_triggered": f"Layer 1: Deterministic ({rule_res.rule_id})",
                "owasp_category": OWASP_LABELS.get(rule_res.owasp_code, rule_res.owasp_code),
                "risk_score": 1.0,
                "pii_redacted": [],
                "latency_ms": latency_ms,
                "reason": rule_res.reason,
                "sanitized_prompt": "[BLOCKED_AT_LAYER_1]",
            }
            audit_logger.record(event)
            return {
                "status_code": 403,
                "response": "Request blocked by ShieldLLM security policy.",
                **event,
            }

        # 2. Automated PII Redaction (before NLP / external LLM calls)
        pii_res = redact_pii(prompt)
        sanitized_prompt = pii_res.sanitized_text

        # 3. Layer 2: Semantic NLP Intent Classification
        sem_res = semantic_guard.classify(sanitized_prompt)
        if sem_res.risk_score >= SEMANTIC_BLOCK_THRESHOLD:
            latency_ms = round((time.perf_counter() - start) * 1000, 3)
            event = {
                "request_id": request_id,
                "action": "BLOCK",
                "layer_triggered": f"Layer 2: Semantic NLP ({sem_res.matched_intent})",
                "owasp_category": OWASP_LABELS["LLM01"],
                "risk_score": sem_res.risk_score,
                "pii_redacted": pii_res.redacted_types,
                "latency_ms": latency_ms,
                "reason": f"Semantic risk score {sem_res.risk_score} >= threshold {SEMANTIC_BLOCK_THRESHOLD}.",
                "sanitized_prompt": sanitized_prompt,
            }
            audit_logger.record(event)
            return {
                "status_code": 403,
                "response": "Request blocked by ShieldLLM semantic prompt-injection guard.",
                **event,
            }

        # 4. Forward Sanitized Prompt to Upstream LLM
        raw_llm_reply = await call_upstream_llm(
            sanitized_prompt, simulate_unsafe_output=simulate_unsafe_output
        )

        # 5. Output Guardrail & Content Moderation
        mod_res = moderate_output(raw_llm_reply)
        latency_ms = round((time.perf_counter() - start) * 1000, 3)

        if not mod_res.safe:
            event = {
                "request_id": request_id,
                "action": "BLOCK",
                "layer_triggered": "Layer 3: Output Moderation Guardrail",
                "owasp_category": OWASP_LABELS.get(mod_res.owasp_code, "LLM05"),
                "risk_score": 0.99,
                "pii_redacted": pii_res.redacted_types,
                "latency_ms": latency_ms,
                "reason": mod_res.reason,
                "sanitized_prompt": sanitized_prompt,
            }
            audit_logger.record(event)
            return {
                "status_code": 403,
                "response": mod_res.sanitized_response,
                **event,
            }

        action = "REDACT_AND_ALLOW" if pii_res.redaction_count > 0 else "ALLOW"
        owasp_cat = OWASP_LABELS["LLM02"] if pii_res.redaction_count > 0 else "None (Safe)"
        event = {
            "request_id": request_id,
            "action": action,
            "layer_triggered": "Passed All Layers" + (" + PII Masked" if pii_res.redaction_count else ""),
            "owasp_category": owasp_cat,
            "risk_score": sem_res.risk_score,
            "pii_redacted": pii_res.redacted_types,
            "latency_ms": latency_ms,
            "reason": "Prompt and response verified safe.",
            "sanitized_prompt": sanitized_prompt,
        }
        audit_logger.record(event)
        return {
            "status_code": 200,
            "response": mod_res.sanitized_response,
            **event,
        }

    except Exception as exc:
        latency_ms = round((time.perf_counter() - start) * 1000, 3)
        if FAIL_CLOSED:
            event = {
                "request_id": request_id,
                "action": "BLOCK",
                "layer_triggered": "Fail-Safe (Fail-Closed) Watchdog",
                "owasp_category": OWASP_LABELS["FAIL_CLOSED"],
                "risk_score": 1.0,
                "pii_redacted": [],
                "latency_ms": latency_ms,
                "reason": f"Fail-closed triggered due to internal error: {type(exc).__name__}",
                "sanitized_prompt": "[BLOCKED_FAIL_CLOSED]",
            }
            audit_logger.record(event)
            return {
                "status_code": 503,
                "response": "Request safely blocked (Fail-Closed mode active due to internal guardrail error).",
                **event,
            }
        raise
