import os

MAX_PROMPT_CHARS = int(os.getenv("SHIELDLLM_MAX_CHARS", "4000"))
SEMANTIC_BLOCK_THRESHOLD = float(os.getenv("SHIELDLLM_SEMANTIC_THRESHOLD", "0.62"))
FAIL_CLOSED = os.getenv("SHIELDLLM_FAIL_CLOSED", "true").lower() == "true"

# Optional real upstream LLM (OpenAI / Ollama compatible). Defaults to built-in Mock LLM.
UPSTREAM_URL = os.getenv("SHIELDLLM_UPSTREAM_URL", "")
UPSTREAM_API_KEY = os.getenv("SHIELDLLM_UPSTREAM_API_KEY", "")
UPSTREAM_MODEL = os.getenv("SHIELDLLM_UPSTREAM_MODEL", "mock-llm-v1")

LOG_FILE = os.getenv("SHIELDLLM_LOG_FILE", "logs/guardrail_audit.jsonl")

OWASP_LABELS = {
    "LLM01": "OWASP LLM01: Prompt Injection / Jailbreak",
    "LLM02": "OWASP LLM02: Sensitive Information Disclosure (PII)",
    "LLM04": "OWASP LLM04: Model Denial of Service (Length Abuse)",
    "LLM05": "OWASP LLM05: Improper Output Handling / Unsafe Response",
    "FAIL_CLOSED": "Fail-Safe Security Block (Internal Guard Error)",
}
