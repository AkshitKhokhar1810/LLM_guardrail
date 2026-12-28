# ShieldLLM — Real-Time LLM Guardrail & Prompt-Injection Firewall Proxy

A lightweight, production-style Python + FastAPI middleware proxy that sits between users and an LLM API to defend against **OWASP LLM Top 10** threats in real time.

## Architecture
1. **Layer 1 — Deterministic Policy Rules (`shieldllm/rules.py`):** Sub-millisecond compiled Regex & length policy checks (`LLM01`, `LLM04`).
2. **Automated PII Redaction (`shieldllm/pii_redactor.py`):** Masks Emails, Phones, PAN, Aadhaar, Credit Cards, and API keys (`LLM02`) before prompts leave your server.
3. **Layer 2 — Semantic NLP Classifier (`shieldllm/semantic_guard.py`):** Offline TF-IDF + Cosine similarity intent scorer that catches paraphrased jailbreaks while preventing false positives (e.g., `"How do I ignore files in .gitignore?"`).
4. **Layer 3 — Output Moderation (`shieldllm/moderation.py`):** Inspects upstream LLM responses for secret leaks or unsafe content (`LLM05`).
5. **Observability & Fail-Closed Safety (`shieldllm/logger.py`, `shieldllm/pipeline.py`):** Logs structured JSONL events to `logs/guardrail_audit.jsonl` without raw PII, and fails closed (`HTTP 503`) if any guard errors out.

## Quick Run on Ubuntu (30 Seconds)
```bash
unzip shieldllm_proxy.zip
cd shieldllm_proxy
chmod +x run.sh
./run.sh
```
Then open **`http://127.0.0.1:8000`** in your browser for the Live Interview Demo UI!

## Run Automated Tests
```bash
source .venv/bin/activate
python3 test_shieldllm.py
```

## Optional: Connect a Real LLM (Ollama or OpenAI)
By default, ShieldLLM uses a built-in Mock Upstream LLM so you need **zero API keys** for your interview demo. To forward clean prompts to a real local Ollama or OpenAI-compatible server:
```bash
export SHIELDLLM_UPSTREAM_URL="http://localhost:11434/v1/chat/completions"
export SHIELDLLM_UPSTREAM_MODEL="llama3"
./run.sh
```
