#!/usr/bin/env bash
set -e

echo "=== ShieldLLM: Real-Time LLM Guardrail & Prompt-Injection Firewall Proxy ==="
if [ ! -d ".venv" ]; then
    echo "[1/3] Creating Python virtual environment (.venv)..."
    python3 -m venv .venv
fi

source .venv/bin/activate
echo "[2/3] Installing lightweight dependencies..."
pip install -q -r requirements.txt

echo "[3/3] Starting ShieldLLM Proxy on http://127.0.0.1:8000 ..."
echo "      Open http://127.0.0.1:8000 in your browser for the Live Interview Demo UI!"
uvicorn app:app --host 127.0.0.1 --port 8000 --reload
