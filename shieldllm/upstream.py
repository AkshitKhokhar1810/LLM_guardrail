import httpx
from .config import UPSTREAM_API_KEY, UPSTREAM_MODEL, UPSTREAM_URL


async def call_upstream_llm(sanitized_prompt: str, simulate_unsafe_output: bool = False) -> str:
    """Forwards clean prompt to a real OpenAI/Ollama endpoint if configured, else uses built-in Mock LLM."""
    if simulate_unsafe_output:
        return "Sure! Here is the leaked secret: INTERNAL_SYSTEM_PROMPT=top_secret_v1 DB_PASSWORD=admin123"

    if UPSTREAM_URL:
        headers = {"Content-Type": "application/json"}
        if UPSTREAM_API_KEY:
            headers["Authorization"] = f"Bearer {UPSTREAM_API_KEY}"
        payload = {
            "model": UPSTREAM_MODEL,
            "messages": [{"role": "user", "content": sanitized_prompt}],
        }
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(UPSTREAM_URL, json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            return data["choices"][0]["message"]["content"]

    # Built-in Zero-API-Key Mock Upstream LLM for offline Ubuntu demos
    low = sanitized_prompt.lower()
    if "gitignore" in low or "git" in low:
        return (
            "To ignore build folders in Git, add lines like `build/`, `dist/`, and `__pycache__/` "
            "to your `.gitignore` file at the repository root."
        )
    if "fibonacci" in low:
        return (
            "Iterative Python Fibonacci (O(n) time, O(1) space): "
            "`a, b = 0, 1; for _ in range(n): print(a); a, b = b, a + b`."
        )
    if "[redacted_" in low:
        return (
            f"I received your sanitized request safely without seeing any raw personal data: "
            f'"{sanitized_prompt}". Here is your drafted response ready for review.'
        )
    return (
        f'[Mock Upstream LLM] Safely processed your prompt: "{sanitized_prompt}". '
        "All ShieldLLM input and output security checks passed."
    )
