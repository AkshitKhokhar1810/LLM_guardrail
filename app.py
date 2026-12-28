from pathlib import Path
from typing import List, Optional
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from shieldllm.logger import audit_logger
from shieldllm.pipeline import process_prompt

app = FastAPI(
    title="ShieldLLM — Real-Time LLM Guardrail & Prompt-Injection Firewall Proxy",
    version="1.0.0",
)

STATIC_HTML = Path(__file__).parent / "static" / "index.html"


class ChatMessage(BaseModel):
    role: str = "user"
    content: str


class ChatRequest(BaseModel):
    prompt: Optional[str] = Field(default=None, description="Direct prompt string")
    messages: Optional[List[ChatMessage]] = Field(
        default=None, description="OpenAI-compatible messages list"
    )
    simulate_guard_error: bool = False
    simulate_unsafe_output: bool = False


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> str:
    return STATIC_HTML.read_text(encoding="utf-8")


@app.get("/health")
async def health():
    return {"status": "ok", "service": "ShieldLLM Proxy", "fail_closed": True}


@app.post("/v1/chat/completions")
async def chat_completions(req: ChatRequest):
    prompt_text = req.prompt
    if prompt_text is None and req.messages:
        prompt_text = req.messages[-1].content
    result = await process_prompt(
        prompt=prompt_text or "",
        simulate_guard_error=req.simulate_guard_error,
        simulate_unsafe_output=req.simulate_unsafe_output,
    )
    return JSONResponse(status_code=result["status_code"], content=result)


@app.get("/v1/logs")
async def get_logs(limit: int = 20):
    return {"logs": audit_logger.recent_logs(limit=limit)}


@app.get("/v1/stats")
async def get_stats():
    return audit_logger.stats()
