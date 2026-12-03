import os
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from .scanner import scan_text

app = FastAPI(title="LLM Security Gateway", version="0.1.0")
API_KEY = os.getenv("GATEWAY_API_KEY", "dev-key")


class Prompt(BaseModel):
    message: str


def check_key(x_api_key: str | None):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")


def fake_llm(prompt: str) -> str:
    # Placeholder. Later we replace this with a real LLM call.
    return f"(demo AI) You said: {prompt}"


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/v1/scan")
def scan(body: Prompt, x_api_key: str | None = Header(default=None)):
    check_key(x_api_key)
    r = scan_text(body.message, "input")
    return {"decision": r.decision, "risk_score": r.risk_score,
            "findings": r.findings, "sanitized_text": r.sanitized_text}


@app.post("/v1/chat")
def chat(body: Prompt, x_api_key: str | None = Header(default=None)):
    check_key(x_api_key)

    inp = scan_text(body.message, "input")
    if inp.decision == "block":
        raise HTTPException(status_code=403,
                            detail={"blocked": True, "findings": inp.findings})

    answer = fake_llm(inp.sanitized_text)
    out = scan_text(answer, "output")

    return {"answer": out.sanitized_text,
            "input_decision": inp.decision,
            "output_decision": out.decision}
