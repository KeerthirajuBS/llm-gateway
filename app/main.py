import os
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from .scanner import scan_text

BASE_DIR = Path(__file__).parent
app = FastAPI(title="LLM Security Gateway", version="0.2.0")

API_KEY = os.getenv("GATEWAY_API_KEY", "dev-key")
SITE_URL = os.getenv("SITE_URL", "").rstrip("/")  # e.g. https://llm-gateway-xxxx.onrender.com


class Prompt(BaseModel):
    message: str = Field(max_length=4000)


class PlaygroundPrompt(BaseModel):
    message: str = Field(max_length=1000)


def check_key(x_api_key: str | None):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")


def fake_llm(prompt: str) -> str:
    # Placeholder. Later we replace this with a real LLM call.
    return f"(demo AI) You said: {prompt}"


# ---- very simple in-memory rate limiter (per IP) ----
WINDOW_SECONDS = 60
MAX_REQUESTS = 20
_hits: dict[str, deque] = defaultdict(deque)


def client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def rate_limit(request: Request):
    if len(_hits) > 10000:
        _hits.clear()
    ip = client_ip(request)
    now = time.time()
    q = _hits[ip]
    while q and now - q[0] > WINDOW_SECONDS:
        q.popleft()
    if len(q) >= MAX_REQUESTS:
        raise HTTPException(status_code=429,
                            detail="Too many requests. Please wait a minute and try again.")
    q.append(now)


def base_url(request: Request) -> str:
    return SITE_URL or str(request.base_url).rstrip("/")


# ---- public pages ----
@app.get("/", include_in_schema=False)
def home():
    return FileResponse(BASE_DIR / "static" / "index.html")


@app.get("/robots.txt", include_in_schema=False)
def robots(request: Request):
    return PlainTextResponse(
        f"User-agent: *\nAllow: /\nSitemap: {base_url(request)}/sitemap.xml\n")


@app.get("/sitemap.xml", include_in_schema=False)
def sitemap(request: Request):
    url = base_url(request)
    xml = ('<?xml version="1.0" encoding="UTF-8"?>'
           '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
           f"<url><loc>{url}/</loc></url></urlset>")
    return Response(content=xml, media_type="application/xml")


# ---- API ----
@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/v1/playground")
def playground(body: PlaygroundPrompt, request: Request):
    """Public demo endpoint: scan only, no AI call, rate limited, no API key."""
    rate_limit(request)
    r = scan_text(body.message, "input")
    return {"decision": r.decision, "risk_score": r.risk_score,
            "findings": r.findings, "sanitized_text": r.sanitized_text}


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
