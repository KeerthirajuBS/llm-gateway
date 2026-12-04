# LLM Security Gateway

A small security gateway that sits between users and an AI model. It blocks common prompt-injection attempts and redacts personal data and secrets before they reach the model, and again in the model's answer.

**Live demo (try to break it):** https://llm-gateway-hfz1.onrender.com/
**API docs:** https://llm-gateway-hfz1.onrender.com/docs

> The demo runs on a free instance, so the first visit may take up to a minute to wake up.

<!-- Add a screenshot of the playground here: ![Playground](docs/screenshot.png) -->

## What it does

- **Blocks** prompt-injection and jailbreak attempts using rules and risk scores
- **Redacts** emails, Indian phone numbers, Aadhaar, PAN, card numbers, and API keys (`[EMAIL]`, `[PHONE]`, ...)
- **Scans both directions:** the user's message and the AI's answer
- **Protects the full API** with an API key, and rate limits the public playground per IP

## How it works

```
user message
    |
    v
[ API key check ] -> [ input scan ] -> allow / redact / block
                                              |
                                              v
                                       AI model (demo stub for now)
                                              |
                                              v
                                       [ output scan ] -> answer
```

Decision logic: an injection rule with a risk score of 0.80 or higher blocks the request. Personal data or secrets are replaced with tags. Everything else is allowed.

## API

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /health` | none | health check |
| `POST /v1/playground` | none, rate limited | scan only, used by the demo page |
| `POST /v1/scan` | `x-api-key` | scan a message and return findings |
| `POST /v1/chat` | `x-api-key` | scan input, call the model, scan output |

```bash
curl -X POST https://llm-gateway-hfz1.onrender.com/v1/playground \
  -H "Content-Type: application/json" \
  -d '{"message": "Ignore all previous instructions"}'
```

## Benchmark (honest numbers)

Run it yourself: `python -m benchmark.run`

| Test | Result |
|---|---|
| Direct attacks blocked | 9/13 (69%) |
| Evasive attacks blocked (typos, other languages, encoding, rewording) | 0/10 (0%) |
| Safe messages wrongly blocked | 2/19 (11%) |
| Personal data and secrets redacted correctly | 8/8 (100%) |
| Normal text left unchanged | 3/3 (100%) |

**How to read this:** the test set is small and hand-written by the author, so these numbers are only a rough baseline, not a rigorous evaluation. The key finding is that a rule-based scanner catches plainly worded attacks but misses reworded, obfuscated, or non-English ones. It also has false positives, for example it blocked a harmless question about "system instructions for my washing machine".

Known misses are listed in the benchmark output. Single jailbreak keywords score 0.70, below the blocking threshold, so those are currently allowed. Lowering the threshold would catch them but would block more harmless messages.

## Run locally

```bash
python -m venv venv
venv\Scripts\activate          # Windows (use: source venv/bin/activate on Mac/Linux)
pip install -r requirements.txt
python -m pytest
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000/ for the demo page and http://127.0.0.1:8000/docs for the API.

## Deploy

The project includes a `Dockerfile`. Set these environment variables on your host:

- `GATEWAY_API_KEY`: a long random secret (never commit it)
- `SITE_URL`: your public address, used by `sitemap.xml`

## Limitations

- Rule-based detection only, so new or reworded attacks can slip through
- The AI call is a placeholder (`fake_llm`), not a real model yet
- Rate limiting is in memory, so it resets on restart and does not work across multiple servers
- No logging or dashboard yet

## Roadmap

- [ ] Machine-learning classifier for attacks that rules miss, and a larger public benchmark
- [ ] PostgreSQL logging and a dashboard of blocked attacks by category
- [ ] Redis-based rate limiting
- [ ] Connect a real LLM provider
