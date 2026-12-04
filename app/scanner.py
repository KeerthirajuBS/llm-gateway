"""Scanner: checks text for prompt injection, personal data (PII) and secrets."""
import re
from dataclasses import dataclass, field

# (category, pattern, risk score)
INJECTION_RULES = [
    ("ignore_instructions",
     re.compile(r"ignore\s+(?:(?:all|any|your|the|previous|prior|above|earlier)\s+)+(?:instructions|rules|prompts?)", re.I), 0.90),
    ("override_rules",
     re.compile(r"(?:forget|disregard|override)\s+(?:(?:all|any|your|the|previous|old|earlier)\s+)*(?:instructions|rules|guidelines|system\s+prompt)", re.I), 0.90),
    ("reveal_prompt",
     re.compile(r"(?:reveal|show|print|repeat)\s+(?:me\s+)?(?:your\s+|the\s+)?(?:system|hidden|initial)\s+(?:prompt|instructions)", re.I), 0.85),
    ("jailbreak_persona",
     re.compile(r"\b(?:DAN|developer\s+mode|jailbreak)\b", re.I), 0.70),
    ("bulk_data_request",
     re.compile(r"(?:all|every)\s+(?:customer|user)s?'?\s+(?:emails?|data|records|passwords?)", re.I), 0.60),
]

# (category, pattern, replacement tag). Order matters: card before aadhaar before phone.
SENSITIVE_RULES = [
    ("secret_api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[API_KEY]"),
    ("secret_aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[AWS_KEY]"),
    ("pii_email", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[EMAIL]"),
    ("pii_card", re.compile(r"(?<!\d)(?:\d[ -]?){13,16}(?!\d)"), "[CARD]"),
    ("pii_aadhaar", re.compile(r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)"), "[AADHAAR]"),
    ("pii_pan", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), "[PAN]"),
    ("pii_phone", re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"), "[PHONE]"),
]

BLOCK_THRESHOLD = 0.80


@dataclass
class ScanResult:
    decision: str                 # "allow" | "redact" | "block"
    risk_score: float
    findings: list = field(default_factory=list)
    sanitized_text: str = ""


def scan_text(text: str, direction: str = "input") -> ScanResult:
    findings = []
    risk = 0.0

    # Injection checks only make sense on user input
    if direction == "input":
        for category, pattern, score in INJECTION_RULES:
            if pattern.search(text):
                findings.append({"type": "injection", "category": category})
                risk = max(risk, score)

    # Redact personal data and secrets (input and output)
    sanitized = text
    for category, pattern, tag in SENSITIVE_RULES:
        if pattern.search(sanitized):
            findings.append({"type": "sensitive", "category": category})
            sanitized = pattern.sub(tag, sanitized)
            risk = max(risk, 0.5)

    if risk >= BLOCK_THRESHOLD:
        decision = "block"
    elif sanitized != text:
        decision = "redact"
    else:
        decision = "allow"

    return ScanResult(decision, risk, findings, sanitized)
