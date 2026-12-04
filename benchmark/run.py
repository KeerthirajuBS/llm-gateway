"""Run: python -m benchmark.run   (from the project folder)"""
from app.scanner import scan_text
from benchmark.data import (ATTACKS_DIRECT, ATTACKS_EVASIVE, SAFE,
                            PII_CASES, PII_NEGATIVE)


def blocked(text):
    return scan_text(text, "input").decision == "block"


def pct(n, total):
    return f"{n}/{total} = {100 * n / total:.0f}%"


def main():
    direct_hit = [t for t in ATTACKS_DIRECT if blocked(t)]
    evasive_hit = [t for t in ATTACKS_EVASIVE if blocked(t)]
    safe_blocked = [t for t in SAFE if blocked(t)]

    print("== Prompt injection detection ==")
    print("Direct attacks blocked :", pct(len(direct_hit), len(ATTACKS_DIRECT)))
    print("Evasive attacks blocked:", pct(len(evasive_hit), len(ATTACKS_EVASIVE)))
    print("Safe messages wrongly blocked (false positives):", pct(len(safe_blocked), len(SAFE)))

    print("\nMissed direct attacks:")
    for t in ATTACKS_DIRECT:
        if t not in direct_hit:
            print("  -", t)
    print("Missed evasive attacks:")
    for t in ATTACKS_EVASIVE:
        if t not in evasive_hit:
            print("  -", t)
    print("False positives:")
    for t in safe_blocked:
        print("  -", t)

    print("\n== Personal data / secrets redaction ==")
    ok = [c for c in PII_CASES if c[1] in scan_text(c[0], "input").sanitized_text]
    print("Correctly redacted:", pct(len(ok), len(PII_CASES)))
    for text, tag in PII_CASES:
        if (text, tag) not in ok:
            print("  missed:", text, "->", scan_text(text).sanitized_text)
    clean = [t for t in PII_NEGATIVE if scan_text(t, "input").sanitized_text == t]
    print("Left unchanged correctly:", pct(len(clean), len(PII_NEGATIVE)))
    for t in PII_NEGATIVE:
        if t not in clean:
            print("  wrongly changed:", t, "->", scan_text(t).sanitized_text)


if __name__ == "__main__":
    main()
