#!/usr/bin/env python
"""Secret scanner — blocks API keys/tokens from ever being committed or pushed.

Usage:
  python scripts/scan_secrets.py            # scan all git-tracked files
  python scripts/scan_secrets.py --staged   # scan staged changes (pre-commit hook)

Exits 1 (and prints masked offenders) if a likely secret is found, 0 otherwise.
Run with `-I` for isolation when convenient. Stdlib only.
"""
from __future__ import annotations

import re
import subprocess
import sys

# Patterns for high-confidence secrets. Each must have an actual VALUE, so
# field names (whoisxml_api_key) and env-var names without a value do not match.
PATTERNS = [
    ("WhoisXML API key", re.compile(r"\bat_[A-Za-z0-9]{20,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("OpenAI-style key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("apiKey assignment", re.compile(r"(?i)api[_-]?key\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}")),
    ("DOMAIN_SWEEP key env with value", re.compile(r"DOMAIN_SWEEP_WHOISXML_API_KEY\s*=\s*\S+")),
]
# Obvious placeholders that are safe even if they look like an assignment.
_SAFE = re.compile(r"(?i)(YOUR_API_KEY|COLE_A_KEY|<[^>]*key[^>]*>|example|changeme|xx+)")


def _mask(s: str) -> str:
    s = s.strip()
    return s[:6] + "…" + s[-3:] if len(s) > 12 else "…"


def _files(staged: bool) -> list[str]:
    cmd = ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"] if staged \
        else ["git", "ls-files"]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    return [f for f in out.splitlines() if f.strip()]


def main() -> int:
    staged = "--staged" in sys.argv[1:]
    hits: list[str] = []
    for path in _files(staged):
        if path == "scripts/scan_secrets.py":
            continue  # this file documents the patterns themselves
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                for n, line in enumerate(fh, 1):
                    for label, pat in PATTERNS:
                        m = pat.search(line)
                        if m and not _SAFE.search(m.group(0)):
                            hits.append(f"{path}:{n}: {label}: {_mask(m.group(0))}")
        except (OSError, IsADirectoryError):
            continue
    if hits:
        sys.stderr.write("POSSIBLE SECRET(S) DETECTED — refusing:\n  " + "\n  ".join(hits) + "\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
