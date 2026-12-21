#!/usr/bin/env python3
"""Scan repository files for accidental credential, token, or key leaks."""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AWS Secret Assignment", re.compile(r"(?i)aws_secret_access_key\s*=\s*[A-Za-z0-9/+=]{30,}")),
    ("AWS Session Token Assignment", re.compile(r"(?i)aws_session_token\s*=\s*[A-Za-z0-9/+=]{60,}")),
    ("Session Token IQoJ", re.compile(r"IQoJ[A-Za-z0-9/+=]{40,}")),
    ("OpenAI / Anthropic Key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("Vocareum Key", re.compile(r"\bvoc-[A-Za-z0-9]{20,}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("GitHub PAT", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
]

SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache"}
SKIP_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".pdf", ".docx", ".xlsx", ".ico", ".woff2"}


def iter_files() -> list[pathlib.Path]:
    try:
        out = subprocess.check_output(
            ["git", "ls-files", "-co", "--exclude-standard"],
            cwd=REPO_ROOT,
            text=True,
        )
        return [REPO_ROOT / line for line in out.splitlines() if line.strip()]
    except Exception:
        files = []
        for p in REPO_ROOT.rglob("*"):
            if p.is_file() and not any(part in SKIP_DIRS for part in p.parts):
                files.append(p)
        return files


def scan_files(paths: list[pathlib.Path] | None = None) -> list[tuple[str, int, str]]:
    findings: list[tuple[str, int, str]] = []
    for p in paths or iter_files():
        if not p.exists() or p.suffix.lower() in SKIP_EXTS:
            continue
        if p.name == "check_secrets.py":
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            for label, rx in SECRET_PATTERNS:
                if rx.search(line):
                    try:
                        rel = str(p.relative_to(REPO_ROOT))
                    except ValueError:
                        rel = str(p)
                    findings.append((rel, lineno, label))
    return findings


def main() -> int:
    findings = scan_files()
    if findings:
        print(f"FAIL: {len(findings)} potential secret(s) detected:")
        for rel, lineno, label in findings:
            print(f"  - {rel}:{lineno} [{label}]")
        return 1
    print("PASS: 0 secrets detected across repository files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
