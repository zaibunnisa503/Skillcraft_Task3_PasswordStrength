#!/usr/bin/env python3
"""
password_strength.py

Assess password strength using multiple heuristics:
 - length
 - presence of upper / lower / digit / special characters
 - unique characters
 - estimated entropy (bits) based on character set
 - simple pattern penalties (repeated chars, sequential characters)

Usage (CLI):
    python password_strength.py --password "MyP@ssw0rd123"

Interactive:
    python password_strength.py
    (then follow prompts)

Returns a human-friendly report and an actionable suggestions list.
"""

from __future__ import annotations
import argparse
import math
import re
from dataclasses import dataclass
from typing import List, Dict


SPECIAL_RE = re.compile(r"[!\"#$%&'()*+,\-./:;<=>?@\[\]^_`{|}~]")


@dataclass
class StrengthReport:
    score: int  # 0 (weak) .. 5 (excellent)
    entropy_bits: float
    length: int
    categories: Dict[str, bool]
    unique_chars: int
    warnings: List[str]
    suggestions: List[str]


def _char_categories(password: str) -> Dict[str, bool]:
    return {
        "has_lower": bool(re.search(r"[a-z]", password)),
        "has_upper": bool(re.search(r"[A-Z]", password)),
        "has_digit": bool(re.search(r"[0-9]", password)),
        "has_special": bool(SPECIAL_RE.search(password)),
    }


def _charset_size(categories: Dict[str, bool]) -> int:
    """Return approximate charset size based on categories present."""
    size = 0
    if categories["has_lower"]:
        size += 26
    if categories["has_upper"]:
        size += 26
    if categories["has_digit"]:
        size += 10
    if categories["has_special"]:
        # typical keyboard punctuation set; adjust if you want
        size += 32
    # minimal fallback
    return max(size, 1)


def _estimate_entropy(password: str, categories: Dict[str, bool]) -> float:
    """
    Estimate entropy bits: length * log2(charset_size).
    This is a simplifying assumption (upper bound for random passwords).
    """
    charset = _charset_size(categories)
    return len(password) * math.log2(charset) if charset > 1 else 0.0


def _sequential_penalty(password: str) -> int:
    """
    Detect simple sequences (like 'abcd', '1234') and repeated chars.
    Returns a small penalty count of detected weak patterns.
    """
    penalty = 0
    pw = password.lower()
    # repeated char runs
    runs = re.findall(r"(.)\1{2,}", pw)  # any char repeated 3+ times
    penalty += len(runs) * 2

    # sequential runs of length 3+ (letters or digits)
    seq_pen = 0
    for i in range(len(pw) - 2):
        a, b, c = pw[i:i+3]
        if ord(b) == ord(a) + 1 and ord(c) == ord(b) + 1:
            seq_pen += 1
        if ord(b) == ord(a) - 1 and ord(c) == ord(b) - 1:
            seq_pen += 1
    penalty += seq_pen
    return penalty


def assess_password(password: str) -> StrengthReport:
    """
    Analyze the password and produce a StrengthReport.

    Score calculation logic (simple, interpretable):
      - Base on entropy bits + presence of categories + length bonuses
      - Subtract penalties for sequences/repeats
      - Map final numeric metric into 0..5 score
    """
    password = password or ""
    length = len(password)
    categories = _char_categories(password)
    unique_count = len(set(password))

    entropy = _estimate_entropy(password, categories)
    penalty = _sequential_penalty(password)

    # category bonus: encourage use of mixed categories
    cat_count = sum(categories.values())

    # raw metric: weighted sum
    metric = entropy + (cat_count * 5) + (unique_count * 1.5) - (penalty * 4)

    # length bonus (encourage >=12)
    if length >= 12:
        metric += 10
    elif length >= 8:
        metric += 3

    # Normalize metric to 0..100 roughly (heuristic)
    metric = max(metric, 0.0)
    norm = min(metric / 20.0, 100.0)  # scale down

    # Map normalized value to score 0..5
    if norm < 5:
        score = 0
    elif norm < 20:
        score = 1
    elif norm < 40:
        score = 2
    elif norm < 60:
        score = 3
    elif norm < 80:
        score = 4
    else:
        score = 5

    # Warnings & Suggestions
    warnings: List[str] = []
    suggestions: List[str] = []

    if length < 8:
        warnings.append("Password is short (<8 characters).")
        suggestions.append("Use a longer passphrase (≥12 characters recommended).")
    elif length < 12:
        suggestions.append("Increase length to 12+ characters for stronger security.")

    if not categories["has_upper"]:
        suggestions.append("Add uppercase letters (A-Z).")
    if not categories["has_lower"]:
        suggestions.append("Add lowercase letters (a-z).")
    if not categories["has_digit"]:
        suggestions.append("Include digits (0-9).")
    if not categories["has_special"]:
        suggestions.append("Include special characters (e.g. !@#$%).")

    if unique_count / max(length, 1) < 0.5:
        warnings.append("Password has many repeated characters.")
        suggestions.append("Increase character variety (avoid repeating same characters).")

    if penalty > 0:
        warnings.append("Password contains repeated runs or simple sequences (e.g., '111', 'abcd').")
        suggestions.append("Avoid sequential patterns and repeated characters.")

    if entropy < 40:
        suggestions.append("Entropy estimate is low; consider a longer passphrase or a password manager.")
    else:
        suggestions.append("Entropy estimate is reasonably strong.")

    return StrengthReport(
        score=score,
        entropy_bits=round(entropy, 2),
        length=length,
        categories=categories,
        unique_chars=unique_count,
        warnings=warnings,
        suggestions=suggestions,
    )


def pretty_report(report: StrengthReport, hide_details: bool = False) -> str:
    """Return a multi-line human-readable report string."""
    lines: List[str] = []
    bars = "▁▂▃▄▅▆▇█"
    # visual bar for score
    if report.score >= 1:
        bar_len = min(report.score, 5)
        lines.append(f"Strength score: {report.score}/5 {'█' * bar_len}")
    else:
        lines.append(f"Strength score: {report.score}/5 (very weak)")

    lines.append(f"Entropy (est.): {report.entropy_bits} bits")
    lines.append(f"Length: {report.length} chars; Unique chars: {report.unique_chars}")
    if not hide_details:
        cat = report.categories
        lines.append("Contains: " + ", ".join(
            [k.replace("has_", "").upper() for k, v in cat.items() if v] or ["(none)"]
        ))

    if report.warnings:
        lines.append("\nWarnings:")
        for w in report.warnings:
            lines.append(f" - {w}")

    lines.append("\nSuggestions:")
    for s in report.suggestions:
        lines.append(f" - {s}")

    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Password strength assessment tool.")
    p.add_argument("--password", "-p", help="Password to assess (use with care; consider using input prompt).")
    p.add_argument("--hide-details", action="store_true",
                   help="Hide category details (useful when demoing publicly).")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    pwd = args.password
    if not pwd:
        # interactive prompt (safer than passing on command line in multi-user systems)
        try:
            pwd = input("Enter password to assess: ")
        except KeyboardInterrupt:
            print("\nAborted.")
            return
    report = assess_password(pwd)
    print(pretty_report(report, hide_details=args.hide_details))


if __name__ == "__main__":
    main()
