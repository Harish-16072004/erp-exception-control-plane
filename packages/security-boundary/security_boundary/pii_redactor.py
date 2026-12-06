"""Checksum-aware Luhn & Verhoeff D5 PII redaction utilities."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

LUHN_PLACEHOLDER = "[REDACTED_LUHN_PII]"
VERHOEFF_PLACEHOLDER = "[REDACTED_VERHOEFF_ID]"

# Dihedral group D5 multiplication table
_VERHOEFF_D: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

# Position permutation table
_VERHOEFF_P: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV: tuple[int, ...] = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

# Match contiguous or space/hyphen-delimited numeric sequences of 12..19 digits bounded by non-digits.
_DIGIT_SEQUENCE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){11,18}\d(?!\d)")


@dataclass(slots=True)
class RedactionResult:
    payload: Any
    redactions_count: int
    luhn_redactions: int
    verhoeff_redactions: int


def is_valid_luhn(digits: str) -> bool:
    """Return True if a 13-19 digit sequence satisfies the Mod-10 Luhn checksum."""
    clean = re.sub(r"[ -]", "", digits)
    if not clean.isdigit() or not (13 <= len(clean) <= 19):
        return False
    if len(set(clean)) == 1 and clean[0] == "0":
        return False

    total = 0
    for idx, ch in enumerate(reversed(clean)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def generate_luhn_number(prefix: str) -> str:
    """Generate a valid Luhn number by appending the check digit to prefix."""
    if not prefix.isdigit():
        raise ValueError("Prefix must contain only digits.")
    total = 0
    for idx, ch in enumerate(reversed(prefix + "0")):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    check_digit = (10 - (total % 10)) % 10
    return f"{prefix}{check_digit}"


def generate_non_luhn_number(prefix: str) -> str:
    """Generate a synthetic ERP document ID that intentionally fails the Luhn checksum."""
    valid = generate_luhn_number(prefix)
    last_digit = (int(valid[-1]) + 1) % 10
    candidate = f"{prefix}{last_digit}"
    assert not is_valid_luhn(candidate)
    return candidate


def is_valid_verhoeff(digits: str) -> bool:
    """Return True if a 12-digit sequence satisfies the dihedral D5 Verhoeff checksum."""
    clean = re.sub(r"[ -]", "", digits)
    if not clean.isdigit() or len(clean) != 12:
        return False
    if len(set(clean)) == 1 and clean[0] == "0":
        return False

    c = 0
    for idx, ch in enumerate(reversed(clean)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def generate_verhoeff_id(prefix_11: str) -> str:
    """Generate a valid 12-digit Verhoeff-checksum identifier from an 11-digit prefix."""
    if not prefix_11.isdigit() or len(prefix_11) != 11:
        raise ValueError("Verhoeff generator requires an 11-digit numeric prefix.")
    c = 0
    for idx, ch in enumerate(reversed(prefix_11)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    check_digit = _VERHOEFF_INV[c]
    return f"{prefix_11}{check_digit}"


def redact_text(text: str) -> tuple[str, int, int, int]:
    """Scrub Luhn (13-19 digits) and Verhoeff (12 digits) PII tokens from unstructured text.

    Returns (sanitized_text, total_redactions, luhn_count, verhoeff_count).
    """
    if not text:
        return text, 0, 0, 0

    luhn_count = 0
    verhoeff_count = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal luhn_count, verhoeff_count
        raw = match.group(0)
        clean = re.sub(r"[ -]", "", raw)

        if len(clean) == 12 and is_valid_verhoeff(clean):
            verhoeff_count += 1
            return VERHOEFF_PLACEHOLDER

        if 13 <= len(clean) <= 19 and is_valid_luhn(clean):
            luhn_count += 1
            return LUHN_PLACEHOLDER

        return raw

    sanitized = _DIGIT_SEQUENCE_RE.sub(_replace, text)
    return sanitized, luhn_count + verhoeff_count, luhn_count, verhoeff_count


def redact_payload(payload: Any) -> RedactionResult:
    """Recursively scrub Luhn and Verhoeff tokens across strings, lists, and dicts."""
    total_luhn = 0
    total_verhoeff = 0

    def _walk(value: Any) -> Any:
        nonlocal total_luhn, total_verhoeff
        if isinstance(value, str):
            sanitized, _, lc, vc = redact_text(value)
            total_luhn += lc
            total_verhoeff += vc
            return sanitized
        if isinstance(value, list):
            return [_walk(item) for item in value]
        if isinstance(value, tuple):
            return [_walk(item) for item in value]
        if isinstance(value, dict):
            return {k: _walk(v) for k, v in value.items()}
        return value

    sanitized_payload = _walk(payload)
    return RedactionResult(
        payload=sanitized_payload,
        redactions_count=total_luhn + total_verhoeff,
        luhn_redactions=total_luhn,
        verhoeff_redactions=total_verhoeff,
    )
