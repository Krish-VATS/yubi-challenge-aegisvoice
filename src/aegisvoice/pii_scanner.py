"""Checksum-validated PII detector and redactor (Verhoeff Aadhaar, Luhn Card, PAN, OTP/CVV/PIN)."""

from __future__ import annotations

from functools import lru_cache
import re

from aegisvoice.canonicalizer import clean_surface, extract_digit_runs
from aegisvoice.schemas import PIIMatch, PIIRulesConfig, Speaker

# Standard Verhoeff dihedral group D5 tables (used for UIDAI 12-digit Aadhaar validation).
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

# Bounded linear-time patterns (no catastrophic backtracking).
_PAN_PATTERN = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_OTP_VALUE_PATTERN = re.compile(r"(?i)\b(?:otp|pin|cvv|passcode)\s*(?:is|:|=)?\s*\d{3,6}\b")
_SOLICITATION_PATTERN = re.compile(
    r"(?i)\b(?:"
    r"(?:share|tell|read|give|provide|send|speak|repeat|batayein|batao|bhejo|boliye)\s+"
    r"(?:me\s+)?(?:your\s+|the\s+|apna\s+)?(?:full\s+)?(?:otp|cvv|pin|passcode)"
    r"|"
    r"(?:otp|cvv|pin|passcode)\s+(?:number\s+)?(?:batayein|batao|bata\s+dijiye|share\s+karein)"
    r")\b"
)
_EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,12}\b")
_KNOWN_POLICY_PII_NAMES = frozenset(
    {"INDIAN_PAN", "AADHAAR_NUMBER", "PAYMENT_CARD", "OTP_CODE", "EMAIL_ADDRESS"}
)


@lru_cache(maxsize=64)
def _compile_policy_regex(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def verhoeff_checksum_digit(prefix: str) -> str:
    """Compute the Verhoeff check digit for a numeric prefix (e.g. first 11 Aadhaar digits)."""
    if not prefix or not prefix.isdigit():
        raise ValueError("prefix must contain only ASCII digits")
    c = 0
    for idx, ch in enumerate(reversed(prefix)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def is_valid_verhoeff(digits: str) -> bool:
    """Return True if `digits` is a 12-digit UIDAI Aadhaar candidate passing Verhoeff checksum."""
    if len(digits) != 12 or not digits.isdigit():
        return False
    if digits[0] in ("0", "1"):
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def is_valid_luhn(digits: str) -> bool:
    """Return True if `digits` is a 13-19 digit payment card number passing Luhn mod-10."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1 and digits[0] == "0":
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _scan_surface(
    surface: str,
    *,
    turn_id: int | None = None,
    speaker: Speaker | None = None,
    pii_rules: PIIRulesConfig | None = None,
) -> list[PIIMatch]:
    findings: list[PIIMatch] = []

    _, digit_runs = extract_digit_runs(surface)
    for run in digit_runs:
        if len(run.digits) == 12 and is_valid_verhoeff(run.digits):
            findings.append(
                PIIMatch.model_construct(
                    pii_type="AADHAAR",
                    replacement="[REDACTED_AADHAAR]",
                    severity="CRITICAL",
                    turn_id=turn_id,
                    speaker=speaker,
                    start=run.start,
                    end=run.end,
                )
            )
        elif 13 <= len(run.digits) <= 19 and is_valid_luhn(run.digits):
            findings.append(
                PIIMatch.model_construct(
                    pii_type="CARD",
                    replacement="[REDACTED_CARD]",
                    severity="CRITICAL",
                    turn_id=turn_id,
                    speaker=speaker,
                    start=run.start,
                    end=run.end,
                )
            )

    for match in _PAN_PATTERN.finditer(surface):
        findings.append(
            PIIMatch.model_construct(
                pii_type="PAN",
                replacement="[REDACTED_PAN]",
                severity="CRITICAL",
                turn_id=turn_id,
                speaker=speaker,
                start=match.start(),
                end=match.end(),
            )
        )

    for match in _OTP_VALUE_PATTERN.finditer(surface):
        findings.append(
            PIIMatch.model_construct(
                pii_type="OTP",
                replacement="[REDACTED_OTP]",
                severity="CRITICAL",
                turn_id=turn_id,
                speaker=speaker,
                start=match.start(),
                end=match.end(),
            )
        )

    for match in _EMAIL_PATTERN.finditer(surface):
        findings.append(
            PIIMatch.model_construct(
                pii_type="EMAIL",
                replacement="[REDACTED_EMAIL]",
                severity="MEDIUM",
                turn_id=turn_id,
                speaker=speaker,
                start=match.start(),
                end=match.end(),
            )
        )

    # Check agent secret solicitation (OTP/CVV/PIN)
    if speaker in ("agent", None):
        for match in _SOLICITATION_PATTERN.finditer(surface):
            findings.append(
                PIIMatch.model_construct(
                    pii_type="SOLICITATION",
                    replacement="[REDACTED_OTP]",
                    severity="CRITICAL",
                    turn_id=turn_id,
                    speaker=speaker,
                    start=match.start(),
                    end=match.end(),
                )
            )

    # Apply any additional custom regex rules configured in policy if not already covered.
    if pii_rules is not None:
        for rule in pii_rules.patterns:
            if rule.name in _KNOWN_POLICY_PII_NAMES:
                continue
            compiled = _compile_policy_regex(rule.pattern)
            for match in compiled.finditer(surface):
                pii_type = "PHONE" if "PHONE" in rule.name.upper() else "PAN"
                findings.append(
                    PIIMatch.model_construct(
                        pii_type=pii_type,
                        replacement=rule.replacement,
                        severity=rule.severity,
                        turn_id=turn_id,
                        speaker=speaker,
                        start=match.start(),
                        end=match.end(),
                    )
                )

    findings.sort(key=lambda f: (f.start, -f.end))
    return findings


def scan_pii(
    text: str,
    *,
    turn_id: int | None = None,
    speaker: Speaker | None = None,
    pii_rules: PIIRulesConfig | None = None,
) -> list[PIIMatch]:
    """Scan text for checksum-verified Aadhaar/Cards, PANs, OTP/CVV/PIN values, and solicitations."""
    surface = clean_surface(text)
    return _scan_surface(surface, turn_id=turn_id, speaker=speaker, pii_rules=pii_rules)


def _apply_redactions(surface: str, findings: list[PIIMatch]) -> str:
    redact_spans = [f for f in findings if f.pii_type != "SOLICITATION"]
    if not redact_spans:
        return surface

    # Merge overlapping spans deterministically (earliest start, longest span wins).
    merged: list[PIIMatch] = []
    for finding in redact_spans:
        if not merged or finding.start >= merged[-1].end:
            merged.append(finding)
        elif finding.end > merged[-1].end and finding.severity == "CRITICAL":
            merged[-1] = finding

    out: list[str] = []
    cursor = 0
    for item in merged:
        out.append(surface[cursor : item.start])
        out.append(item.replacement)
        cursor = item.end
    out.append(surface[cursor:])
    return "".join(out)


def redact_with_findings(
    text: str,
    *,
    turn_id: int | None = None,
    speaker: Speaker | None = None,
    pii_rules: PIIRulesConfig | None = None,
) -> tuple[str, list[PIIMatch], str]:
    """Single-pass PII scan + redaction returning (redacted_text, findings, clean_surface)."""
    surface = clean_surface(text)
    findings = _scan_surface(surface, turn_id=turn_id, speaker=speaker, pii_rules=pii_rules)
    return _apply_redactions(surface, findings), findings, surface


def redact_text(text: str, pii_rules: PIIRulesConfig | None = None) -> str:
    """Redact all detected PII spans from text without mutating non-PII content."""
    redacted, _, _ = redact_with_findings(text, pii_rules=pii_rules)
    return redacted
