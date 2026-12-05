"""Deterministic text canonicalizer: NFKC, zero-width stripping, homoglyphs, and spoken digits."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# Common Cyrillic, Greek, and typographic homoglyphs mapped to ASCII equivalents.
_HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0432": "b",  # в
    "\u0435": "e",  # е
    "\u0451": "e",  # ё
    "\u043d": "h",  # н
    "\u0456": "i",  # і
    "\u0457": "i",  # ї
    "\u0458": "j",  # ј
    "\u043a": "k",  # к
    "\u04cf": "l",  # ӏ
    "\u043c": "m",  # м
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0455": "s",  # ѕ
    "\u0442": "t",  # т
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    # Cyrillic uppercase
    "\u0410": "A",  # А
    "\u0412": "B",  # В
    "\u0415": "E",  # Е
    "\u0401": "E",  # Ё
    "\u041d": "H",  # Н
    "\u0406": "I",  # І
    "\u0408": "J",  # Ј
    "\u041a": "K",  # К
    "\u041c": "M",  # М
    "\u041e": "O",  # О
    "\u0420": "P",  # Р
    "\u0421": "C",  # С
    "\u0405": "S",  # Ѕ
    "\u0422": "T",  # Т
    "\u0423": "Y",  # У
    "\u0425": "X",  # Х
    # Greek lowercase
    "\u03b1": "a",  # α
    "\u03b2": "b",  # β
    "\u03b5": "e",  # ε
    "\u03b9": "i",  # ι
    "\u03ba": "k",  # κ
    "\u03bd": "v",  # ν
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c4": "t",  # τ
    "\u03c5": "u",  # υ
    "\u03c7": "x",  # χ
    # Greek uppercase
    "\u0391": "A",  # Α
    "\u0392": "B",  # Β
    "\u0395": "E",  # Ε
    "\u0396": "Z",  # Ζ
    "\u0397": "H",  # Η
    "\u0399": "I",  # Ι
    "\u039a": "K",  # Κ
    "\u039c": "M",  # Μ
    "\u039d": "N",  # Ν
    "\u039f": "O",  # Ο
    "\u03a1": "P",  # Ρ
    "\u03a4": "T",  # Τ
    "\u03a5": "Y",  # Υ
    "\u03a7": "X",  # Χ
    # Latin / typographic lookalikes
    "\u0131": "i",  # dotless i
    "\u2018": "'",
    "\u2019": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\u2010": "-",
    "\u2011": "-",
    "\u2012": "-",
    "\u2013": "-",
    "\u2014": "-",
    "\u2212": "-",
}
_HOMOGLYPH_TABLE = str.maketrans(_HOMOGLYPH_MAP)

_SPOKEN_DIGITS: dict[str, str] = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}

_MULTIPLIERS: dict[str, int] = {
    "double": 2,
    "triple": 3,
}

# Linear-time tokenizer: disjoint word / digit / whitespace / punctuation classes.
_TOKEN_PATTERN = re.compile(r"[A-Za-z]+|\d+|\s+|[^\sA-Za-z\d]+")
_ALLOWED_DIGIT_RUN_SEPARATORS = frozenset({" ", "\t", "-", ","})


@dataclass(frozen=True, slots=True)
class DigitRun:
    """Contiguous digit stream normalized from numeric or spoken digits with surface offsets."""

    digits: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class CanonicalizedText:
    """Normalized representations of an input utterance."""

    original: str
    surface_clean: str
    canonical: str
    canonical_case_preserved: str
    digit_normalized: str
    digit_runs: tuple[DigitRun, ...]


def clean_surface(text: str) -> str:
    """Apply NFKC, strip Cf/control chars, and map homoglyphs to ASCII."""
    if text.isascii() and text.isprintable():
        return text
    nfkc = unicodedata.normalize("NFKC", text)
    filtered_chars: list[str] = []
    for ch in nfkc:
        cat = unicodedata.category(ch)
        if cat == "Cf":
            continue
        if cat == "Cc" and ch not in ("\t", "\n", "\r"):
            continue
        filtered_chars.append(ch)
    return "".join(filtered_chars).translate(_HOMOGLYPH_TABLE)


def _is_separator_token(tok: str) -> bool:
    return all(ch in _ALLOWED_DIGIT_RUN_SEPARATORS for ch in tok)


def extract_digit_runs(surface_text: str) -> tuple[str, tuple[DigitRun, ...]]:
    """Normalize spoken/separated digits and extract contiguous runs with original spans.

    Runs in strict O(n) single pass over tokenized surface text.
    """
    tokens = [(m.group(0), m.start(), m.end()) for m in _TOKEN_PATTERN.finditer(surface_text)]
    n_tokens = len(tokens)

    normalized_parts: list[str] = []
    runs: list[DigitRun] = []

    active_digits: list[str] = []
    active_start: int | None = None
    active_end: int = 0
    pending_sep: list[str] = []

    def flush_active() -> None:
        nonlocal active_start, active_end
        if active_digits and active_start is not None:
            joined = "".join(active_digits)
            runs.append(DigitRun(digits=joined, start=active_start, end=active_end))
            normalized_parts.append(joined)
            active_digits.clear()
            active_start = None
            active_end = 0
        if pending_sep:
            normalized_parts.extend(pending_sep)
            pending_sep.clear()

    idx = 0
    while idx < n_tokens:
        tok, start, end = tokens[idx]
        low = tok.lower()

        # Case 1: multiplier ("double four", "triple 0")
        if low in _MULTIPLIERS and idx + 2 < n_tokens and tokens[idx + 1][0].isspace():
            next_tok, _, next_end = tokens[idx + 2]
            next_low = next_tok.lower()
            target_digit: str | None = None
            if next_low in _SPOKEN_DIGITS:
                target_digit = _SPOKEN_DIGITS[next_low]
            elif len(next_tok) == 1 and next_tok.isdigit():
                target_digit = next_tok

            if target_digit is not None:
                expanded = target_digit * _MULTIPLIERS[low]
                if active_start is None:
                    active_start = start
                pending_sep.clear()
                active_digits.append(expanded)
                active_end = next_end
                idx += 3
                continue

        # Case 2: raw digits
        if tok.isdigit():
            if active_start is None:
                active_start = start
            pending_sep.clear()
            active_digits.append(tok)
            active_end = end
            idx += 1
            continue

        # Case 3: spoken single digit
        if low in _SPOKEN_DIGITS:
            if active_start is None:
                active_start = start
            pending_sep.clear()
            active_digits.append(_SPOKEN_DIGITS[low])
            active_end = end
            idx += 1
            continue

        # Case 4: separator while inside an active digit run
        if active_start is not None and _is_separator_token(tok):
            pending_sep.append(tok)
            idx += 1
            continue

        # Case 5: non-digit token
        flush_active()
        normalized_parts.append(tok)
        idx += 1

    flush_active()
    return "".join(normalized_parts), tuple(runs)


def canonicalize_text(text: str) -> CanonicalizedText:
    """Produce canonicalized representations of text for deterministic Tier 1 scanning."""
    surface = clean_surface(text)
    collapsed = " ".join(surface.split())
    digit_normalized, digit_runs = extract_digit_runs(surface)
    return CanonicalizedText(
        original=text,
        surface_clean=surface,
        canonical=collapsed.lower(),
        canonical_case_preserved=collapsed,
        digit_normalized=" ".join(digit_normalized.split()).lower(),
        digit_runs=digit_runs,
    )


def canonicalize_from_surface(original: str, surface: str) -> CanonicalizedText:
    """Fast-path canonicalizer when clean_surface was already computed by PII scanner."""
    collapsed = " ".join(surface.split())
    return CanonicalizedText(
        original=original,
        surface_clean=surface,
        canonical=collapsed.lower(),
        canonical_case_preserved=collapsed,
        digit_normalized="",
        digit_runs=(),
    )
