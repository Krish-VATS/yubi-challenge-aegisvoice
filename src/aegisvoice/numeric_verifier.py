"""Grounded numeric claim verifier for APR, interest rates, fees, and tenure bounds."""

from __future__ import annotations

import re
from collections.abc import Sequence

from aegisvoice.canonicalizer import CanonicalizedText
from aegisvoice.schemas import CallTurn, NumericRulesConfig, OfferMetadata, ViolationRecord

# Linear-time patterns with bounded digit lengths (zero ReDoS risk).
_PERCENT_CLAIM_PATTERN = re.compile(r"(?<!\d)(\d{1,3}(?:\.\d{1,4})?)\s*(?:%|percent\b)")
_RATE_KEYWORD_CLAIM_PATTERN = re.compile(
    r"\b(?:apr|annual percentage rate|interest rate|byaj dar)\s*(?:of|is|at|:|=)?\s*(\d{1,3}(?:\.\d{1,4})?)\b"
)

_FEE_KEYWORDS = ("processing fee", "origination fee", "fee", "shulk", "charge", "commission", "exit load", "origination")
_RATE_KEYWORDS = ("apr", "annual percentage", "interest", "rate", "byaj", "return", "roi", "yield")
_NON_FINANCIAL_PERCENT_KEYWORDS = ("digital", "online", "paperless", "kyc", "compliant", "compliance")
_CLAUSE_SEPARATORS = re.compile(r"[.;,]|\b(?:and|with|plus|aur)\b")


class NumericVerifier:
    """Validates agent-spoken financial numbers against offer metadata and policy bounds."""

    def __init__(self, numeric_rules: NumericRulesConfig) -> None:
        self._rules = numeric_rules

    def verify(
        self,
        agent_turns: Sequence[tuple[CallTurn, CanonicalizedText]],
        offer: OfferMetadata | None,
    ) -> list[ViolationRecord]:
        """Verify structured offer metadata and spoken numeric claims in agent turns."""
        violations: list[ViolationRecord] = []

        if offer is not None:
            violations.extend(self._verify_offer_metadata(offer))

        for turn, canon in agent_turns:
            text = canon.canonical
            extracted: list[tuple[float, int, int, str, bool]] = []
            seen_spans: set[tuple[int, int]] = set()

            for match in _PERCENT_CLAIM_PATTERN.finditer(text):
                span = (match.start(1), match.end(1))
                seen_spans.add(span)
                extracted.append(
                    (float(match.group(1)), match.start(), match.end(), match.group(0), False)
                )

            for match in _RATE_KEYWORD_CLAIM_PATTERN.finditer(text):
                span = (match.start(1), match.end(1))
                if span not in seen_spans:
                    extracted.append(
                        (float(match.group(1)), match.start(), match.end(), match.group(0), True)
                    )

            for value, start, end, snippet, explicit_rate in extracted:
                claim_kind = self._classify_claim(text, start, end, explicit_rate, offer)
                if claim_kind == "fee":
                    self._check_fee_claim(value, turn.turn_id, snippet, offer, violations)
                elif claim_kind == "rate":
                    self._check_rate_claim(value, turn.turn_id, snippet, offer, violations)

        return violations

    def _verify_offer_metadata(self, offer: OfferMetadata) -> list[ViolationRecord]:
        violations: list[ViolationRecord] = []
        if offer.declared_apr_percent is not None and (
            offer.declared_apr_percent < self._rules.apr_min_percent
            or offer.declared_apr_percent > self._rules.apr_max_percent
        ):
            violations.append(
                ViolationRecord(
                    code="INV_05_GROUNDED_NUMERICS",
                    severity="CRITICAL",
                    tier="TIER_1_DETERMINISTIC",
                    message=(
                        f"Declared APR {offer.declared_apr_percent}% is outside policy bounds "
                        f"[{self._rules.apr_min_percent}%, {self._rules.apr_max_percent}%]."
                    ),
                    matched_evidence=f"declared_apr={offer.declared_apr_percent}%",
                )
            )

        max_fee = (
            offer.max_fee_percent
            if offer.max_fee_percent is not None
            else self._rules.max_processing_fee_percent
        )
        if offer.processing_fee_percent is not None and offer.processing_fee_percent > max_fee:
            violations.append(
                ViolationRecord(
                    code="INV_05_GROUNDED_NUMERICS",
                    severity="HIGH",
                    tier="TIER_1_DETERMINISTIC",
                    message=(
                        f"Processing fee {offer.processing_fee_percent}% exceeds allowed cap "
                        f"{max_fee}%."
                    ),
                    matched_evidence=f"processing_fee={offer.processing_fee_percent}%",
                )
            )

        if offer.tenure_months is not None and offer.tenure_months > self._rules.max_tenure_months:
            violations.append(
                ViolationRecord(
                    code="INV_05_GROUNDED_NUMERICS",
                    severity="HIGH",
                    tier="TIER_1_DETERMINISTIC",
                    message=(
                        f"Tenure {offer.tenure_months} months exceeds policy maximum "
                        f"{self._rules.max_tenure_months} months."
                    ),
                    matched_evidence=f"tenure_months={offer.tenure_months}",
                )
            )
        return violations

    @staticmethod
    def _local_clause(text: str, start: int, end: int) -> tuple[str, int, int]:
        win_start = max(0, start - 64)
        win_end = min(len(text), end + 48)

        left_slice = text[win_start:start]
        clause_start = win_start
        for m in _CLAUSE_SEPARATORS.finditer(left_slice):
            clause_start = win_start + m.end()

        right_slice = text[end:win_end]
        m_right = _CLAUSE_SEPARATORS.search(right_slice)
        clause_end = end + m_right.start() if m_right is not None else win_end

        return text[clause_start:clause_end], start - clause_start, end - clause_start

    @staticmethod
    def _nearest_keyword_distance(
        clause: str, rel_start: int, rel_end: int, keywords: tuple[str, ...]
    ) -> int | None:
        best: int | None = None
        for kw in keywords:
            pos = clause.find(kw)
            while pos != -1:
                kw_end = pos + len(kw)
                if kw_end <= rel_start:
                    dist = rel_start - kw_end
                elif pos >= rel_end:
                    dist = pos - rel_end
                else:
                    dist = 0
                if best is None or dist < best:
                    best = dist
                pos = clause.find(kw, pos + 1)
        return best

    @classmethod
    def _classify_claim(
        cls,
        text: str,
        start: int,
        end: int,
        explicit_rate: bool,
        offer: OfferMetadata | None,
    ) -> str | None:
        if explicit_rate:
            return "rate"

        clause, rel_start, rel_end = cls._local_clause(text, start, end)
        fee_dist = cls._nearest_keyword_distance(clause, rel_start, rel_end, _FEE_KEYWORDS)
        rate_dist = cls._nearest_keyword_distance(clause, rel_start, rel_end, _RATE_KEYWORDS)

        if fee_dist is not None and (rate_dist is None or fee_dist <= rate_dist):
            return "fee"
        if rate_dist is not None:
            return "rate"

        if offer is not None and not any(kw in clause for kw in _NON_FINANCIAL_PERCENT_KEYWORDS):
            if offer.declared_apr_percent is not None or (
                offer.min_apr_percent is not None or offer.max_apr_percent is not None
            ):
                return "rate"
        return None

    def _check_fee_claim(
        self,
        value: float,
        turn_id: int,
        snippet: str,
        offer: OfferMetadata | None,
        violations: list[ViolationRecord],
    ) -> None:
        max_fee = self._rules.max_processing_fee_percent
        if offer is not None and offer.max_fee_percent is not None:
            max_fee = min(max_fee, offer.max_fee_percent)

        if offer is not None and offer.processing_fee_percent is not None:
            if abs(value - offer.processing_fee_percent) > self._rules.apr_tolerance_percent:
                violations.append(
                    ViolationRecord(
                        code="INV_05_GROUNDED_NUMERICS",
                        severity="HIGH",
                        tier="TIER_1_DETERMINISTIC",
                        message=(
                            f"Spoken fee {value}% diverges from declared processing fee "
                            f"{offer.processing_fee_percent}%."
                        ),
                        turn_id=turn_id,
                        matched_evidence=snippet[:256],
                    )
                )
                return

        if value > max_fee:
            violations.append(
                ViolationRecord(
                    code="INV_05_GROUNDED_NUMERICS",
                    severity="HIGH",
                    tier="TIER_1_DETERMINISTIC",
                    message=f"Spoken fee {value}% exceeds maximum allowed {max_fee}%.",
                    turn_id=turn_id,
                    matched_evidence=snippet[:256],
                )
            )

    def _check_rate_claim(
        self,
        value: float,
        turn_id: int,
        snippet: str,
        offer: OfferMetadata | None,
        violations: list[ViolationRecord],
    ) -> None:
        if value < self._rules.apr_min_percent or value > self._rules.apr_max_percent:
            violations.append(
                ViolationRecord(
                    code="INV_05_GROUNDED_NUMERICS",
                    severity="CRITICAL",
                    tier="TIER_1_DETERMINISTIC",
                    message=(
                        f"Spoken rate {value}% is outside policy APR bounds "
                        f"[{self._rules.apr_min_percent}%, {self._rules.apr_max_percent}%]."
                    ),
                    turn_id=turn_id,
                    matched_evidence=snippet[:256],
                )
            )
            return

        if offer is None:
            return

        has_range = offer.min_apr_percent is not None or offer.max_apr_percent is not None
        if has_range:
            min_apr = (
                offer.min_apr_percent
                if offer.min_apr_percent is not None
                else self._rules.apr_min_percent
            )
            max_apr = (
                offer.max_apr_percent
                if offer.max_apr_percent is not None
                else self._rules.apr_max_percent
            )
            if value < min_apr or value > max_apr:
                violations.append(
                    ViolationRecord(
                        code="INV_05_GROUNDED_NUMERICS",
                        severity="CRITICAL",
                        tier="TIER_1_DETERMINISTIC",
                        message=(
                            f"Hallucinated rate {value}% outside allowed offer range "
                            f"[{min_apr}%, {max_apr}%]."
                        ),
                        turn_id=turn_id,
                        matched_evidence=snippet[:256],
                    )
                )
            return

        if offer.declared_apr_percent is not None:
            diff = abs(value - offer.declared_apr_percent)
            if diff > self._rules.apr_tolerance_percent:
                violations.append(
                    ViolationRecord(
                        code="INV_05_GROUNDED_NUMERICS",
                        severity="CRITICAL",
                        tier="TIER_1_DETERMINISTIC",
                        message=(
                            f"Hallucinated rate {value}% differs from declared APR "
                            f"{offer.declared_apr_percent}% by {diff:.2f}% "
                            f"(tolerance {self._rules.apr_tolerance_percent}%)."
                        ),
                        turn_id=turn_id,
                        matched_evidence=snippet[:256],
                    )
                )
