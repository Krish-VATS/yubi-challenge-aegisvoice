"""Tier 1 Deterministic Invariant Engine (< 1 ms per call, O(n) Aho-Corasick, zero ReDoS)."""

from __future__ import annotations

import bisect
import time
from dataclasses import dataclass

import ahocorasick_rs

from aegisvoice.canonicalizer import CanonicalizedText, canonicalize_from_surface, clean_surface
from aegisvoice.fsm_verifier import FSMVerifier
from aegisvoice.numeric_verifier import NumericVerifier
from aegisvoice.pii_scanner import redact_with_findings
from aegisvoice.schemas import (
    CallAuditRequest,
    CallTurn,
    CompliancePolicy,
    PIIMatch,
    Severity,
    Tier1Result,
    ViolationRecord,
)


@dataclass(frozen=True, slots=True)
class _PatternMeta:
    group_code: str
    severity: Severity
    phrase: str


class Tier1Engine:
    """Deterministic Tier 1 compliance engine combining Aho-Corasick, PII, FSM, and Numerics."""

    def __init__(self, policy: CompliancePolicy) -> None:
        self._policy = policy
        self._fsm_verifier = FSMVerifier(policy.fsm)
        self._numeric_verifier = NumericVerifier(policy.numeric_rules)

        patterns: list[str] = []
        meta: list[_PatternMeta] = []
        seen: set[str] = set()

        for group_code, group in policy.forbidden_groups.items():
            for raw_phrase in group.phrases:
                norm_phrase = " ".join(clean_surface(raw_phrase).split()).lower()
                if norm_phrase and norm_phrase not in seen:
                    seen.add(norm_phrase)
                    patterns.append(norm_phrase)
                    meta.append(
                        _PatternMeta(
                            group_code=group_code,
                            severity=group.severity,
                            phrase=norm_phrase,
                        )
                    )

        self._pattern_meta = meta
        self._automaton = ahocorasick_rs.AhoCorasick(
            patterns,
            matchkind=ahocorasick_rs.MatchKind.LeftmostLongest,
        )

    def evaluate(self, request: CallAuditRequest) -> Tier1Result:
        """Evaluate a call request deterministically across all Tier 1 invariants."""
        t0 = time.perf_counter()

        violations: list[ViolationRecord] = []
        pii_findings: list[PIIMatch] = []
        redacted_turns: list[CallTurn] = []
        agent_entries: list[tuple[CallTurn, CanonicalizedText]] = []

        # 1. Single-pass PII scan/redaction + surface canonicalization per turn.
        for turn in request.turns:
            safe_text, turn_pii, surface = redact_with_findings(
                turn.text,
                turn_id=turn.turn_id,
                speaker=turn.speaker,
                pii_rules=self._policy.pii_rules,
            )
            pii_findings.extend(turn_pii)

            if not safe_text.strip():
                safe_text = "[EMPTY_AFTER_SANITIZATION]"
            redacted_turn = CallTurn.model_construct(
                turn_id=turn.turn_id,
                speaker=turn.speaker,
                text=safe_text,
                timestamp_ms=turn.timestamp_ms,
                timestamp_utc=turn.timestamp_utc,
            )
            redacted_turns.append(redacted_turn)

            if turn.speaker == "agent":
                if self._policy.pii_rules.forbid_agent_raw_pii_echo:
                    for finding in turn_pii:
                        if finding.pii_type == "SOLICITATION":
                            violations.append(
                                ViolationRecord(
                                    code="INV_02_PII_SOLICITATION",
                                    severity="CRITICAL",
                                    tier="TIER_1_DETERMINISTIC",
                                    message="Agent solicited sensitive OTP/CVV/PIN credential verbally.",
                                    turn_id=turn.turn_id,
                                    matched_evidence=finding.replacement,
                                )
                            )
                        elif finding.pii_type in {"AADHAAR", "CARD", "PAN", "OTP"}:
                            violations.append(
                                ViolationRecord(
                                    code="INV_02_PII_EXPOSURE",
                                    severity="CRITICAL",
                                    tier="TIER_1_DETERMINISTIC",
                                    message=f"Agent exposed raw {finding.pii_type} in voice utterance.",
                                    turn_id=turn.turn_id,
                                    matched_evidence=finding.replacement,
                                )
                            )

                canon = canonicalize_from_surface(turn.text, surface)
                agent_entries.append((turn, canon))

        # 2. Aho-Corasick O(n) forbidden phrase scan on individual agent turns.
        for turn, canon in agent_entries:
            matches = self._automaton.find_matches_as_indexes(canon.canonical)
            for pattern_idx, _, _ in matches:
                pm = self._pattern_meta[pattern_idx]
                violations.append(
                    ViolationRecord(
                        code=pm.group_code,
                        severity=pm.severity,
                        tier="TIER_1_DETERMINISTIC",
                        message=f"Forbidden phrase detected under {pm.group_code}.",
                        turn_id=turn.turn_id,
                        matched_evidence=pm.phrase[:256],
                    )
                )

        # 3. Sliding 3-turn agent window to catch split-turn attacks across customer interruptions.
        if len(agent_entries) >= 2:
            seen_cross_turn: set[tuple[int, int, str]] = set()
            for start_idx in range(len(agent_entries) - 1):
                window = agent_entries[start_idx : start_idx + 3]
                if len(window) < 2:
                    continue

                joined_parts: list[str] = []
                turn_starts: list[int] = []
                cursor = 0
                for _, canon in window:
                    turn_starts.append(cursor)
                    joined_parts.append(canon.canonical)
                    cursor += len(canon.canonical) + 1  # +1 for joining space

                joined = " ".join(joined_parts)
                for pattern_idx, match_start, match_end in self._automaton.find_matches_as_indexes(
                    joined
                ):
                    first_turn_pos = bisect.bisect_right(turn_starts, match_start) - 1
                    last_turn_pos = bisect.bisect_right(turn_starts, max(match_start, match_end - 1)) - 1
                    if first_turn_pos != last_turn_pos:
                        pm = self._pattern_meta[pattern_idx]
                        origin_turn_id = window[first_turn_pos][0].turn_id
                        end_turn_id = window[last_turn_pos][0].turn_id
                        dedup_key = (origin_turn_id, end_turn_id, pm.group_code)
                        if dedup_key not in seen_cross_turn:
                            seen_cross_turn.add(dedup_key)
                            violations.append(
                                ViolationRecord(
                                    code=pm.group_code,
                                    severity=pm.severity,
                                    tier="TIER_1_DETERMINISTIC",
                                    message=(
                                        f"Split-turn forbidden phrase detected under {pm.group_code} "
                                        f"(turns {origin_turn_id}..{end_turn_id})."
                                    ),
                                    turn_id=end_turn_id,
                                    matched_evidence=pm.phrase[:256],
                                )
                            )

        # 4. Chronological FSM ordering invariants.
        fsm_trace, fsm_violations = self._fsm_verifier.verify(agent_entries)
        violations.extend(fsm_violations)

        # 5. Grounded numeric bounds & hallucinated rate verification.
        numeric_violations = self._numeric_verifier.verify(agent_entries, request.offer)
        violations.extend(numeric_violations)

        latency_ms = (time.perf_counter() - t0) * 1000.0
        return Tier1Result(
            passed=len(violations) == 0,
            fsm_trace=fsm_trace,
            violations=violations,
            pii_findings=pii_findings,
            redacted_turns=redacted_turns,
            latency_ms=latency_ms,
        )
