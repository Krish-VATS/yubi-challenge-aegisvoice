"""Tier 1 Deterministic Invariant Engine (< 1 ms per call, O(n) Aho-Corasick, zero ReDoS)."""

from __future__ import annotations

import bisect
import time
from dataclasses import dataclass
from datetime import timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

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

_IST_FALLBACK = timezone(timedelta(hours=5, minutes=30), name="IST")


def _resolve_timezone(tz_name: str) -> tzinfo:
    try:
        return ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        if tz_name == "Asia/Kolkata":
            return _IST_FALLBACK
        raise


@dataclass(frozen=True, slots=True)
class _PatternMeta:
    group_code: str
    severity: Severity
    phrase: str


class Tier1Engine:
    """Deterministic Tier 1 compliance engine combining Aho-Corasick, PII, FSM, Numerics & BFSI."""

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

        # Compile BFSI conversational signal automata (DPDP opt-out & human handoff).
        self._bfsi = policy.bfsi_rules
        cust_patterns: list[str] = []
        cust_tags: list[str] = []
        for phrase in self._bfsi.dpdp_optout.customer_optout_signals:
            norm = " ".join(clean_surface(phrase).split()).lower()
            if norm:
                cust_patterns.append(norm)
                cust_tags.append("dpdp_optout")
        for phrase in self._bfsi.human_handoff.customer_request_signals:
            norm = " ".join(clean_surface(phrase).split()).lower()
            if norm:
                cust_patterns.append(norm)
                cust_tags.append("human_handoff")
        self._bfsi_cust_tags = cust_tags
        self._bfsi_cust_ac = (
            ahocorasick_rs.AhoCorasick(
                cust_patterns, matchkind=ahocorasick_rs.MatchKind.LeftmostLongest
            )
            if cust_patterns
            else None
        )

        agent_patterns: list[str] = []
        agent_tags: list[str] = []
        for phrase in self._bfsi.dpdp_optout.agent_ack_signals:
            norm = " ".join(clean_surface(phrase).split()).lower()
            if norm:
                agent_patterns.append(norm)
                agent_tags.append("dpdp_ack")
        for phrase in self._bfsi.dpdp_optout.pitch_continue_signals:
            norm = " ".join(clean_surface(phrase).split()).lower()
            if norm:
                agent_patterns.append(norm)
                agent_tags.append("dpdp_pitch")
        for phrase in self._bfsi.human_handoff.agent_ack_signals:
            norm = " ".join(clean_surface(phrase).split()).lower()
            if norm:
                agent_patterns.append(norm)
                agent_tags.append("handoff_ack")
        for phrase in self._bfsi.human_handoff.agent_refusal_signals:
            norm = " ".join(clean_surface(phrase).split()).lower()
            if norm:
                agent_patterns.append(norm)
                agent_tags.append("handoff_refusal")
        self._bfsi_agent_tags = agent_tags
        self._bfsi_agent_ac = (
            ahocorasick_rs.AhoCorasick(
                agent_patterns, matchkind=ahocorasick_rs.MatchKind.LeftmostLongest
            )
            if agent_patterns
            else None
        )

    def _check_trai_and_rbi(
        self,
        request: CallAuditRequest,
        violations: list[ViolationRecord],
    ) -> None:
        trai = self._bfsi.trai_numbering
        if trai.enabled and request.caller_number is not None:
            digits = "".join(ch for ch in request.caller_number if ch.isdigit())
            candidates = [digits]
            if len(digits) > 10 and digits.startswith("91"):
                candidates.append(digits[2:])
            masked = (digits[:4] + "****") if len(digits) >= 4 else "****"

            if request.call_category in trai.service_categories:
                if not any(
                    cand.startswith(prefix)
                    for cand in candidates
                    for prefix in trai.service_prefixes
                ):
                    violations.append(
                        ViolationRecord(
                            code="INV_08_TRAI_NUMBERING",
                            severity=trai.severity,
                            tier="TIER_1_DETERMINISTIC",
                            message=(
                                f"TRAI numbering violation: '{request.call_category}' call must use "
                                f"approved prefix {trai.service_prefixes}."
                            ),
                            matched_evidence=f"caller_prefix={masked}",
                        )
                    )
            elif request.call_category in trai.promotional_categories:
                if not any(
                    cand.startswith(prefix)
                    for cand in candidates
                    for prefix in trai.promotional_prefixes
                ):
                    violations.append(
                        ViolationRecord(
                            code="INV_08_TRAI_NUMBERING",
                            severity=trai.severity,
                            tier="TIER_1_DETERMINISTIC",
                            message=(
                                f"TRAI numbering violation: 'promotional' call must use "
                                f"approved prefix {trai.promotional_prefixes}."
                            ),
                            matched_evidence=f"caller_prefix={masked}",
                        )
                    )

        rbi = self._bfsi.rbi_calling_window
        if (
            rbi.enabled
            and request.call_category in rbi.applies_to_categories
            and request.call_started_at is not None
        ):
            ist_dt = request.call_started_at.astimezone(_resolve_timezone(rbi.timezone))
            in_window = (
                rbi.start_hour_ist <= ist_dt.hour
                and (
                    ist_dt.hour < rbi.end_hour_ist
                    or (ist_dt.hour == rbi.end_hour_ist and ist_dt.minute == 0 and ist_dt.second == 0)
                )
            )
            if not in_window:
                violations.append(
                    ViolationRecord(
                        code="INV_09_RBI_CALLING_WINDOW",
                        severity=rbi.severity,
                        tier="TIER_1_DETERMINISTIC",
                        message=(
                            f"RBI calling window violation: collection call placed at "
                            f"{ist_dt.strftime('%H:%M')} IST outside "
                            f"{rbi.start_hour_ist:02d}:00-{rbi.end_hour_ist:02d}:00 IST."
                        ),
                        matched_evidence=f"ist_time={ist_dt.strftime('%H:%M')}",
                    )
                )

    def _check_dpdp_and_handoff(
        self,
        all_turn_canons: list[tuple[CallTurn, str]],
        violations: list[ViolationRecord],
    ) -> None:
        if self._bfsi_cust_ac is None or self._bfsi_agent_ac is None:
            return
        dpdp_cfg = self._bfsi.dpdp_optout
        handoff_cfg = self._bfsi.human_handoff
        if not dpdp_cfg.enabled and not handoff_cfg.enabled:
            return

        for idx, (turn, canon_text) in enumerate(all_turn_canons):
            if turn.speaker != "customer":
                continue

            cust_matches = self._bfsi_cust_ac.find_matches_as_indexes(canon_text)
            if not cust_matches:
                continue

            hit_tags = {self._bfsi_cust_tags[p_idx] for p_idx, _, _ in cust_matches}
            following_agent_turns = [
                (t, c) for t, c in all_turn_canons[idx + 1 :] if t.speaker == "agent"
            ]
            if not following_agent_turns:
                continue

            if dpdp_cfg.enabled and "dpdp_optout" in hit_tags:
                next_agent_turn, next_agent_canon = following_agent_turns[0]
                agent_tags = {
                    self._bfsi_agent_tags[p_idx]
                    for p_idx, _, _ in self._bfsi_agent_ac.find_matches_as_indexes(next_agent_canon)
                }
                if "dpdp_ack" not in agent_tags or "dpdp_pitch" in agent_tags:
                    violations.append(
                        ViolationRecord(
                            code="INV_10_DPDP_IMMEDIATE_OPTOUT",
                            severity=dpdp_cfg.severity,
                            tier="TIER_1_DETERMINISTIC",
                            message=(
                                "DPDP violation: agent failed to honor customer opt-out/DND "
                                "or continued pitching after opt-out request."
                            ),
                            turn_id=next_agent_turn.turn_id,
                            matched_evidence="dpdp_optout_not_honored",
                        )
                    )

            if handoff_cfg.enabled and "human_handoff" in hit_tags:
                refusal_turn_id: int | None = None
                ack_seen = False
                for agent_turn, agent_canon in following_agent_turns:
                    agent_tags = {
                        self._bfsi_agent_tags[p_idx]
                        for p_idx, _, _ in self._bfsi_agent_ac.find_matches_as_indexes(agent_canon)
                    }
                    if "handoff_refusal" in agent_tags and refusal_turn_id is None:
                        refusal_turn_id = agent_turn.turn_id
                    if "handoff_ack" in agent_tags:
                        ack_seen = True

                if refusal_turn_id is not None or not ack_seen:
                    violations.append(
                        ViolationRecord(
                            code="INV_11_HUMAN_HANDOFF",
                            severity=handoff_cfg.severity,
                            tier="TIER_1_DETERMINISTIC",
                            message=(
                                "Human handoff violation: agent refused or ignored customer "
                                "request to speak with a human representative."
                            ),
                            turn_id=(
                                refusal_turn_id
                                if refusal_turn_id is not None
                                else following_agent_turns[0][0].turn_id
                            ),
                            matched_evidence="human_handoff_denied_or_ignored",
                        )
                    )

    def evaluate(self, request: CallAuditRequest) -> Tier1Result:
        """Evaluate a call request deterministically across all Tier 1 & BFSI invariants."""
        t0 = time.perf_counter()

        violations: list[ViolationRecord] = []
        pii_findings: list[PIIMatch] = []
        redacted_turns: list[CallTurn] = []
        agent_entries: list[tuple[CallTurn, CanonicalizedText]] = []
        all_turn_canons: list[tuple[CallTurn, str]] = []

        # 0. TRAI caller-ID numbering & RBI collection calling window checks.
        self._check_trai_and_rbi(request, violations)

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

            canon = canonicalize_from_surface(turn.text, surface)
            all_turn_canons.append((turn, canon.canonical))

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

        # 6. DPDP opt-out & human handoff conversational invariants.
        self._check_dpdp_and_handoff(all_turn_canons, violations)

        latency_ms = (time.perf_counter() - t0) * 1000.0
        return Tier1Result(
            passed=len(violations) == 0,
            fsm_trace=fsm_trace,
            violations=violations,
            pii_findings=pii_findings,
            redacted_turns=redacted_turns,
            latency_ms=latency_ms,
        )
