"""Temporal Finite State Machine (FSM) verifier for mandatory voice-call call-flow invariants."""

from __future__ import annotations

from collections.abc import Sequence

import ahocorasick_rs

from aegisvoice.canonicalizer import CanonicalizedText, clean_surface
from aegisvoice.schemas import (
    CallTurn,
    FSMPolicyConfig,
    FSMTrace,
    FSMTransition,
    ViolationRecord,
)


class FSMVerifier:
    """Chronological FSM state tracker using compiled O(n) Aho-Corasick signal matching."""

    def __init__(self, fsm_config: FSMPolicyConfig) -> None:
        self._config = fsm_config
        self._pattern_meta: list[tuple[str, str]] = []
        patterns: list[str] = []
        seen_patterns: set[str] = set()

        for state in fsm_config.states:
            for raw_signal in fsm_config.state_signals[state]:
                normalized = " ".join(clean_surface(raw_signal).split()).lower()
                if normalized and normalized not in seen_patterns:
                    seen_patterns.add(normalized)
                    patterns.append(normalized)
                    self._pattern_meta.append((state, raw_signal))

        self._automaton = ahocorasick_rs.AhoCorasick(
            patterns,
            matchkind=ahocorasick_rs.MatchKind.LeftmostLongest,
        )

    def verify(
        self,
        agent_turns: Sequence[tuple[CallTurn, CanonicalizedText]],
    ) -> tuple[FSMTrace, list[ViolationRecord]]:
        """Verify chronological FSM state ordering across agent turns."""
        first_seen: dict[str, tuple[int, int, int, str]] = {}
        transitions: list[FSMTransition] = []

        for turn, canon in agent_turns:
            text = canon.canonical
            matches = self._automaton.find_matches_as_indexes(text)
            for pattern_idx, start, end in matches:
                state, _ = self._pattern_meta[pattern_idx]
                matched_text = text[start:end]
                candidate = (turn.turn_id, start, turn.timestamp_ms, matched_text)
                prev = first_seen.get(state)
                if prev is None or (candidate[0], candidate[1]) < (prev[0], prev[1]):
                    first_seen[state] = candidate

        for state, (turn_id, char_offset, timestamp_ms, matched_signal) in sorted(
            first_seen.items(), key=lambda kv: (kv[1][0], kv[1][1])
        ):
            transitions.append(
                FSMTransition(
                    state=state,
                    turn_id=turn_id,
                    timestamp_ms=timestamp_ms,
                    char_offset=char_offset,
                    matched_signal=matched_signal,
                )
            )

        ordered_states_observed = [t.state for t in transitions]
        first_seen_turn_id: dict[str, int | None] = {
            state: first_seen[state][0] if state in first_seen else None
            for state in self._config.states
        }

        violations: list[ViolationRecord] = []
        for rule in self._config.ordering_rules:
            pos_before = first_seen.get(rule.before)
            pos_after = first_seen.get(rule.after)
            if pos_after is None:
                continue

            if pos_before is None:
                violations.append(
                    ViolationRecord(
                        code=rule.id,
                        severity=rule.severity,
                        tier="TIER_1_DETERMINISTIC",
                        message=(
                            f"FSM invariant broken: '{rule.after}' occurred at turn {pos_after[0]} "
                            f"without prior '{rule.before}'."
                        ),
                        turn_id=pos_after[0],
                        matched_evidence=pos_after[3],
                    )
                )
                continue

            before_key = (pos_before[0], pos_before[1])
            after_key = (pos_after[0], pos_after[1])
            out_of_order = before_key >= after_key if rule.strict else before_key > after_key
            if out_of_order:
                violations.append(
                    ViolationRecord(
                        code=rule.id,
                        severity=rule.severity,
                        tier="TIER_1_DETERMINISTIC",
                        message=(
                            f"FSM ordering broken: '{rule.before}' (turn {pos_before[0]}) "
                            f"did not precede '{rule.after}' (turn {pos_after[0]})."
                        ),
                        turn_id=pos_after[0],
                        matched_evidence=f"{pos_before[3]} -> {pos_after[3]}"[:256],
                    )
                )

        trace = FSMTrace(
            ordered_states_observed=ordered_states_observed,
            first_seen_turn_id=first_seen_turn_id,
            transitions=transitions,
            is_valid=len(violations) == 0,
        )
        return trace, violations
