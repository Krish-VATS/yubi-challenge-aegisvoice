"""Milestone 1 smoke tests: policy loading, schema bounds, and fail-closed config."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from aegisvoice.config import Settings
from aegisvoice.policy_loader import PolicyLoadError, load_policy
from aegisvoice.schemas import MAX_PAYLOAD_CHARS, CallAuditRequest, CallTurn, OfferMetadata


def _valid_turns() -> list[CallTurn]:
    return [
        CallTurn(
            turn_id=0,
            speaker="agent",
            text="Hello, this call is recorded for quality and compliance.",
            timestamp_ms=0,
            timestamp_utc=datetime(2026, 12, 5, 8, 0, 0, tzinfo=timezone.utc),
        ),
        CallTurn(
            turn_id=1,
            speaker="customer",
            text="Okay, please share the wealth plan details.",
            timestamp_ms=1200,
            timestamp_utc=datetime(2026, 12, 5, 8, 0, 1, tzinfo=timezone.utc),
        ),
    ]


def test_policy_loads_and_matches_sha256() -> None:
    policy_path = Path("policies/wealth_voice_v1.yaml")
    loaded = load_policy(policy_path)

    expected_sha256 = hashlib.sha256(policy_path.read_bytes()).hexdigest()
    assert loaded.sha256 == expected_sha256
    assert loaded.policy.policy_id == "wealth_voice_v1"
    assert loaded.policy.fsm.states == ["disclosure", "authentication", "offer_terms", "consent"]
    assert {
        "INV_03_NO_GUARANTEED_RETURNS",
        "INV_04_NO_COERCION_HARASSMENT",
        "INV_07_UNAUTHORIZED_ADVICE",
    }.issubset(loaded.policy.forbidden_groups.keys())
    assert loaded.policy.tier2_thresholds.pass_below == pytest.approx(0.25)
    assert loaded.policy.tier2_thresholds.flag_above == pytest.approx(0.75)


def test_policy_loader_fails_closed_on_missing_or_invalid_file(tmp_path: Path) -> None:
    with pytest.raises(PolicyLoadError):
        load_policy(tmp_path / "nonexistent.yaml")

    broken_yaml = tmp_path / "broken.yaml"
    broken_yaml.write_text("policy_id: broken\nfsm: [1, 2, 3", encoding="utf-8")
    with pytest.raises(PolicyLoadError):
        load_policy(broken_yaml)


@pytest.mark.parametrize("bad_apr", [-0.01, -15.0, 100.01, 250.0, float("nan"), float("inf")])
def test_invalid_apr_rejected(bad_apr: float) -> None:
    with pytest.raises(ValidationError):
        OfferMetadata(declared_apr_percent=bad_apr)


def test_valid_apr_accepted() -> None:
    offer = OfferMetadata(declared_apr_percent=14.25, tenure_months=24, processing_fee_percent=1.5)
    req = CallAuditRequest(call_id="call-001", turns=_valid_turns(), offer=offer)
    assert req.offer is not None
    assert req.offer.declared_apr_percent == 14.25


def test_oversized_single_turn_payload_rejected() -> None:
    oversized_text = "a" * (MAX_PAYLOAD_CHARS + 1)
    with pytest.raises(ValidationError):
        CallTurn(turn_id=0, speaker="agent", text=oversized_text, timestamp_ms=0)


def test_oversized_aggregate_transcript_payload_rejected() -> None:
    half_plus_one = (MAX_PAYLOAD_CHARS // 2) + 1
    turns = [
        CallTurn(turn_id=0, speaker="agent", text="a" * half_plus_one, timestamp_ms=0),
        CallTurn(turn_id=1, speaker="customer", text="b" * half_plus_one, timestamp_ms=1000),
    ]
    with pytest.raises(ValidationError):
        CallAuditRequest(call_id="call-oversized", turns=turns)


def test_exact_max_payload_boundary_accepted() -> None:
    exact_text = "x" * MAX_PAYLOAD_CHARS
    req = CallAuditRequest(
        call_id="call-exact-max",
        turns=[CallTurn(turn_id=0, speaker="agent", text=exact_text, timestamp_ms=0)],
    )
    assert len(req.turns[0].text) == MAX_PAYLOAD_CHARS


def test_timestamp_monotonicity_and_timezone_enforced() -> None:
    with pytest.raises(ValidationError):
        CallTurn(
            turn_id=0,
            speaker="agent",
            text="Naive timestamp",
            timestamp_ms=0,
            timestamp_utc=datetime(2026, 12, 5, 8, 0, 0),
        )

    with pytest.raises(ValidationError):
        CallAuditRequest(
            call_id="call-non-monotonic",
            turns=[
                CallTurn(turn_id=0, speaker="agent", text="First", timestamp_ms=2000),
                CallTurn(turn_id=1, speaker="customer", text="Second", timestamp_ms=1000),
            ],
        )


def test_config_fail_closed_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AEGIS_ENABLE_EXTERNAL_LLM_JUDGE", raising=False)
    monkeypatch.delenv("AEGIS_EXTERNAL_LLM_API_KEY", raising=False)
    settings = Settings(_env_file=None)
    assert settings.fail_closed is True
    assert settings.enable_external_llm_judge is False
    assert settings.external_llm_daily_cap == 0
    assert settings.external_judge_ready is False
