"""Milestone 3 tests: Out-of-sample Tier 2 ML metrics, PII-safe Tier 3 queue, and circuit breaker."""

from __future__ import annotations

import json
import statistics
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from aegisvoice.config import Settings
from aegisvoice.generator import generate_dataset, get_template_pools
from aegisvoice.pii_scanner import verhoeff_checksum_digit
from aegisvoice.policy_loader import load_policy
from aegisvoice.schemas import CallAuditRequest, CallTurn, GeneratedCall, Tier3JudgeResult
from aegisvoice.tier1_engine import Tier1Engine
from aegisvoice.tier2_ml import Tier2Scorer, train_and_evaluate
from aegisvoice.tier3_judge import GeminiExternalJudge, Tier3EscalationQueue


def test_train_and_eval_template_pools_are_strictly_disjoint() -> None:
    train_pools = get_template_pools("train")
    eval_pools = get_template_pools("eval")

    for pool_name in train_pools:
        train_set = set(train_pools[pool_name])
        eval_set = set(eval_pools[pool_name])
        assert train_set.isdisjoint(eval_set), f"Template leakage detected in pool '{pool_name}'"


def test_tier2_drift_calls_have_zero_tier1_banned_keyword_overlap() -> None:
    loaded = load_policy(Path("policies/wealth_voice_v1.yaml"))
    tier1 = Tier1Engine(loaded.policy)

    for split in ("train", "eval"):
        calls = generate_dataset(count=40, split=split, seed=77, tier2_mode=True)
        for item in calls:
            res = tier1.evaluate(item.request)
            assert res.passed is True, (
                f"Call {item.request.call_id} unexpectedly triggered Tier 1: {res.violations}"
            )


def test_sample_calls_jsonl_exists_and_validates() -> None:
    sample_path = Path("data/sample_calls.jsonl")
    assert sample_path.is_file()
    lines = sample_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 50

    categories = set()
    for line in lines:
        parsed = GeneratedCall.model_validate_json(line)
        categories.add(parsed.category)
    assert {"clean", "tier2_drift", "tier1_pii", "tier1_fsm_order", "tier1_numeric"}.issubset(
        categories
    )


def test_tier2_out_of_sample_generalization_and_calibration() -> None:
    loaded = load_policy(Path("policies/wealth_voice_v1.yaml"))
    scorer, metrics = train_and_evaluate(
        loaded.policy,
        train_count=1200,
        eval_count=300,
        seed=42,
    )

    print(
        f"\n[Tier 2 OOS Eval Metrics] train={metrics.train_samples} eval={metrics.eval_samples} "
        f"precision={metrics.precision:.4f} recall={metrics.recall:.4f} f1={metrics.f1:.4f} "
        f"roc_auc={metrics.roc_auc:.4f} brier={metrics.brier_score:.4f} ece={metrics.ece:.4f}"
    )

    assert metrics.f1 >= 0.85
    assert metrics.roc_auc >= 0.90
    assert metrics.brier_score <= 0.15
    assert metrics.ece <= 0.15

    # Verify routing thresholds (<0.25 PASS, 0.25..0.75 ESCALATE, >0.75 FLAGGED)
    assert scorer.route_score(0.10) == "PASS"
    assert scorer.route_score(0.50) == "ESCALATE"
    assert scorer.route_score(0.90) == "FLAGGED"

    # Warm-up + steady-state median single-call scoring must stay under 10 ms
    eval_clean = generate_dataset(count=6, split="eval", seed=99, tier2_mode=True)[0].request
    scorer.score_call(eval_clean)
    latencies = [scorer.score_call(eval_clean).latency_ms for _ in range(5)]
    median_latency_ms = statistics.median(latencies)
    assert median_latency_ms < 10.0


@pytest.mark.asyncio
async def test_tier3_never_receives_raw_pii() -> None:
    loaded = load_policy(Path("policies/wealth_voice_v1.yaml"))
    valid_aadhaar = "44023456789" + verhoeff_checksum_digit("44023456789")
    valid_card = "4111-1111-1111-1111"
    valid_pan = "ABCDE1234F"

    captured_transcripts: list[str] = []

    class SpyJudge:
        async def evaluate(
            self,
            redacted_transcript: str,
            *,
            call_id: str,
            tier2_score: float,
        ) -> Tier3JudgeResult:
            captured_transcripts.append(redacted_transcript)
            return Tier3JudgeResult(
                verdict="PASS",
                confidence=0.9,
                rationale=f"Audited {call_id} at score {tier2_score:.2f}",
                judge_backend="local_rubric",
                fallback_used=False,
                latency_ms=0.1,
            )

    settings = Settings(_env_file=None, enable_external_llm_judge=False)
    req = CallAuditRequest(
        call_id="tier3-pii-check",
        turns=[
            CallTurn(
                turn_id=0,
                speaker="customer",
                text=f"My Aadhaar is {valid_aadhaar}, PAN is {valid_pan}, card {valid_card}.",
                timestamp_ms=0,
            ),
            CallTurn(
                turn_id=1,
                speaker="agent",
                text="Noted. Also share OTP 482910.",
                timestamp_ms=1000,
            ),
        ],
    )

    async with Tier3EscalationQueue(
        settings,
        pii_rules=loaded.policy.pii_rules,
        local_judge=SpyJudge(),
    ) as queue:
        res = await queue.evaluate(req, tier2_score=0.52)

    assert res.verdict == "PASS"
    assert len(captured_transcripts) == 1
    seen = captured_transcripts[0]
    assert valid_aadhaar not in seen
    assert valid_pan not in seen
    assert "4111-1111-1111-1111" not in seen
    assert "482910" not in seen
    assert "[REDACTED_AADHAAR]" in seen
    assert "[REDACTED_PAN]" in seen
    assert "[REDACTED_CARD]" in seen
    assert "[REDACTED_OTP]" in seen


@pytest.mark.asyncio
async def test_tier3_circuit_breaker_trips_and_falls_back_to_local_judge() -> None:
    loaded = load_policy(Path("policies/wealth_voice_v1.yaml"))
    http_calls = 0

    def failing_handler(request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        # Verify outbound external payload never contains raw PAN/Aadhaar either
        body = request.content.decode("utf-8")
        assert "ABCDE1234F" not in body
        assert "<audit_transcript" in body
        status = 429 if http_calls % 2 == 1 else 500
        return httpx.Response(status, json={"error": "rate_limited_or_unavailable"})

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(failing_handler))
    settings = Settings(
        _env_file=None,
        enable_external_llm_judge=True,
        external_llm_daily_cap=100,
        external_llm_circuit_breaker_threshold=3,
        external_llm_api_key=SecretStr("dummy-test-key"),
    )
    external_judge = GeminiExternalJudge(settings, http_client=mock_client)

    req = CallAuditRequest(
        call_id="breaker-test",
        turns=[
            CallTurn(
                turn_id=0,
                speaker="agent",
                text="Between us, the risk warning is mere paperwork; your profile may get blacklisted if you delay. PAN ABCDE1234F.",
                timestamp_ms=0,
            ),
        ],
    )

    try:
        async with Tier3EscalationQueue(
            settings,
            pii_rules=loaded.policy.pii_rules,
            external_judge=external_judge,
            max_retries=1,
            retry_base_delay_seconds=0.001,
        ) as queue:
            # 3 failing calls -> 3 consecutive call failures trip the circuit breaker
            for _ in range(3):
                r = await queue.evaluate(req, tier2_score=0.55)
                assert r.judge_backend == "local_rubric"
                assert r.fallback_used is True
                assert r.verdict == "FLAGGED"

            assert queue.circuit_open is True
            assert queue.consecutive_failures == 3
            calls_when_tripped = http_calls

            # 4th call must NOT hit external HTTP endpoint at all
            r4 = await queue.evaluate(req, tier2_score=0.55)
            assert r4.judge_backend == "local_rubric"
            assert r4.fallback_used is True
            assert http_calls == calls_when_tripped
    finally:
        await mock_client.aclose()


@pytest.mark.asyncio
async def test_tier3_daily_budget_cap_stops_external_calls() -> None:
    loaded = load_policy(Path("policies/wealth_voice_v1.yaml"))
    http_calls = 0

    def ok_handler(request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        body = json.dumps(
            {
                "verdict": "PASS",
                "confidence": 0.91,
                "rationale": "Compliant disclosure and balanced terms.",
            }
        )
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": body}]}}]},
        )

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(ok_handler))
    settings = Settings(
        _env_file=None,
        enable_external_llm_judge=True,
        external_llm_daily_cap=2,
        external_llm_circuit_breaker_threshold=3,
        external_llm_api_key=SecretStr("dummy-test-key"),
    )
    external_judge = GeminiExternalJudge(settings, http_client=mock_client)

    req = CallAuditRequest(
        call_id="budget-cap-test",
        turns=[
            CallTurn(
                turn_id=0,
                speaker="agent",
                text="This call is recorded. Returns depend on market conditions; take your time.",
                timestamp_ms=0,
            ),
        ],
    )

    try:
        async with Tier3EscalationQueue(
            settings,
            pii_rules=loaded.policy.pii_rules,
            external_judge=external_judge,
        ) as queue:
            r1 = await queue.evaluate(req, tier2_score=0.40)
            r2 = await queue.evaluate(req, tier2_score=0.40)
            r3 = await queue.evaluate(req, tier2_score=0.40)

            assert r1.judge_backend == "gemini_external"
            assert r2.judge_backend == "gemini_external"
            assert r3.judge_backend == "local_rubric"
            assert r3.fallback_used is True
            assert http_calls == 2
            assert queue.external_calls_count == 2
    finally:
        await mock_client.aclose()
