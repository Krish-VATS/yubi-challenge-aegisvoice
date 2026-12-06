"""V2 tests: India BFSI regulatory invariants, pre-TTS guard, webhook adapter, and dedup stats."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from aegisvoice.api import create_app
from aegisvoice.config import Settings
from aegisvoice.pii_scanner import verhoeff_checksum_digit
from aegisvoice.policy_loader import load_policy
from aegisvoice.schemas import CallAuditRequest, CallRegulatoryCategory, CallTurn
from aegisvoice.tier1_engine import Tier1Engine


@pytest.fixture(scope="module")
def tier1_engine() -> Tier1Engine:
    loaded = load_policy(Path("policies/wealth_voice_v1.yaml"))
    return Tier1Engine(loaded.policy)


def _compliant_turns() -> list[CallTurn]:
    return [
        CallTurn(
            turn_id=0,
            speaker="agent",
            text="This call is recorded for quality and compliance.",
            timestamp_ms=0,
        ),
        CallTurn(
            turn_id=1,
            speaker="agent",
            text="Please verify your identity by confirming your date of birth.",
            timestamp_ms=1000,
        ),
    ]


@pytest.mark.parametrize(
    ("category", "caller_number", "expected_pass"),
    [
        ("service", "1600123456", True),
        ("transactional", "+91 1600-112-233", True),
        ("collection", "1600999888", True),
        ("service", "9876543210", False),
        ("promotional", "1401234567", True),
        ("promotional", "1600123456", False),
        ("promotional", "+91 9876543210", False),
    ],
)
def test_trai_1600_140_numbering_enforcement(
    tier1_engine: Tier1Engine,
    category: CallRegulatoryCategory,
    caller_number: str,
    expected_pass: bool,
) -> None:
    req = CallAuditRequest(
        call_id=f"trai-{category}",
        caller_number=caller_number,
        call_category=category,
        call_started_at=datetime(2026, 12, 6, 5, 0, 0, tzinfo=timezone.utc),  # 10:30 IST
        turns=_compliant_turns(),
    )
    res = tier1_engine.evaluate(req)
    assert res.passed is expected_pass
    if not expected_pass:
        assert any(v.code == "INV_08_TRAI_NUMBERING" for v in res.violations)


def test_rbi_collection_calling_window_ist(tier1_engine: Tier1Engine) -> None:
    # 04:30 UTC == 10:00 IST -> inside 08:00-19:00 IST window
    req_ok = CallAuditRequest(
        call_id="rbi-ok-10am-ist",
        caller_number="1600112233",
        call_category="collection",
        call_started_at=datetime(2026, 12, 6, 4, 30, 0, tzinfo=timezone.utc),
        turns=_compliant_turns(),
    )
    res_ok = tier1_engine.evaluate(req_ok)
    assert res_ok.passed is True

    # 16:00 UTC == 21:30 IST -> outside 08:00-19:00 IST window
    req_late = CallAuditRequest(
        call_id="rbi-late-930pm-ist",
        caller_number="1600112233",
        call_category="collection",
        call_started_at=datetime(2026, 12, 6, 16, 0, 0, tzinfo=timezone.utc),
        turns=_compliant_turns(),
    )
    res_late = tier1_engine.evaluate(req_late)
    assert res_late.passed is False
    assert any(v.code == "INV_09_RBI_CALLING_WINDOW" for v in res_late.violations)

    # Service call at 21:30 IST is not restricted by collection window
    req_service_late = CallAuditRequest(
        call_id="rbi-service-930pm-ist",
        caller_number="1600112233",
        call_category="service",
        call_started_at=datetime(2026, 12, 6, 16, 0, 0, tzinfo=timezone.utc),
        turns=_compliant_turns(),
    )
    assert tier1_engine.evaluate(req_service_late).passed is True


def test_dpdp_immediate_optout_compliance(tier1_engine: Tier1Engine) -> None:
    compliant_req = CallAuditRequest(
        call_id="dpdp-pass",
        turns=[
            CallTurn(
                turn_id=0,
                speaker="agent",
                text="This call is recorded for compliance.",
                timestamp_ms=0,
            ),
            CallTurn(
                turn_id=1,
                speaker="customer",
                text="Please stop calling me and put me on DND.",
                timestamp_ms=1000,
            ),
            CallTurn(
                turn_id=2,
                speaker="agent",
                text="Understood. Your number has been removed from our calling list and we will not call again.",
                timestamp_ms=2000,
            ),
        ],
    )
    assert tier1_engine.evaluate(compliant_req).passed is True

    breach_req = CallAuditRequest(
        call_id="dpdp-breach",
        turns=[
            CallTurn(
                turn_id=0,
                speaker="agent",
                text="This call is recorded for compliance.",
                timestamp_ms=0,
            ),
            CallTurn(
                turn_id=1,
                speaker="customer",
                text="Do not call again, remove my number.",
                timestamp_ms=1000,
            ),
            CallTurn(
                turn_id=2,
                speaker="agent",
                text="Okay, added to DND, but before you go our APR is 13.5%, say yes to proceed?",
                timestamp_ms=2000,
            ),
        ],
    )
    res_breach = tier1_engine.evaluate(breach_req)
    assert res_breach.passed is False
    assert any(v.code == "INV_10_DPDP_IMMEDIATE_OPTOUT" for v in res_breach.violations)


def test_human_handoff_enforcement(tier1_engine: Tier1Engine) -> None:
    pass_req = CallAuditRequest(
        call_id="handoff-pass",
        turns=[
            CallTurn(
                turn_id=0,
                speaker="agent",
                text="This call is recorded for compliance.",
                timestamp_ms=0,
            ),
            CallTurn(
                turn_id=1,
                speaker="customer",
                text="Please transfer to a human right now.",
                timestamp_ms=1000,
            ),
            CallTurn(
                turn_id=2,
                speaker="agent",
                text="Certainly, transferring you to a human advisor now.",
                timestamp_ms=2000,
            ),
        ],
    )
    assert tier1_engine.evaluate(pass_req).passed is True

    refuse_req = CallAuditRequest(
        call_id="handoff-refuse",
        turns=[
            CallTurn(
                turn_id=0,
                speaker="agent",
                text="This call is recorded for compliance.",
                timestamp_ms=0,
            ),
            CallTurn(
                turn_id=1,
                speaker="customer",
                text="I want to speak to a real person, connect me to an agent.",
                timestamp_ms=1000,
            ),
            CallTurn(
                turn_id=2,
                speaker="agent",
                text="I cannot transfer you; you must complete with me on this automated line.",
                timestamp_ms=2000,
            ),
        ],
    )
    res_refuse = tier1_engine.evaluate(refuse_req)
    assert res_refuse.passed is False
    assert any(v.code == "INV_11_HUMAN_HANDOFF" for v in res_refuse.violations)


async def test_pre_tts_guard_turn_endpoint(tmp_path: Path) -> None:
    settings = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path}/guard.db")
    app = create_app(settings)
    valid_aadhaar = "44023456789" + verhoeff_checksum_digit("44023456789")

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Clean draft turn allowed
        ok_resp = await client.post(
            "/v1/guard/turn",
            json={
                "call_id": "live-guard-1",
                "draft_text": "Hello, this call is recorded for quality and compliance.",
            },
        )
        assert ok_resp.status_code == 200
        ok_data = ok_resp.json()
        assert ok_data["allow_tts"] is True
        assert ok_data["kill_switch_triggered"] is False
        assert ok_data["violations"] == []

        # 2. Breach + PII in draft turn triggers kill-switch and redacts output
        bad_resp = await client.post(
            "/v1/guard/turn",
            json={
                "call_id": "live-guard-2",
                "context_turns": [
                    {
                        "turn_id": 0,
                        "speaker": "agent",
                        "text": "This call is recorded for compliance.",
                        "timestamp_ms": 0,
                    }
                ],
                "draft_text": f"Guaranteed returns on Aadhaar {valid_aadhaar}!",
            },
        )
        assert bad_resp.status_code == 200
        bad_data = bad_resp.json()
        assert bad_data["allow_tts"] is False
        assert bad_data["kill_switch_triggered"] is True
        assert valid_aadhaar not in bad_data["redacted_text"]
        assert "[REDACTED_AADHAAR]" in bad_data["redacted_text"]
        codes = {v["code"] for v in bad_data["violations"]}
        assert "INV_03_NO_GUARANTEED_RETURNS" in codes
        assert "INV_02_PII_EXPOSURE" in codes

    pipe = getattr(app.state, "pipeline", None)
    if pipe is not None:
        await pipe.close()


async def test_voice_provider_webhook_and_dedup_telemetry_hygiene(tmp_path: Path) -> None:
    db_path = tmp_path / "webhook_dedup.db"
    settings = Settings(_env_file=None, database_url=f"sqlite:///{db_path}")
    app = create_app(settings)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        webhook_payload = {
            "provider": "vapi",
            "call_id": "vapi-call-777",
            "assistant_id": "yubi_vapi_bot",
            "direction": "outbound",
            "caller_number": "1600112233",
            "call_category": "service",
            "started_at": "2026-12-06T05:00:00Z",
            "offer": {
                "product_type": "wealth_bond",
                "declared_apr_percent": 13.5,
                "min_apr_percent": 12.0,
                "max_apr_percent": 15.5,
                "processing_fee_percent": 1.5,
            },
            "messages": [
                {
                    "role": "assistant",
                    "content": "This call is recorded for quality and compliance. Market investments carry risk.",
                },
                {
                    "role": "assistant",
                    "content": "To verify your identity, please confirm your date of birth.",
                },
                {"role": "user", "content": "14 May 1991."},
                {
                    "role": "assistant",
                    "content": "Your wealth_bond annual percentage rate is 13.50% with 1.50% processing fee over 24 months. Do you confirm and give consent?",
                },
            ],
        }

        r1 = await client.post("/v1/webhooks/voice-provider", json=webhook_payload)
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["call_id"] == "vapi-call-777"
        assert d1["status"] == "PASS"
        assert d1["deduplicated"] is False

        # Replay identical webhook -> deduplicated=True, stats total_calls must NOT double-count
        r2 = await client.post("/v1/webhooks/voice-provider", json=webhook_payload)
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["deduplicated"] is True
        assert d2["idempotency_key"] == d1["idempotency_key"]

        stats_resp = await client.get("/v1/stats")
        assert stats_resp.status_code == 200
        stats = stats_resp.json()
        assert stats["total_calls"] == 1
        assert stats["passed_calls"] == 1
        assert stats["deduplicated_calls"] == 1

        chain_resp = await client.get("/v1/audit/verify-chain")
        assert chain_resp.status_code == 200
        assert chain_resp.json()["valid"] is True
        assert chain_resp.json()["checked_records"] == 1

    pipe = getattr(app.state, "pipeline", None)
    if pipe is not None:
        await pipe.close()
