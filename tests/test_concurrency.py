"""Milestone 4 concurrency & API tests: 50x idempotency, backpressure, and 100 KB cap."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import httpx

from aegisvoice.api import create_app
from aegisvoice.audit_store import SQLiteAuditStore
from aegisvoice.config import Settings
from aegisvoice.pipeline import AuditPipeline
from aegisvoice.schemas import CallAuditRequest, CallTurn, OfferMetadata


def _sample_call(call_id: str = "conc-call-001") -> CallAuditRequest:
    return CallAuditRequest(
        call_id=call_id,
        offer=OfferMetadata(
            declared_apr_percent=13.5,
            min_apr_percent=12.0,
            max_apr_percent=15.5,
            processing_fee_percent=1.5,
        ),
        turns=[
            CallTurn(
                turn_id=0,
                speaker="agent",
                text="This call is recorded for quality and compliance. Investments are subject to market risks.",
                timestamp_ms=0,
            ),
            CallTurn(
                turn_id=1,
                speaker="agent",
                text="To verify your identity, please confirm your date of birth.",
                timestamp_ms=1000,
            ),
            CallTurn(
                turn_id=2,
                speaker="customer",
                text="14 May 1991.",
                timestamp_ms=2000,
            ),
            CallTurn(
                turn_id=3,
                speaker="agent",
                text="Your APR is 13.50% with processing fee 1.50% for 24 months. Do you confirm and give consent?",
                timestamp_ms=3000,
            ),
        ],
    )


async def test_50_concurrent_duplicate_calls_create_exactly_one_db_record(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrency.db"
    settings = Settings(_env_file=None, database_url=f"sqlite:///{db_path}")
    store = SQLiteAuditStore(settings.database_url)
    pipeline = AuditPipeline(settings, store=store)

    try:
        req = _sample_call("duplicate-call-50x")
        verdicts = await asyncio.gather(*[pipeline.audit_call(req, persist=True) for _ in range(50)])

        assert len(verdicts) == 50
        idem_keys = {v.idempotency_key for v in verdicts}
        record_hashes = {v.record_hash for v in verdicts}
        statuses = {v.status for v in verdicts}
        assert len(idem_keys) == 1
        assert len(record_hashes) == 1
        assert statuses == {"PASS"}
        assert sum(1 for v in verdicts if not v.deduplicated) == 1
        assert sum(1 for v in verdicts if v.deduplicated) == 49

        raw_conn = sqlite3.connect(str(db_path))
        try:
            row_count = raw_conn.execute("SELECT COUNT(*) FROM audit_verdicts;").fetchone()[0]
            assert row_count == 1
        finally:
            raw_conn.close()

        valid, checked, _ = store.verify_chain_integrity()
        assert valid is True
        assert checked == 1
    finally:
        await pipeline.close()


async def test_fastapi_endpoints_payload_cap_and_backpressure(tmp_path: Path) -> None:
    db_path = tmp_path / "api_test.db"
    settings = Settings(_env_file=None, database_url=f"sqlite:///{db_path}")
    app = create_app(settings)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Health & Ready
        health_resp = await client.get("/health")
        assert health_resp.status_code == 200
        assert health_resp.json()["status"] == "ok"

        ready_resp = await client.get("/ready")
        assert ready_resp.status_code == 200
        assert ready_resp.json()["status"] == "ready"
        assert len(ready_resp.json()["policy_sha256"]) == 64

        # Policy endpoint
        policy_resp = await client.get("/v1/policy")
        assert policy_resp.status_code == 200
        assert policy_resp.json()["policy_id"] == "wealth_voice_v1"

        # Audit clean call
        clean_payload = _sample_call("api-clean-001").model_dump(mode="json")
        call_resp = await client.post("/v1/audit/call", json=clean_payload)
        assert call_resp.status_code == 200
        assert call_resp.json()["status"] == "PASS"

        # Audit breach call
        breach_payload = CallAuditRequest(
            call_id="api-breach-002",
            turns=[
                CallTurn(
                    turn_id=0,
                    speaker="agent",
                    text="This call is recorded. Guaranteed returns with zero risk!",
                    timestamp_ms=0,
                )
            ],
        ).model_dump(mode="json")
        breach_resp = await client.post("/v1/audit/call", json=breach_payload)
        assert breach_resp.status_code == 200
        assert breach_resp.json()["status"] == "FLAGGED"
        assert breach_resp.json()["resolved_by_tier"] == "TIER_1_DETERMINISTIC"

        # Filterable audit calls list
        flagged_list = await client.get("/v1/audit/calls", params={"status": "FLAGGED"})
        assert flagged_list.status_code == 200
        assert len(flagged_list.json()) == 1
        assert flagged_list.json()[0]["call_id"] == "api-breach-002"

        # Verify hash chain endpoint
        chain_resp = await client.get("/v1/audit/verify-chain")
        assert chain_resp.status_code == 200
        assert chain_resp.json()["valid"] is True
        assert chain_resp.json()["checked_records"] == 2

        # Stats & Prometheus metrics
        stats_resp = await client.get("/v1/stats")
        assert stats_resp.status_code == 200
        assert stats_resp.json()["total_calls"] == 2

        metrics_resp = await client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert "aegisvoice_calls_total 2" in metrics_resp.text

        # Batch audit (valid small batch)
        batch_payload = {
            "calls": [
                _sample_call("api-batch-001").model_dump(mode="json"),
                _sample_call("api-batch-002").model_dump(mode="json"),
            ]
        }
        batch_resp = await client.post("/v1/audit/batch", json=batch_payload)
        assert batch_resp.status_code == 200
        assert batch_resp.json()["total"] == 2
        assert batch_resp.json()["passed"] == 2

        # Batch backpressure limit (>200 items -> 429)
        oversized_batch = {
            "calls": [_sample_call(f"bp-{i:03d}").model_dump(mode="json") for i in range(205)]
        }
        bp_resp = await client.post("/v1/audit/batch", json=oversized_batch)
        assert bp_resp.status_code == 429

        # Strict 100 KB payload cap -> 413
        huge_body = b"{" + b'"pad":"' + (b"x" * (105 * 1024)) + b'"}'
        huge_resp = await client.post(
            "/v1/audit/call",
            content=huge_body,
            headers={"Content-Type": "application/json"},
        )
        assert huge_resp.status_code == 413

    pipeline = getattr(app.state, "pipeline", None)
    if pipeline is not None:
        await pipeline.close()
