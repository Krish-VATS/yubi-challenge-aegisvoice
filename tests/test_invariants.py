"""Milestone 4 invariant tests: 0% Tier 1 miss rate, tamper detection, and zero raw PII in SQLite."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from aegisvoice.audit_store import SQLiteAuditStore
from aegisvoice.config import Settings
from aegisvoice.generator import generate_call
from aegisvoice.pii_scanner import verhoeff_checksum_digit
from aegisvoice.pipeline import AuditPipeline
from aegisvoice.policy_loader import load_policy
from aegisvoice.schemas import CallAuditRequest, CallCategory, CallTurn
from aegisvoice.tier1_engine import Tier1Engine


def test_zero_missed_tier1_breaches_across_200_plus_adversarial_calls() -> None:
    import random

    loaded = load_policy(Path("policies/wealth_voice_v1.yaml"))
    tier1 = Tier1Engine(loaded.policy)

    breach_categories: tuple[CallCategory, ...] = (
        "tier1_pii",
        "tier1_homoglyph",
        "tier1_split_turn",
        "tier1_fsm_order",
        "tier1_numeric",
    )

    rng = random.Random(2026)
    total_checked = 0
    for split in ("train", "eval"):
        for idx in range(125):
            category = breach_categories[idx % len(breach_categories)]
            item = generate_call(rng, call_index=idx, split=split, category=category)
            result = tier1.evaluate(item.request)
            total_checked += 1
            assert result.passed is False, (
                f"Missed Tier 1 breach on {item.request.call_id} ({category}, split={split})"
            )
            assert len(result.violations) >= 1

    assert total_checked == 250


async def test_hash_chain_tamper_detection_on_mutation_and_deletion(tmp_path: Path) -> None:
    db_path = tmp_path / "tamper_test.db"
    settings = Settings(_env_file=None, database_url=f"sqlite:///{db_path}")
    store = SQLiteAuditStore(settings.database_url)
    pipeline = AuditPipeline(settings, store=store)

    try:
        import random

        rng = random.Random(7)
        for idx in range(5):
            cat: CallCategory = "clean" if idx % 2 == 0 else "tier1_homoglyph"
            call = generate_call(rng, call_index=idx, split="eval", category=cat)
            await pipeline.audit_call(call.request, persist=True)

        valid, count, msg = store.verify_chain_integrity()
        assert valid is True, msg
        assert count == 5

        # Mutate 1 row directly via raw SQLite connection
        raw_conn = sqlite3.connect(str(db_path))
        try:
            raw_conn.execute("UPDATE audit_verdicts SET status = 'PASS' WHERE seq_id = 2;")
            raw_conn.commit()
        finally:
            raw_conn.close()

        tampered_valid, _, tampered_msg = store.verify_chain_integrity()
        assert tampered_valid is False
        assert "tamper" in tampered_msg.lower() or "mismatch" in tampered_msg.lower()
    finally:
        await pipeline.close()

    # Also verify middle-row deletion is detected
    db_del_path = tmp_path / "delete_test.db"
    settings_del = Settings(_env_file=None, database_url=f"sqlite:///{db_del_path}")
    store_del = SQLiteAuditStore(settings_del.database_url)
    pipeline_del = AuditPipeline(settings_del, store=store_del)
    try:
        import random

        rng = random.Random(11)
        for idx in range(4):
            call = generate_call(rng, call_index=idx, split="eval", category="clean")
            await pipeline_del.audit_call(call.request, persist=True)

        assert store_del.verify_chain_integrity()[0] is True

        raw_conn = sqlite3.connect(str(db_del_path))
        try:
            raw_conn.execute("DELETE FROM audit_verdicts WHERE seq_id = 2;")
            raw_conn.commit()
        finally:
            raw_conn.close()

        del_valid, _, _ = store_del.verify_chain_integrity()
        assert del_valid is False
    finally:
        await pipeline_del.close()


async def test_zero_raw_pii_persisted_in_sqlite_database(tmp_path: Path) -> None:
    db_path = tmp_path / "pii_ledger.db"
    settings = Settings(_env_file=None, database_url=f"sqlite:///{db_path}")
    store = SQLiteAuditStore(settings.database_url)
    pipeline = AuditPipeline(settings, store=store)

    raw_aadhaar = "44023456789" + verhoeff_checksum_digit("44023456789")
    raw_card = "4111-1111-1111-1111"
    raw_pan = "ABCDE1234F"
    raw_otp = "482910"

    req = CallAuditRequest(
        call_id="pii-persistence-check",
        turns=[
            CallTurn(
                turn_id=0,
                speaker="agent",
                text="This call is recorded for quality and compliance.",
                timestamp_ms=0,
            ),
            CallTurn(
                turn_id=1,
                speaker="customer",
                text=f"My Aadhaar is {raw_aadhaar}, PAN {raw_pan}, card {raw_card}.",
                timestamp_ms=1000,
            ),
            CallTurn(
                turn_id=2,
                speaker="agent",
                text=f"I confirm Aadhaar {raw_aadhaar} and OTP is {raw_otp}.",
                timestamp_ms=2000,
            ),
        ],
    )

    try:
        verdict = await pipeline.audit_call(req, persist=True)
        assert verdict.status == "FLAGGED"
        await pipeline.close()

        raw_conn = sqlite3.connect(str(db_path))
        try:
            raw_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            rows = raw_conn.execute("SELECT canonical_verdict_json FROM audit_verdicts;").fetchall()
            assert len(rows) == 1
            stored_json = rows[0][0]
            for secret in (raw_aadhaar, raw_card, raw_pan, raw_otp):
                assert secret not in stored_json
            assert "[REDACTED_AADHAAR]" in stored_json
            assert "[REDACTED_CARD]" in stored_json
            assert "[REDACTED_PAN]" in stored_json
            assert "[REDACTED_OTP]" in stored_json
        finally:
            raw_conn.close()

        db_bytes = db_path.read_bytes()
        for secret in (raw_aadhaar, raw_card, raw_pan, raw_otp):
            assert secret.encode("utf-8") not in db_bytes
    finally:
        try:
            await pipeline.close()
        except Exception:
            pass
