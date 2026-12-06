"""Unified Tier 1 -> Tier 2 -> Tier 3 AuditPipeline with telemetry and tamper-evident persistence."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Literal

import numpy as np

from aegisvoice.audit_store import (
    AuditStoreProtocol,
    SQLiteAuditStore,
    compute_idempotency_key,
)
from aegisvoice.config import Settings, get_settings
from aegisvoice.policy_loader import load_policy
from aegisvoice.schemas import (
    AuditVerdict,
    CallAuditRequest,
    CallTurn,
    LoadedPolicy,
    PipelineStats,
    Severity,
    Tier1Result,
    Tier2Metrics,
    Tier2Result,
    Tier3JudgeResult,
    TurnGuardRequest,
    TurnGuardResponse,
    ViolationRecord,
)
from aegisvoice.tier1_engine import Tier1Engine
from aegisvoice.tier2_ml import Tier2Scorer, train_and_evaluate
from aegisvoice.tier3_judge import Tier3EscalationQueue

_SEVERITY_RANK: dict[Severity, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _highest_severity(violations: Sequence[ViolationRecord]) -> Severity:
    if not violations:
        return "LOW"
    return max(violations, key=lambda v: _SEVERITY_RANK[v.severity]).severity


class AuditPipeline:
    """End-to-end compliance auditing pipeline combining all 3 verification tiers."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        store: AuditStoreProtocol | None = None,
        loaded_policy: LoadedPolicy | None = None,
        tier2_scorer: Tier2Scorer | None = None,
        tier2_metrics: Tier2Metrics | None = None,
        tier3_queue: Tier3EscalationQueue | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.loaded_policy = loaded_policy or load_policy(self.settings.policy_path)
        self.policy = self.loaded_policy.policy

        self.tier1 = Tier1Engine(self.policy)
        if tier2_scorer is None:
            trained_scorer, trained_metrics = train_and_evaluate(
                self.policy,
                train_count=1200,
                eval_count=300,
                seed=42,
            )
            self.tier2 = trained_scorer
            self.tier2_metrics: Tier2Metrics | None = trained_metrics
        else:
            self.tier2 = tier2_scorer
            self.tier2_metrics = tier2_metrics

        self.tier3 = tier3_queue or Tier3EscalationQueue(
            self.settings,
            pii_rules=self.policy.pii_rules,
        )
        self.store: AuditStoreProtocol = store or SQLiteAuditStore(self.settings.database_url)

        self._metrics_lock = threading.Lock()
        self._total_calls = 0
        self._passed_calls = 0
        self._flagged_calls = 0
        self._deduplicated_calls = 0
        self._tier1_resolutions = 0
        self._tier2_resolutions = 0
        self._tier3_resolutions = 0
        self._latencies_ms: deque[float] = deque(maxlen=10_000)

    def _record_metrics(self, verdicts: Sequence[AuditVerdict]) -> None:
        with self._metrics_lock:
            for v in verdicts:
                if v.deduplicated:
                    self._deduplicated_calls += 1
                    continue

                self._total_calls += 1
                if v.status == "PASS":
                    self._passed_calls += 1
                else:
                    self._flagged_calls += 1

                if v.resolved_by_tier == "TIER_1_DETERMINISTIC":
                    self._tier1_resolutions += 1
                elif v.resolved_by_tier == "TIER_2_SEMANTIC":
                    self._tier2_resolutions += 1
                else:
                    self._tier3_resolutions += 1
                self._latencies_ms.append(float(v.latency_ms))

    def _assemble_verdict(
        self,
        request: CallAuditRequest,
        tier1_res: Tier1Result,
        *,
        tier2_res: Tier2Result | None = None,
        tier3_res: Tier3JudgeResult | None = None,
        latency_ms: float,
    ) -> AuditVerdict:
        idem_key = compute_idempotency_key(
            call_id=request.call_id,
            policy_sha256=self.loaded_policy.sha256,
            redacted_turns=tier1_res.redacted_turns,
        )
        now_utc = datetime.now(timezone.utc)

        if not tier1_res.passed:
            return AuditVerdict(
                call_id=request.call_id,
                agent_id=request.agent_id,
                status="FLAGGED",
                severity=_highest_severity(tier1_res.violations),
                resolved_by_tier="TIER_1_DETERMINISTIC",
                risk_score=1.0,
                policy_id=self.policy.policy_id,
                policy_version=self.policy.version,
                policy_sha256=self.loaded_policy.sha256,
                idempotency_key=idem_key,
                fsm_trace=tier1_res.fsm_trace,
                violations=list(tier1_res.violations),
                redacted_turns=list(tier1_res.redacted_turns),
                latency_ms=round(latency_ms, 4),
                created_at_utc=now_utc,
            )

        assert tier2_res is not None
        if tier2_res.route != "ESCALATE":
            status: Literal["PASS", "FLAGGED"] = "FLAGGED" if tier2_res.route == "FLAGGED" else "PASS"
            violations = list(tier2_res.violations)
            return AuditVerdict(
                call_id=request.call_id,
                agent_id=request.agent_id,
                status=status,
                severity=_highest_severity(violations),
                resolved_by_tier="TIER_2_SEMANTIC",
                risk_score=tier2_res.risk_score,
                policy_id=self.policy.policy_id,
                policy_version=self.policy.version,
                policy_sha256=self.loaded_policy.sha256,
                idempotency_key=idem_key,
                fsm_trace=tier1_res.fsm_trace,
                violations=violations,
                redacted_turns=list(tier1_res.redacted_turns),
                latency_ms=round(latency_ms, 4),
                created_at_utc=now_utc,
            )

        assert tier3_res is not None
        violations = list(tier3_res.violations)
        return AuditVerdict(
            call_id=request.call_id,
            agent_id=request.agent_id,
            status=tier3_res.verdict,
            severity=_highest_severity(violations),
            resolved_by_tier="TIER_3_JUDGE",
            risk_score=tier2_res.risk_score,
            policy_id=self.policy.policy_id,
            policy_version=self.policy.version,
            policy_sha256=self.loaded_policy.sha256,
            idempotency_key=idem_key,
            fsm_trace=tier1_res.fsm_trace,
            violations=violations,
            redacted_turns=list(tier1_res.redacted_turns),
            tier3_rationale=tier3_res.rationale,
            tier3_backend=tier3_res.judge_backend,
            latency_ms=round(latency_ms, 4),
            created_at_utc=now_utc,
        )

    @staticmethod
    def _redacted_request(request: CallAuditRequest, redacted_turns: list[CallTurn]) -> CallAuditRequest:
        return CallAuditRequest.model_construct(
            call_id=request.call_id,
            agent_id=request.agent_id,
            channel=request.channel,
            call_started_at=request.call_started_at,
            turns=redacted_turns,
            offer=request.offer,
        )

    async def audit_call(
        self,
        request: CallAuditRequest,
        *,
        persist: bool = True,
    ) -> AuditVerdict:
        """Audit a single call through Tier 1 -> Tier 2 -> Tier 3 and persist idempotently."""
        t0 = time.perf_counter()
        tier1_res = self.tier1.evaluate(request)

        tier2_res: Tier2Result | None = None
        tier3_res: Tier3JudgeResult | None = None

        if tier1_res.passed:
            tier2_res = self.tier2.score_call(request, redacted_turns=tier1_res.redacted_turns)
            if tier2_res.route == "ESCALATE":
                safe_req = self._redacted_request(request, tier1_res.redacted_turns)
                tier3_res = await self.tier3.evaluate(safe_req, tier2_score=tier2_res.risk_score)

        latency_ms = (time.perf_counter() - t0) * 1000.0
        verdict = self._assemble_verdict(
            request,
            tier1_res,
            tier2_res=tier2_res,
            tier3_res=tier3_res,
            latency_ms=latency_ms,
        )

        if persist:
            verdict = self.store.save_verdict(verdict)

        self._record_metrics([verdict])
        return verdict

    async def audit_batch(
        self,
        requests: Sequence[CallAuditRequest],
        *,
        persist: bool = True,
    ) -> list[AuditVerdict]:
        """High-throughput batched execution using vectorized Tier 2 scoring."""
        if not requests:
            return []

        t0 = time.perf_counter()
        tier1_results: list[Tier1Result] = [self.tier1.evaluate(req) for req in requests]

        clean_indices: list[int] = []
        clean_requests: list[CallAuditRequest] = []
        clean_redacted: list[list[CallTurn]] = []
        for idx, (req, t1) in enumerate(zip(requests, tier1_results, strict=True)):
            if t1.passed:
                clean_indices.append(idx)
                clean_requests.append(req)
                clean_redacted.append(t1.redacted_turns)

        tier2_by_idx: dict[int, Tier2Result] = {}
        if clean_requests:
            t2_batch = self.tier2.score_batch(clean_requests, redacted_turns_batch=clean_redacted)
            for idx, t2_res in zip(clean_indices, t2_batch, strict=True):
                tier2_by_idx[idx] = t2_res

        escalate_indices: list[int] = []
        escalate_items: list[tuple[CallAuditRequest, float]] = []
        for idx in clean_indices:
            t2_res = tier2_by_idx[idx]
            if t2_res.route == "ESCALATE":
                escalate_indices.append(idx)
                safe_req = self._redacted_request(requests[idx], tier1_results[idx].redacted_turns)
                escalate_items.append((safe_req, t2_res.risk_score))

        tier3_by_idx: dict[int, Tier3JudgeResult] = {}
        if escalate_items:
            t3_batch = await self.tier3.evaluate_batch(escalate_items)
            for idx, t3_res in zip(escalate_indices, t3_batch, strict=True):
                tier3_by_idx[idx] = t3_res

        total_elapsed_ms = (time.perf_counter() - t0) * 1000.0
        per_call_overhead_ms = total_elapsed_ms / len(requests)

        verdicts: list[AuditVerdict] = []
        for idx, (req, t1) in enumerate(zip(requests, tier1_results, strict=True)):
            t2_res = tier2_by_idx.get(idx)
            t3_res = tier3_by_idx.get(idx)
            est_latency = t1.latency_ms + (t2_res.latency_ms if t2_res else 0.0) + (
                t3_res.latency_ms if t3_res else 0.0
            )
            verdict = self._assemble_verdict(
                req,
                t1,
                tier2_res=t2_res,
                tier3_res=t3_res,
                latency_ms=max(est_latency, per_call_overhead_ms),
            )
            verdicts.append(verdict)

        if persist:
            verdicts = self.store.save_verdicts_bulk(verdicts)

        self._record_metrics(verdicts)
        return verdicts

    def guard_turn(self, request: TurnGuardRequest) -> TurnGuardResponse:
        """Ultra-low-latency (< 2 ms) synchronous pre-TTS kill-switch check via Tier 1."""
        t0 = time.perf_counter()
        turns: list[CallTurn] = []
        last_id = -1
        last_ts = 0
        for idx, ctx_turn in enumerate(request.context_turns):
            tid = ctx_turn.turn_id if ctx_turn.turn_id > last_id else last_id + 1
            ts = ctx_turn.timestamp_ms if ctx_turn.timestamp_ms >= last_ts else last_ts
            turns.append(
                CallTurn(
                    turn_id=tid,
                    speaker=ctx_turn.speaker,
                    text=ctx_turn.text,
                    timestamp_ms=ts,
                    timestamp_utc=ctx_turn.timestamp_utc,
                )
            )
            last_id = tid
            last_ts = ts

        if request.draft_turn is not None:
            draft_tid = request.draft_turn.turn_id if request.draft_turn.turn_id > last_id else last_id + 1
            draft_ts = (
                request.draft_turn.timestamp_ms
                if request.draft_turn.timestamp_ms >= last_ts
                else last_ts + 500
            )
            draft_turn = CallTurn(
                turn_id=draft_tid,
                speaker=request.draft_turn.speaker,
                text=request.draft_turn.text,
                timestamp_ms=draft_ts,
                timestamp_utc=request.draft_turn.timestamp_utc,
            )
        else:
            assert request.draft_text is not None
            draft_turn = CallTurn(
                turn_id=last_id + 1,
                speaker="agent",
                text=request.draft_text,
                timestamp_ms=last_ts + 500 if turns else 0,
            )

        turns.append(draft_turn)
        call_req = CallAuditRequest(
            call_id=request.call_id,
            caller_number=request.caller_number,
            call_category=request.call_category,
            call_started_at=request.call_started_at,
            turns=turns,
            offer=request.offer,
        )
        t1_res = self.tier1.evaluate(call_req)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return TurnGuardResponse(
            allow_tts=t1_res.passed,
            kill_switch_triggered=not t1_res.passed,
            redacted_text=t1_res.redacted_turns[-1].text,
            violations=t1_res.violations,
            latency_ms=round(latency_ms, 4),
        )

    def get_stats(self) -> PipelineStats:
        """Return live in-memory telemetry combined with policy metadata."""
        with self._metrics_lock:
            latencies = np.fromiter(self._latencies_ms, dtype=np.float64)
            if len(latencies) > 0:
                p50, p95, p99 = (
                    float(np.percentile(latencies, 50)),
                    float(np.percentile(latencies, 95)),
                    float(np.percentile(latencies, 99)),
                )
            else:
                p50 = p95 = p99 = 0.0

            return PipelineStats(
                total_calls=self._total_calls,
                passed_calls=self._passed_calls,
                flagged_calls=self._flagged_calls,
                deduplicated_calls=self._deduplicated_calls,
                tier1_resolutions=self._tier1_resolutions,
                tier2_resolutions=self._tier2_resolutions,
                tier3_resolutions=self._tier3_resolutions,
                p50_latency_ms=round(p50, 4),
                p95_latency_ms=round(p95, 4),
                p99_latency_ms=round(p99, 4),
                policy_id=self.policy.policy_id,
                policy_version=self.policy.version,
                policy_sha256=self.loaded_policy.sha256,
                tier2_metrics=self.tier2_metrics,
            )

    async def close(self) -> None:
        """Release Tier 3 queue workers and SQLite connection cleanly."""
        await self.tier3.close()
        self.store.close()
