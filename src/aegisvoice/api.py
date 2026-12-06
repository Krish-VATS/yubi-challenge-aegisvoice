"""Production FastAPI service for AegisVoice with 100 KB payload cap and JSON logging."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import Body, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from aegisvoice.config import Settings, get_settings
from aegisvoice.pipeline import AuditPipeline
from aegisvoice.schemas import (
    AuditVerdict,
    BatchAuditRequest,
    BatchAuditResponse,
    CallAuditRequest,
    CallRegulatoryCategory,
    CallTurn,
    ChainVerificationResult,
    OfferMetadata,
    PipelineStats,
    Severity,
    Speaker,
    TurnGuardRequest,
    TurnGuardResponse,
)

MAX_HTTP_PAYLOAD_BYTES = 100 * 1024  # 100 KB strict request size cap for single-call routes
MAX_BATCH_HTTP_PAYLOAD_BYTES = 1024 * 1024  # 1 MB cap for /v1/audit/batch
MAX_BATCH_BACKPRESSURE_ITEMS = 200
MAX_INFLIGHT_BATCHES = 4


class _JsonLogFormatter(logging.Formatter):
    """Structured JSON log formatter that never logs raw transcript content."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra_fields = getattr(record, "structured", None)
        if isinstance(extra_fields, dict):
            payload.update(extra_fields)
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def _configure_logger() -> logging.Logger:
    logger = logging.getLogger("aegisvoice.api")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(_JsonLogFormatter())
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger


_api_logger = _configure_logger()


class PayloadSizeLimitMiddleware(BaseHTTPMiddleware):
    """Rejects HTTP requests exceeding per-route byte limits before JSON deserialization."""

    def __init__(
        self,
        app: Any,
        max_bytes: int = MAX_HTTP_PAYLOAD_BYTES,
        batch_max_bytes: int = MAX_BATCH_HTTP_PAYLOAD_BYTES,
    ) -> None:
        super().__init__(app)
        self._max_bytes = max_bytes
        self._batch_max_bytes = batch_max_bytes

    def _limit_for_request(self, request: Request) -> int:
        if request.url.path == "/v1/audit/batch":
            return self._batch_max_bytes
        return self._max_bytes

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        limit = self._limit_for_request(request)
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > limit:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"Request payload exceeds {limit} byte limit"},
                    )
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header"})

        if request.method in ("POST", "PUT", "PATCH"):
            body = await request.body()
            if len(body) > limit:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"Request payload exceeds {limit} byte limit"},
                )

        return await call_next(request)


def _normalize_speaker(raw_role: Any) -> Speaker:
    role = str(raw_role or "agent").strip().lower()
    if role in ("assistant", "bot", "ai", "agent"):
        return "agent"
    if role in ("user", "caller", "customer", "human"):
        return "customer"
    if role == "system":
        return "system"
    return "agent"


def _normalize_provider_webhook(payload: dict[str, Any]) -> CallAuditRequest:
    """Normalize Vapi / Retell / Exotel style call-ended payloads into CallAuditRequest."""
    raw_call_id = payload.get("call_id") or payload.get("call_sid") or payload.get("id")
    if not raw_call_id:
        raise HTTPException(status_code=422, detail="Webhook payload missing call_id / call_sid / id")

    raw_turns = payload.get("turns") or payload.get("messages") or payload.get("transcript")
    if not isinstance(raw_turns, list) or not raw_turns:
        raise HTTPException(
            status_code=422, detail="Webhook payload must include non-empty turns/messages/transcript"
        )

    turns: list[CallTurn] = []
    last_ts = 0
    for idx, item in enumerate(raw_turns):
        if not isinstance(item, dict):
            raise HTTPException(status_code=422, detail=f"Invalid turn entry at index {idx}")
        text = item.get("text") or item.get("content") or item.get("message")
        if not isinstance(text, str) or not text.strip():
            continue
        raw_ts = item.get("timestamp_ms")
        if isinstance(raw_ts, int) and raw_ts >= last_ts:
            ts_ms = raw_ts
        else:
            ts_ms = last_ts + (1000 if turns else 0)
        last_ts = ts_ms
        turns.append(
            CallTurn(
                turn_id=len(turns),
                speaker=_normalize_speaker(item.get("speaker") or item.get("role")),
                text=text,
                timestamp_ms=ts_ms,
            )
        )

    if not turns:
        raise HTTPException(status_code=422, detail="Webhook payload produced zero non-empty turns")

    direction = str(payload.get("direction", "outbound")).strip().lower()
    channel: Literal["voice_inbound", "voice_outbound"] = (
        "voice_inbound" if direction in ("inbound", "voice_inbound") else "voice_outbound"
    )
    raw_category = str(payload.get("call_category", "service")).strip().lower()
    valid_categories: tuple[CallRegulatoryCategory, ...] = (
        "service",
        "transactional",
        "promotional",
        "collection",
    )
    call_category: CallRegulatoryCategory = (
        raw_category if raw_category in valid_categories else "service"  # type: ignore[assignment]
    )

    caller_number = payload.get("caller_number") or payload.get("from_number")
    started_at = payload.get("call_started_at") or payload.get("started_at")
    raw_offer = payload.get("offer")
    try:
        offer = OfferMetadata.model_validate(raw_offer) if raw_offer is not None else None
        return CallAuditRequest(
            call_id=str(raw_call_id),
            agent_id=str(payload.get("agent_id") or payload.get("assistant_id") or "voice_provider_agent"),
            channel=channel,
            caller_number=str(caller_number) if caller_number is not None else None,
            call_category=call_category,
            call_started_at=started_at,
            turns=turns,
            offer=offer,
        )
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()) from exc


def create_app(
    settings: Settings | None = None,
    *,
    pipeline: AuditPipeline | None = None,
) -> FastAPI:
    """Build and configure the FastAPI application."""
    runtime_settings = settings or get_settings()
    init_lock = asyncio.Lock()
    batch_semaphore = asyncio.Semaphore(MAX_INFLIGHT_BATCHES)

    async def _ensure_pipeline(target_app: FastAPI) -> AuditPipeline:
        existing: AuditPipeline | None = getattr(target_app.state, "pipeline", None)
        if existing is not None:
            return existing
        async with init_lock:
            existing = getattr(target_app.state, "pipeline", None)
            if existing is None:
                existing = pipeline or AuditPipeline(runtime_settings)
                target_app.state.pipeline = existing
            return existing

    @asynccontextmanager
    async def lifespan(target_app: FastAPI) -> AsyncIterator[None]:
        pipe = await _ensure_pipeline(target_app)
        try:
            yield
        finally:
            await pipe.close()

    app = FastAPI(
        title="AegisVoice Safety & Invariant Verification API",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.pipeline = pipeline
    app.state.settings = runtime_settings

    app.add_middleware(
        PayloadSizeLimitMiddleware,
        max_bytes=MAX_HTTP_PAYLOAD_BYTES,
        batch_max_bytes=MAX_BATCH_HTTP_PAYLOAD_BYTES,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "aegisvoice"}

    @app.get("/ready")
    async def ready(request: Request) -> dict[str, Any]:
        try:
            pipe = await _ensure_pipeline(request.app)
            valid, checked, _ = pipe.store.verify_chain_integrity()
            if not valid:
                raise HTTPException(status_code=503, detail="Audit ledger integrity check failed")
            return {
                "status": "ready",
                "policy_id": pipe.policy.policy_id,
                "policy_version": pipe.policy.version,
                "policy_sha256": pipe.loaded_policy.sha256,
                "checked_records": checked,
            }
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"Service not ready: {exc}") from exc

    @app.get("/metrics", response_class=PlainTextResponse)
    async def metrics(request: Request) -> PlainTextResponse:
        pipe = await _ensure_pipeline(request.app)
        stats = pipe.get_stats()
        lines = [
            "# HELP aegisvoice_calls_total Total calls processed by AegisVoice.",
            "# TYPE aegisvoice_calls_total counter",
            f"aegisvoice_calls_total {stats.total_calls}",
            "# HELP aegisvoice_calls_passed_total Calls passing all compliance tiers.",
            "# TYPE aegisvoice_calls_passed_total counter",
            f"aegisvoice_calls_passed_total {stats.passed_calls}",
            "# HELP aegisvoice_calls_flagged_total Calls flagged for compliance violations.",
            "# TYPE aegisvoice_calls_flagged_total counter",
            f"aegisvoice_calls_flagged_total {stats.flagged_calls}",
            "# HELP aegisvoice_deduplicated_calls_total Duplicate idempotent replays skipped.",
            "# TYPE aegisvoice_deduplicated_calls_total counter",
            f"aegisvoice_deduplicated_calls_total {stats.deduplicated_calls}",
            "# HELP aegisvoice_tier_resolutions_total Calls resolved per verification tier.",
            "# TYPE aegisvoice_tier_resolutions_total counter",
            f'aegisvoice_tier_resolutions_total{{tier="tier1"}} {stats.tier1_resolutions}',
            f'aegisvoice_tier_resolutions_total{{tier="tier2"}} {stats.tier2_resolutions}',
            f'aegisvoice_tier_resolutions_total{{tier="tier3"}} {stats.tier3_resolutions}',
            "# HELP aegisvoice_latency_ms_quantile Observed pipeline latency quantiles in ms.",
            "# TYPE aegisvoice_latency_ms_quantile gauge",
            f'aegisvoice_latency_ms_quantile{{quantile="0.5"}} {stats.p50_latency_ms}',
            f'aegisvoice_latency_ms_quantile{{quantile="0.95"}} {stats.p95_latency_ms}',
            f'aegisvoice_latency_ms_quantile{{quantile="0.99"}} {stats.p99_latency_ms}',
        ]
        if stats.tier2_metrics is not None:
            lines.extend(
                [
                    "# HELP aegisvoice_tier2_eval_f1 Out-of-sample Tier 2 F1 score.",
                    "# TYPE aegisvoice_tier2_eval_f1 gauge",
                    f"aegisvoice_tier2_eval_f1 {stats.tier2_metrics.f1:.6f}",
                    "# HELP aegisvoice_tier2_eval_roc_auc Out-of-sample Tier 2 ROC-AUC.",
                    "# TYPE aegisvoice_tier2_eval_roc_auc gauge",
                    f"aegisvoice_tier2_eval_roc_auc {stats.tier2_metrics.roc_auc:.6f}",
                ]
            )
        return PlainTextResponse(
            "\n".join(lines) + "\n",
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/v1/stats", response_model=PipelineStats)
    async def get_stats(request: Request) -> PipelineStats:
        pipe = await _ensure_pipeline(request.app)
        return pipe.get_stats()

    @app.get("/v1/policy")
    async def get_policy(request: Request) -> dict[str, Any]:
        pipe = await _ensure_pipeline(request.app)
        return {
            "policy_id": pipe.policy.policy_id,
            "version": pipe.policy.version,
            "sha256": pipe.loaded_policy.sha256,
            "source_path": pipe.loaded_policy.source_path,
            "loaded_at_utc": pipe.loaded_policy.loaded_at_utc.isoformat(),
            "policy": pipe.policy.model_dump(mode="json"),
        }

    @app.post("/v1/audit/call", response_model=AuditVerdict)
    async def audit_call(payload: CallAuditRequest, request: Request) -> AuditVerdict:
        pipe = await _ensure_pipeline(request.app)
        verdict = await pipe.audit_call(payload, persist=True)
        _api_logger.info(
            "call_audited",
            extra={
                "structured": {
                    "event": "call_audited",
                    "call_id": verdict.call_id,
                    "status": verdict.status,
                    "severity": verdict.severity,
                    "resolved_by_tier": verdict.resolved_by_tier,
                    "deduplicated": verdict.deduplicated,
                    "latency_ms": verdict.latency_ms,
                }
            },
        )
        return verdict

    @app.post("/v1/audit/batch", response_model=BatchAuditResponse)
    async def audit_batch(payload: BatchAuditRequest, request: Request) -> BatchAuditResponse:
        if len(payload.calls) > MAX_BATCH_BACKPRESSURE_ITEMS:
            raise HTTPException(
                status_code=429,
                detail=(
                    f"Batch exceeds backpressure limit of {MAX_BATCH_BACKPRESSURE_ITEMS} calls"
                ),
                headers={"Retry-After": "1"},
            )

        if batch_semaphore.locked():
            raise HTTPException(
                status_code=429,
                detail="Batch queue saturated; retry shortly",
                headers={"Retry-After": "1"},
            )

        pipe = await _ensure_pipeline(request.app)
        t0 = time.perf_counter()
        async with batch_semaphore:
            verdicts = await pipe.audit_batch(payload.calls, persist=True)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        passed = sum(1 for v in verdicts if v.status == "PASS")
        flagged = len(verdicts) - passed
        _api_logger.info(
            "batch_audited",
            extra={
                "structured": {
                    "event": "batch_audited",
                    "batch_size": len(verdicts),
                    "passed": passed,
                    "flagged": flagged,
                    "elapsed_ms": round(elapsed_ms, 4),
                }
            },
        )
        return BatchAuditResponse(
            total=len(verdicts),
            passed=passed,
            flagged=flagged,
            elapsed_ms=round(elapsed_ms, 4),
            verdicts=verdicts,
        )

    @app.get("/v1/audit/calls", response_model=list[AuditVerdict])
    async def list_audit_calls(
        request: Request,
        status: Literal["PASS", "FLAGGED"] | None = Query(default=None),
        severity: Severity | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=500),
    ) -> list[AuditVerdict]:
        pipe = await _ensure_pipeline(request.app)
        return pipe.store.get_recent_verdicts(status=status, severity=severity, limit=limit)

    @app.get("/v1/audit/verify-chain", response_model=ChainVerificationResult)
    async def verify_chain(request: Request) -> ChainVerificationResult:
        pipe = await _ensure_pipeline(request.app)
        valid, checked, message = pipe.store.verify_chain_integrity()
        return ChainVerificationResult(valid=valid, checked_records=checked, message=message)

    @app.post("/v1/guard/turn", response_model=TurnGuardResponse)
    async def guard_turn(payload: TurnGuardRequest, request: Request) -> TurnGuardResponse:
        pipe = await _ensure_pipeline(request.app)
        res = pipe.guard_turn(payload)
        _api_logger.info(
            "turn_guarded",
            extra={
                "structured": {
                    "event": "turn_guarded",
                    "call_id": payload.call_id,
                    "allow_tts": res.allow_tts,
                    "kill_switch_triggered": res.kill_switch_triggered,
                    "latency_ms": res.latency_ms,
                }
            },
        )
        return res

    @app.post("/v1/webhooks/voice-provider", response_model=AuditVerdict)
    async def voice_provider_webhook(
        request: Request,
        payload: dict[str, Any] = Body(...),
    ) -> AuditVerdict:
        pipe = await _ensure_pipeline(request.app)
        normalized_req = _normalize_provider_webhook(payload)
        verdict = await pipe.audit_call(normalized_req, persist=True)
        _api_logger.info(
            "webhook_audited",
            extra={
                "structured": {
                    "event": "webhook_audited",
                    "provider": str(payload.get("provider", "generic")),
                    "call_id": verdict.call_id,
                    "status": verdict.status,
                    "resolved_by_tier": verdict.resolved_by_tier,
                    "deduplicated": verdict.deduplicated,
                }
            },
        )
        return verdict

    frontend_dist = Path("frontend/dist")
    if frontend_dist.is_dir():
        app.mount("/", StaticFiles(directory=str(frontend_dist), html=True), name="frontend")

    return app


app = create_app()
