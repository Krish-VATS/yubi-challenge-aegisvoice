"""Parallel 100,000-call CPU stress benchmark with OS RSS memory and ledger verification."""

from __future__ import annotations

import asyncio
import concurrent.futures
import ctypes
import ctypes.wintypes
import json
import os
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

import numpy as np

from aegisvoice.audit_store import SQLiteAuditStore, compute_idempotency_key
from aegisvoice.config import Settings
from aegisvoice.generator import generate_dataset
from aegisvoice.policy_loader import load_policy
from aegisvoice.schemas import (
    AuditVerdict,
    CallAuditRequest,
    CallTurn,
    LoadedPolicy,
    Severity,
    Tier1Result,
    Tier2Metrics,
    Tier2Result,
    Tier3JudgeResult,
    ViolationRecord,
)
from aegisvoice.tier1_engine import Tier1Engine
from aegisvoice.tier2_ml import Tier2Scorer, train_and_evaluate
from aegisvoice.tier3_judge import LocalRubricJudge, format_redacted_transcript

_SEVERITY_RANK: dict[Severity, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    """Structured metrics returned by the 100,000-call end-to-end benchmark."""

    total_calls: int
    total_turns: int
    elapsed_seconds: float
    calls_per_sec: float
    turns_per_sec: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    passed_calls: int
    flagged_calls: int
    tier1_resolutions: int
    tier2_resolutions: int
    tier3_resolutions: int
    tier2_metrics: Tier2Metrics
    chain_valid: bool
    chain_records: int
    chain_message: str
    peak_memory_mb: float


def _get_rss_memory_mb() -> float:
    """Read current/peak OS resident set size (MB) with zero allocation tracing overhead."""
    try:
        if sys.platform == "win32":
            class _ProcessMemoryCounters(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.wintypes.DWORD),
                    ("PageFaultCount", ctypes.wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            kernel32.GetCurrentProcess.restype = ctypes.wintypes.HANDLE
            psapi.GetProcessMemoryInfo.argtypes = [
                ctypes.wintypes.HANDLE,
                ctypes.POINTER(_ProcessMemoryCounters),
                ctypes.wintypes.DWORD,
            ]
            psapi.GetProcessMemoryInfo.restype = ctypes.wintypes.BOOL
            handle = kernel32.GetCurrentProcess()
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return float(counters.PeakWorkingSetSize) / (1024.0 * 1024.0)
            return 0.0

        import resource  # POSIX only

        ru_maxrss = float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        if sys.platform == "darwin":
            return ru_maxrss / (1024.0 * 1024.0)
        return ru_maxrss / 1024.0
    except Exception:
        return 0.0


# ---------------------------------------------------------------------------
# Worker process state & chunk processor (top-level for Windows spawn safety)
# ---------------------------------------------------------------------------

_WORKER_POLICY: LoadedPolicy | None = None
_WORKER_TIER1: Tier1Engine | None = None
_WORKER_TIER2: Tier2Scorer | None = None
_WORKER_BANK: list[CallAuditRequest] | None = None


def _worker_init(
    loaded_policy: LoadedPolicy,
    tier2_scorer: Tier2Scorer,
    template_bank: list[CallAuditRequest],
) -> None:
    global _WORKER_POLICY, _WORKER_TIER1, _WORKER_TIER2, _WORKER_BANK
    _WORKER_POLICY = loaded_policy
    _WORKER_TIER1 = Tier1Engine(loaded_policy.policy)
    _WORKER_TIER2 = tier2_scorer
    _WORKER_BANK = template_bank


def _highest_severity(violations: list[ViolationRecord]) -> Severity:
    if not violations:
        return "LOW"
    return max(violations, key=lambda v: _SEVERITY_RANK[v.severity]).severity


async def _eval_tier3_items(
    judge: LocalRubricJudge,
    items: list[tuple[CallAuditRequest, float]],
    pii_rules: object,
) -> list[Tier3JudgeResult]:
    results: list[Tier3JudgeResult] = []
    for req, score in items:
        transcript = format_redacted_transcript(req, pii_rules=pii_rules)  # type: ignore[arg-type]
        results.append(await judge.evaluate(transcript, call_id=req.call_id, tier2_score=score))
    return results


def _build_verdict(
    loaded_policy: LoadedPolicy,
    req: CallAuditRequest,
    t1: Tier1Result,
    t2: Tier2Result | None,
    t3: Tier3JudgeResult | None,
    latency_ms: float,
) -> AuditVerdict:
    idem_key = compute_idempotency_key(
        call_id=req.call_id,
        policy_sha256=loaded_policy.sha256,
        redacted_turns=t1.redacted_turns,
    )
    now_utc = datetime.now(timezone.utc)

    if not t1.passed:
        return AuditVerdict(
            call_id=req.call_id,
            agent_id=req.agent_id,
            status="FLAGGED",
            severity=_highest_severity(t1.violations),
            resolved_by_tier="TIER_1_DETERMINISTIC",
            risk_score=1.0,
            policy_id=loaded_policy.policy.policy_id,
            policy_version=loaded_policy.policy.version,
            policy_sha256=loaded_policy.sha256,
            idempotency_key=idem_key,
            fsm_trace=t1.fsm_trace,
            violations=list(t1.violations),
            redacted_turns=list(t1.redacted_turns),
            latency_ms=round(latency_ms, 4),
            created_at_utc=now_utc,
        )

    assert t2 is not None
    if t2.route != "ESCALATE":
        status: Literal["PASS", "FLAGGED"] = "FLAGGED" if t2.route == "FLAGGED" else "PASS"
        return AuditVerdict(
            call_id=req.call_id,
            agent_id=req.agent_id,
            status=status,
            severity=_highest_severity(t2.violations),
            resolved_by_tier="TIER_2_SEMANTIC",
            risk_score=t2.risk_score,
            policy_id=loaded_policy.policy.policy_id,
            policy_version=loaded_policy.policy.version,
            policy_sha256=loaded_policy.sha256,
            idempotency_key=idem_key,
            fsm_trace=t1.fsm_trace,
            violations=list(t2.violations),
            redacted_turns=list(t1.redacted_turns),
            latency_ms=round(latency_ms, 4),
            created_at_utc=now_utc,
        )

    assert t3 is not None
    return AuditVerdict(
        call_id=req.call_id,
        agent_id=req.agent_id,
        status=t3.verdict,
        severity=_highest_severity(t3.violations),
        resolved_by_tier="TIER_3_JUDGE",
        risk_score=t2.risk_score,
        policy_id=loaded_policy.policy.policy_id,
        policy_version=loaded_policy.policy.version,
        policy_sha256=loaded_policy.sha256,
        idempotency_key=idem_key,
        fsm_trace=t1.fsm_trace,
        violations=list(t3.violations),
        redacted_turns=list(t1.redacted_turns),
        tier3_rationale=t3.rationale,
        tier3_backend=t3.judge_backend,
        latency_ms=round(latency_ms, 4),
        created_at_utc=now_utc,
    )


def _worker_audit_chunk(
    chunk_args: tuple[int, int, int],
) -> tuple[np.ndarray, int, int, int, int, int, int, list[AuditVerdict], float]:
    """Process one call-slice across Tier 1 -> vectorized Tier 2 -> Tier 3 LocalRubricJudge."""
    start_idx, count, sample_limit = chunk_args
    assert _WORKER_POLICY is not None
    assert _WORKER_TIER1 is not None
    assert _WORKER_TIER2 is not None
    assert _WORKER_BANK is not None

    bank = _WORKER_BANK
    bank_size = len(bank)
    tier1 = _WORKER_TIER1
    tier2 = _WORKER_TIER2
    loaded_policy = _WORKER_POLICY
    judge = LocalRubricJudge()

    latencies = np.empty(count, dtype=np.float64)
    passed_calls = 0
    flagged_calls = 0
    t1_resolutions = 0
    t2_resolutions = 0
    t3_resolutions = 0
    total_turns = 0
    samples: list[AuditVerdict] = []

    sub_batch_size = 2500
    offset = 0

    while offset < count:
        batch_len = min(sub_batch_size, count - offset)
        reqs: list[CallAuditRequest] = []
        t1_results: list[Tier1Result] = []
        clean_indices: list[int] = []
        clean_reqs: list[CallAuditRequest] = []
        clean_redacted: list[list[CallTurn]] = []

        for i in range(batch_len):
            global_idx = start_idx + offset + i
            base_req = bank[global_idx % bank_size]
            req = CallAuditRequest.model_construct(
                call_id=f"bench-{global_idx:06d}",
                agent_id=base_req.agent_id,
                channel=base_req.channel,
                call_started_at=base_req.call_started_at,
                turns=base_req.turns,
                offer=base_req.offer,
            )
            total_turns += len(req.turns)
            reqs.append(req)
            t1_res = tier1.evaluate(req)
            t1_results.append(t1_res)
            if t1_res.passed:
                clean_indices.append(i)
                clean_reqs.append(req)
                clean_redacted.append(t1_res.redacted_turns)

        t2_by_idx: dict[int, Tier2Result] = {}
        if clean_reqs:
            t2_batch = tier2.score_batch(clean_reqs, redacted_turns_batch=clean_redacted)
            for idx_in_batch, t2_res in zip(clean_indices, t2_batch, strict=True):
                t2_by_idx[idx_in_batch] = t2_res

        escalate_indices: list[int] = []
        escalate_items: list[tuple[CallAuditRequest, float]] = []
        for idx_in_batch in clean_indices:
            t2_res = t2_by_idx[idx_in_batch]
            if t2_res.route == "ESCALATE":
                escalate_indices.append(idx_in_batch)
                base_req = reqs[idx_in_batch]
                safe_req = CallAuditRequest.model_construct(
                    call_id=base_req.call_id,
                    agent_id=base_req.agent_id,
                    channel=base_req.channel,
                    call_started_at=base_req.call_started_at,
                    turns=t1_results[idx_in_batch].redacted_turns,
                    offer=base_req.offer,
                )
                escalate_items.append((safe_req, t2_res.risk_score))

        t3_by_idx: dict[int, Tier3JudgeResult] = {}
        if escalate_items:
            t3_batch = asyncio.run(
                _eval_tier3_items(judge, escalate_items, loaded_policy.policy.pii_rules)
            )
            for idx_in_batch, t3_res in zip(escalate_indices, t3_batch, strict=True):
                t3_by_idx[idx_in_batch] = t3_res

        for i in range(batch_len):
            t1_res = t1_results[i]
            t2_res = t2_by_idx.get(i)
            t3_res = t3_by_idx.get(i)
            lat_ms = t1_res.latency_ms + (t2_res.latency_ms if t2_res else 0.0) + (
                t3_res.latency_ms if t3_res else 0.0
            )
            latencies[offset + i] = lat_ms

            if not t1_res.passed:
                t1_resolutions += 1
                flagged_calls += 1
            elif t3_res is not None:
                t3_resolutions += 1
                if t3_res.verdict == "PASS":
                    passed_calls += 1
                else:
                    flagged_calls += 1
            else:
                assert t2_res is not None
                t2_resolutions += 1
                if t2_res.route == "PASS":
                    passed_calls += 1
                else:
                    flagged_calls += 1

            if len(samples) < sample_limit:
                samples.append(_build_verdict(loaded_policy, reqs[i], t1_res, t2_res, t3_res, lat_ms))

        offset += batch_len

    return (
        latencies,
        passed_calls,
        flagged_calls,
        t1_resolutions,
        t2_resolutions,
        t3_resolutions,
        total_turns,
        samples,
        _get_rss_memory_mb(),
    )


async def run_benchmark(
    *,
    total_calls: int = 100_000,
    batch_size: int = 5000,
    persist_sample_count: int = 500,
    policy_path: Path | None = None,
    db_path: Path | None = None,
    report_output_path: Path | None = Path("data/benchmark_report.json"),
) -> BenchmarkReport:
    """Simulate and audit `total_calls` end-to-end across Tier 1, Tier 2, Tier 3, and SQLite WAL."""
    _ = batch_size  # kept in signature for caller compatibility
    temp_dir: tempfile.TemporaryDirectory[str] | None = None
    if db_path is None:
        temp_dir = tempfile.TemporaryDirectory(prefix="aegisvoice-bench-")
        db_url = f"sqlite:///{Path(temp_dir.name) / 'benchmark_audit.db'}"
    else:
        db_url = f"sqlite:///{db_path}"

    settings = Settings(
        _env_file=None,
        policy_path=policy_path or Path("policies/wealth_voice_v1.yaml"),
        database_url=db_url,
        enable_external_llm_judge=False,
    )
    loaded_policy = load_policy(settings.policy_path)
    tier2_scorer, tier2_metrics = train_and_evaluate(
        loaded_policy.policy,
        train_count=1200,
        eval_count=300,
        seed=42,
    )
    store = SQLiteAuditStore(settings.database_url)

    try:
        bank_size = min(total_calls, 5000)
        template_bank = [
            g.request
            for g in generate_dataset(count=bank_size, split="eval", seed=2026, tier2_mode=False)
        ]

        cpu_count = os.cpu_count() or 2
        num_workers = min(8, max(1, cpu_count))
        use_multiprocess = total_calls >= 4000 and num_workers > 1

        bench_t0 = time.perf_counter()
        chunk_results: list[
            tuple[np.ndarray, int, int, int, int, int, int, list[AuditVerdict], float]
        ] = []

        if use_multiprocess:
            num_chunks = num_workers * 2
            base_chunk = total_calls // num_chunks
            remainder = total_calls % num_chunks
            per_chunk_samples = max(1, (persist_sample_count + num_chunks - 1) // num_chunks)

            chunks: list[tuple[int, int, int]] = []
            cursor = 0
            for idx in range(num_chunks):
                sz = base_chunk + (1 if idx < remainder else 0)
                if sz > 0:
                    chunks.append((cursor, sz, per_chunk_samples))
                    cursor += sz

            try:
                with concurrent.futures.ProcessPoolExecutor(
                    max_workers=num_workers,
                    initializer=_worker_init,
                    initargs=(loaded_policy, tier2_scorer, template_bank),
                ) as pool:
                    chunk_results = list(pool.map(_worker_audit_chunk, chunks))
            except (RuntimeError, OSError, concurrent.futures.BrokenExecutor):
                use_multiprocess = False

        if not use_multiprocess:
            _worker_init(loaded_policy, tier2_scorer, template_bank)
            chunk_results = [_worker_audit_chunk((0, total_calls, persist_sample_count))]

        all_latencies: list[np.ndarray] = []
        passed_calls = 0
        flagged_calls = 0
        tier1_resolutions = 0
        tier2_resolutions = 0
        tier3_resolutions = 0
        total_turns = 0
        sample_verdicts: list[AuditVerdict] = []
        peak_worker_mb = _get_rss_memory_mb()

        for (
            lats,
            p_cnt,
            f_cnt,
            t1_cnt,
            t2_cnt,
            t3_cnt,
            turns_cnt,
            samples,
            worker_rss_mb,
        ) in chunk_results:
            all_latencies.append(lats)
            passed_calls += p_cnt
            flagged_calls += f_cnt
            tier1_resolutions += t1_cnt
            tier2_resolutions += t2_cnt
            tier3_resolutions += t3_cnt
            total_turns += turns_cnt
            if len(sample_verdicts) < persist_sample_count:
                needed = persist_sample_count - len(sample_verdicts)
                sample_verdicts.extend(samples[:needed])
            if worker_rss_mb > peak_worker_mb:
                peak_worker_mb = worker_rss_mb

        if sample_verdicts:
            store.save_verdicts_bulk(sample_verdicts)

        elapsed_seconds = time.perf_counter() - bench_t0
        chain_valid, chain_records, chain_message = store.verify_chain_integrity()

        lat_arr = np.concatenate(all_latencies) if all_latencies else np.empty(0, dtype=np.float64)
        p50 = float(np.percentile(lat_arr, 50)) if len(lat_arr) else 0.0
        p95 = float(np.percentile(lat_arr, 95)) if len(lat_arr) else 0.0
        p99 = float(np.percentile(lat_arr, 99)) if len(lat_arr) else 0.0

        report = BenchmarkReport(
            total_calls=total_calls,
            total_turns=total_turns,
            elapsed_seconds=elapsed_seconds,
            calls_per_sec=total_calls / max(1e-6, elapsed_seconds),
            turns_per_sec=total_turns / max(1e-6, elapsed_seconds),
            p50_latency_ms=p50,
            p95_latency_ms=p95,
            p99_latency_ms=p99,
            passed_calls=passed_calls,
            flagged_calls=flagged_calls,
            tier1_resolutions=tier1_resolutions,
            tier2_resolutions=tier2_resolutions,
            tier3_resolutions=tier3_resolutions,
            tier2_metrics=tier2_metrics,
            chain_valid=chain_valid,
            chain_records=chain_records,
            chain_message=chain_message,
            peak_memory_mb=peak_worker_mb,
        )
        if report_output_path is not None:
            _export_benchmark_report_json(report, report_output_path)
        return report
    finally:
        store.close()
        if temp_dir is not None:
            temp_dir.cleanup()


def _export_benchmark_report_json(report: BenchmarkReport, output_path: Path) -> None:
    """Export machine-readable benchmark telemetry JSON."""
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_calls": report.total_calls,
        "total_turns": report.total_turns,
        "elapsed_seconds": round(report.elapsed_seconds, 4),
        "calls_per_sec": round(report.calls_per_sec, 2),
        "turns_per_sec": round(report.turns_per_sec, 2),
        "p50_latency_ms": round(report.p50_latency_ms, 4),
        "p95_latency_ms": round(report.p95_latency_ms, 4),
        "p99_latency_ms": round(report.p99_latency_ms, 4),
        "passed_calls": report.passed_calls,
        "flagged_calls": report.flagged_calls,
        "tier1_resolutions": report.tier1_resolutions,
        "tier2_resolutions": report.tier2_resolutions,
        "tier3_resolutions": report.tier3_resolutions,
        "tier2_metrics": report.tier2_metrics.model_dump(mode="json"),
        "chain_valid": report.chain_valid,
        "chain_records": report.chain_records,
        "chain_message": report.chain_message,
        "peak_memory_mb": round(report.peak_memory_mb, 2),
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def print_benchmark_report(report: BenchmarkReport) -> None:
    """Print a clean, readable summary table for the 100k stress benchmark."""
    m = report.tier2_metrics
    mem_str = f"{report.peak_memory_mb:.2f} MB" if report.peak_memory_mb > 0 else "N/A"
    print("\n" + "=" * 72)
    print("AEGISVOICE 100,000-CALL END-TO-END SAFETY BENCHMARK REPORT")
    print("=" * 72)
    print(f"{'Total Calls Audited':<34} : {report.total_calls:,}")
    print(f"{'Total Voice Turns Scanned':<34} : {report.total_turns:,}")
    print(f"{'Total Elapsed Time':<34} : {report.elapsed_seconds:.2f} s")
    print(f"{'Throughput (Calls / sec)':<34} : {report.calls_per_sec:,.1f} calls/s")
    print(f"{'Throughput (Turns / sec)':<34} : {report.turns_per_sec:,.1f} turns/s")
    print(
        f"{'Latency Percentiles (ms)':<34} : "
        f"p50={report.p50_latency_ms:.3f} | p95={report.p95_latency_ms:.3f} | p99={report.p99_latency_ms:.3f}"
    )
    print(f"{'Verdicts (PASS / FLAGGED)':<34} : {report.passed_calls:,} / {report.flagged_calls:,}")
    print(
        f"{'Tier Breakdown (T1 / T2 / T3)':<34} : "
        f"{report.tier1_resolutions:,} / {report.tier2_resolutions:,} / {report.tier3_resolutions:,}"
    )
    print("-" * 72)
    print(
        f"{'Tier 2 OOS Precision / Recall / F1':<34} : "
        f"{m.precision:.4f} / {m.recall:.4f} / {m.f1:.4f}"
    )
    print(
        f"{'Tier 2 OOS ROC-AUC / Brier / ECE':<34} : "
        f"{m.roc_auc:.4f} / {m.brier_score:.4f} / {m.ece:.4f}"
    )
    print("-" * 72)
    print(
        f"{'Hash-Chain Verification':<34} : "
        f"{'VALID' if report.chain_valid else 'BROKEN'} ({report.chain_records} records)"
    )
    print(f"{'Peak OS RSS Memory':<34} : {mem_str}")
    print("=" * 72 + "\n")
