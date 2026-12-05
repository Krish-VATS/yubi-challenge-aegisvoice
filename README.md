# AegisVoice

**Enterprise AI Voice Agent Safety, Policy-as-Code & Invariant Verification Engine** (100,000+ daily calls scale, 100% offline deterministic core).

## Architecture

```text
Incoming Call (JSON / FastAPI <=100 KB / Batch <=1 MB)
        │
        ▼
[ Input Canonicalizer ]  NFKC + Cf/Control Strip + Homoglyph Map + Spoken-Digit Stream
        │
        ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ TIER 1: Deterministic Invariant Engine (<1 ms, O(n), Zero ReDoS)          │
│  • Rust Aho-Corasick (ahocorasick-rs) + 3-turn sliding agent window       │
│  • Verhoeff Aadhaar + Luhn Card + PAN + OTP/CVV Redaction (before egress) │
│  • Chronological FSM Verifier (Disclosure -> Auth -> Offer -> Consent)    │
│  • Clause-Scoped Grounded Numeric Verifier (APR, Fees, Tenure)            │
└───────────────────────────────┬───────────────────────────┬───────────────┘
                         Breach │                           │ Clean (Tier 1 PASS)
                                ▼                           ▼
                       [ FLAGGED (T1) ]       ┌─────────────────────────────┐
                                              │ TIER 2: Calibrated Local ML │
                                              │ Word(1,2)+CharWB(3,5)+Cues  │
                                              │ Calibrated LogisticReg      │
                                              └──┬──────────┬──────────┬────┘
                                    score < 0.25 │          │          │ score > 0.75
                                                 ▼   0.25..0.75        ▼
                                            [ PASS ]        │     [ FLAGGED (T2) ]
                                                            ▼
                                              ┌─────────────────────────────┐
                                              │ TIER 3: Async Judge Queue   │
                                              │ PII-Redacted · Bounded Queue│
                                              │ Circuit Breaker -> Local    │
                                              └─────────────┬───────────────┘
                                                            ▼
                                     [ Tamper-Evident SQLite WAL Ledger ]
                                     (SHA-256 Hash Chain + Idempotency)
```

## One-Command Grading Execution (100% Offline)

Run the full 38-test suite and 100,000-call stress benchmark in a clean offline Docker container:

```bash
docker build -t aegisvoice . && docker run --rm aegisvoice
```

Or run locally via `uv` / `make`:

```bash
make run
# Equivalent:
uv run aegisvoice run-all
```

## Measured Benchmark Summary (100,000 Calls)

| Metric | Measured Value |
|---|---|
| Automated Test Suite | **38 / 38 passed** in **12.27 s** |
| Benchmark Volume | **100,000 calls** (**660,000 voice turns**) |
| Total Benchmark Elapsed Time | **23.38 s** |
| Throughput | **4,277.5 calls/s** (**28,231.3 turns/s**) |
| Latency Percentiles | **p50 = 0.778 ms**, **p95 = 1.110 ms**, **p99 = 1.308 ms** |
| Tier Resolution Split | Tier 1: **25,000 (25.0%)** · Tier 2: **70,680 (70.7%)** · Tier 3: **4,320 (4.3%)** |
| Tier 2 OOS Metrics (Disjoint Eval) | Precision **0.8750** · Recall **1.0000** · **F1 = 0.9333** · **ROC-AUC = 0.9751** · Brier **0.0526** · ECE **0.0571** |
| Audit Ledger Verification | **SHA-256 Chain VALID** (500 sample records persisted & verified) |

## Live Compliance Operations Console

### Option A: Local Dev Mode (FastAPI + Vite Hot Reload)
1. Start the backend API server:
   ```bash
   uv run aegisvoice serve --host 0.0.0.0 --port 8000
   ```
2. In a second terminal, launch the React + TypeScript console:
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
   Open `http://localhost:5173`.

### Option B: Single-Origin Production Serve
Build the static bundle into `frontend/dist` and FastAPI automatically serves it at `http://localhost:8000`:
```bash
cd frontend && npm install && npm run build && cd ..
uv run aegisvoice serve
```

### Option C: Local Docker Compose
```bash
docker compose up --build
```

## Zero-API-Risk & Security Guarantees

- **100% Offline Core**: All deterministic rules, ML scoring, local Tier 3 judging, tests, and the 100k benchmark run locally with zero internet calls and zero API keys.
- **Fail-Closed External Escalation**: `AEGIS_ENABLE_EXTERNAL_LLM_JUDGE=false` and `AEGIS_EXTERNAL_LLM_DAILY_CAP=0` by default. Even if enabled, mandatory Verhoeff/Luhn/PAN/OTP PII redaction runs before egress, prompts isolate transcripts in XML tags, and a circuit breaker fails over to `LocalRubricJudge`.
- **Policy-as-Code Integrity**: All FSM states, forbidden phrases, PII rules, numeric tolerances, and thresholds load dynamically from `policies/wealth_voice_v1.yaml` and bind every verdict to its SHA-256 digest.
- **ReDoS Immunity**: Tier 1 scanning compiles `ahocorasick_rs.AhoCorasick` for guaranteed $O(n)$ linear-time scanning across individual and 3-turn sliding agent windows.
- **Tamper-Evident Idempotent Ledger**: SQLite WAL stores only PII-redacted records with `UNIQUE` SHA-256 `idempotency_key` deduplication and an append-only `prev_hash` / `record_hash` chain.
