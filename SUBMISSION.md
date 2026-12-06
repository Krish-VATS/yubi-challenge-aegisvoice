Submission Header: Problem 4 - AI Voice Agent Safety & Invariant Verification
Candidate Name: Krish Sharma
Institution & Roll Identifier: Vellore Institute of Technology, Bhopal | 23BAI10734
GitHub Repository Link: https://github.com/Krish-VATS/yubi-challenge-aegisvoice
Target Commit Hash: Frozen HEAD commit on main (submitted via campus coordinator)

## 1. Problem Definition
Autonomous voice agents in regulated Indian wealth management operate at 100,000+ daily calls where a single missed disclosure, hallucinated APR, PII leak, or off-hours collection call creates severe regulatory liability. Pure LLM-as-a-judge auditing fails at scale due to probabilistic blind spots, prompt injection, raw PII egress risk, and high API latency/cost. AegisVoice enforces deterministic regulatory invariants first, applies calibrated local ML for subtle semantic drift, and reserves bounded escalation strictly for ambiguous calls.

## 2. Solution Approach & Use Case
Compliance teams operate AegisVoice across two flows:
1. **Inline Pre-TTS Guard (`POST /v1/guard/turn`):** Intercepts draft agent turns before speech synthesis, triggering a sub-2 ms kill-switch on hard breaches or PII leaks.
2. **Post-Call Batch & Webhook Auditing (`POST /v1/audit/call`, `/batch`, `/v1/webhooks/voice-provider`):** Executes the 3-tier cascade and persists redacted verdicts to a tamper-evident ledger.
**Trade-Off:** Rejecting pure LLM evaluation trades zero-shot slang flexibility for 100% deterministic invariant enforcement, sub-2 ms p99 latency, and zero raw PII egress.

## 3. User Interface Design
The React/TypeScript **Compliance Operations Console** (served by FastAPI on `/`) provides an Executive KPI & Tier Cascade bar with a **50-Call Traffic Burst** simulator; an **Interactive Adversarial Sandbox** with 8 presets and a live **Turn-by-Turn Pre-TTS Kill-Switch** demo showing visual 4-step FSM timelines (`Disclosure -> Auth -> Terms -> Consent`) and redacted transcripts; a searchable **Audited Calls Triage Ledger**; and live **Verify Audit Chain** and **Active Policy Spec** drawers.

## 4. System Architecture & Technical Approach
Rules load declaratively from SHA-256-versioned YAML (`policies/wealth_voice_v1.yaml`).
- **Stage 0 (Edge & Canonicalizer):** Pydantic v2 rejects `NaN`/`Inf` rates and oversized payloads. Unicode NFKC normalization strips zero-width characters, maps Cyrillic/Greek homoglyphs to ASCII, and converts spoken digits into span-tracked streams.
- **Tier 1 (Deterministic Engine):** Rust Aho-Corasick scans single turns and 3-turn sliding windows in $O(n)$ time (ReDoS-free). Verhoeff (Aadhaar), Luhn (cards), and PAN/OTP scanners redact PII before storage or egress. A temporal FSM enforces call-stage ordering; a clause-aware numeric verifier checks quoted APRs/fees against `OfferMetadata`; and India BFSI invariants enforce TRAI 1600/140 numbering, RBI 08:00–19:00 IST collection windows, DPDP immediate opt-out, and human handoff.
- **Tier 2 (Calibrated Local ML):** An offline scikit-learn TF-IDF (`word` + `char_wb` n-grams for ASR noise) + calibrated linear classifier scores calls passing Tier 1 (`<0.25` PASS, `>0.75` FLAGGED, `0.25–0.75` ESCALATE).
- **Tier 3 & Ledger:** Ambiguous calls enter a bounded async queue with circuit-breaker fallback (`LocalRubricJudge` offline by default) and persist to SQLite (WAL) with `UNIQUE` SHA-256 `idempotency_key` and append-only `prev_hash`/`record_hash` chaining.

## 5. Invariants, Concurrency & Edge Conditions
Guaranteed invariants: zero missed Tier 1 breaches, strict FSM ordering, zero raw PII persisted/egressed, idempotent deduplication (verified under 50x concurrent identical calls), and hash-chain tamper detection (mutation/deletion). Adversarial tests cover spoken Aadhaar, homoglyphs, split-turn evasion, prompt injection, ReDoS timing, and 100 randomized Unicode `Hypothesis` fuzz cases verifying crash-freedom and deterministic replay.

## 6. Empirical Benchmarks & Performance Metrics
**Environment:** Python 3.12.13, Windows CPU (`ProcessPoolExecutor`), 100% offline seeded evaluation with strictly disjoint train/eval phrasing pools.
- **Tests:** 50/50 passed in **21.23 s** (unit, BFSI v2, adversarial, concurrency, Hypothesis fuzz).
- **100,000 Calls (660,000 turns):** **28.29 s** (**3,534.4 calls/s**, **23,327.1 turns/s**), a **19.2x speedup** over the 542.72 s single-core `tracemalloc` baseline; Peak OS RSS: **262.32 MB**.
- **Latency:** **p50 = 1.190 ms**, **p95 = 1.463 ms**, **p99 = 1.629 ms**.
- **Tier Split:** Tier 1 = 25,000 (25.0%), Tier 2 = 70,680 (70.7%), Tier 3 = 4,320 (4.3%).
- **Tier 2 OOS Metrics:** Precision = 0.8750, Recall = 1.0000, F1 = 0.9333, ROC-AUC = 0.9751, Brier = 0.0526, ECE = 0.0571.
- **Ledger:** SHA-256 hash chain VALID (500 persisted sample records).

## 7. Trade-Off Analysis & Scalability Limits
SQLite WAL + local `ProcessPoolExecutor` maximizes single-node reproducibility but bottlenecks at **10x scale (1M calls/day)** on SQLite's single-writer lock and single-host CPU saturation. Remediation: partition ingress via Kafka/Redpanda by `call_id`, scale stateless FastAPI/Tier 1–2 worker pods horizontally, and swap `AuditStoreProtocol` to date-partitioned PostgreSQL/ClickHouse.

## 8. AI Assistance Audit Log (Mandatory)
**Tools:** Gemini / Antigravity IDE.
- **Bug 1 (Numeric Disambiguation):** AI-generated nearest-keyword matching misclassified `"2.00% processing fee"` as an APR in `"15.49% interest rate and 2.00% processing fee"`. Fixed via clause-level fee-keyword precedence plus regression test.
- **Bug 2 (Fuzzing Crash):** `Hypothesis` generated a lone `\x1b` character; AI-generated `redact_text()` stripped it to `""`, crashing Pydantic `CallTurn(min_length=1)`. Fixed with a deterministic `"[EMPTY_AFTER_SANITIZATION]"` fallback.
- **Bug 3 (Middleware Collision):** A global 100 KB payload cap rejected a 205-call batch with `413` before `/v1/audit/batch` `429` backpressure ran. Fixed with route-aware body limits (100 KB single-call / 1 MB batch).