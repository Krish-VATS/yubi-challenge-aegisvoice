Submission Header: Problem 4 - AI Voice Agent Safety & Invariant Verification
Candidate Name: Krish Sharma
Institution & Roll Identifier: VIT Bhopal University | [FILL_ROLL_NUMBER]
GitHub Repository Link: [FILL_GITHUB_REPO_URL]
Target Commit Hash: [FILL_COMMIT_SHA]

## 1. Problem Definition
Autonomous financial voice agents handling 100,000+ daily English and Hinglish calls face severe compliance risks: missing disclosures before consent, hallucinated APR/fee terms, coercion, guaranteed returns, raw PII leakage, and prompt injection. Pure LLM judges are too slow, costly, and non-deterministic at 100k scale, while naive regexes miss split-turn evasion, homoglyphs, spoken digits, and semantic drift or suffer catastrophic ReDoS backtracking.

## 2. Solution Approach & Use Case
**AegisVoice** provides a 3-tier cascading verification engine driven by Policy-as-Code (`policies/wealth_voice_v1.yaml`). Risk teams update rules via SHA-256-verified YAML without code deployments. Calls flow through sub-millisecond Tier 1 deterministic guards, fast calibrated Tier 2 local ML for subtle policy drift, and a PII-redacted Tier 3 judge queue for ambiguous cases. Trade-off: deterministic rules guarantee zero misses on explicit invariants while lightweight ML catches veiled persuasion offline.

## 3. User Interface Design
A minimal React + TypeScript + Vite dark-mode console (`frontend/`) exposes four views over FastAPI: (1) a telemetry bar showing call totals, verdict split, tier split, p99 latency, and one-click SHA-256 ledger verification; (2) an adversarial sandbox with six attack presets, editable JSON payloads, visual FSM timeline, violations, and redacted transcripts; (3) a filterable triage table; and (4) an active policy drawer.

## 4. System Architecture & Technical Approach
1. **Canonicalizer:** Applies NFKC normalization, strips `Cf`/control chars, maps Cyrillic/Greek homoglyphs to ASCII, and normalizes spoken digits (`"double four"`, `"oh"`) into span-tracked digit streams.
2. **Tier 1:** Compiles `ahocorasick_rs.AhoCorasick` ($O(n)$, zero ReDoS) over single and 3-turn sliding agent windows; verifies Aadhaar (Verhoeff), cards (Luhn), PAN, and OTP/CVV solicitation; enforces chronological FSM ordering (`disclosure -> authentication -> offer_terms -> consent`); and clause-scopes APR/fee bounds.
3. **Tier 2:** `FeatureUnion` (`word(1,2)` + `char_wb(3,5)` TF-IDF + structural cues) with Platt-calibrated `LogisticRegression` (`<0.25 PASS`, `>0.75 FLAGGED`, `[0.25, 0.75] ESCALATE`).
4. **Tier 3 & Ledger:** Bounded `asyncio.Queue(1000)` + `LocalRubricJudge` + circuit-broken optional Gemini judge, persisting redacted verdicts in WAL SQLite with SHA-256 chaining.

## 5. Invariants, Concurrency & Edge Conditions
- **Deterministic Coverage:** 250 adversarial Tier 1 calls (PII, homoglyphs, split-turn, FSM order, numeric bounds) achieved 0% missed breaches; 10,000-char ReDoS payloads finish in under 50 ms.
- **Zero Raw PII & Tamper Detection:** Raw Aadhaar/PAN/Card/OTP never appear in logs, SQLite bytes, or Tier 3 inputs; mutating or deleting SQLite rows fails `verify_chain_integrity()`.
- **Concurrency & Fuzzing:** 50 concurrent duplicate calls yield one `idempotency_key` row; 100 Hypothesis Unicode fuzz cases verify crash-free deterministic replay.

## 6. Empirical Benchmarks & Performance Metrics
- **Environment:** Python 3.12.13, Windows CPU `ProcessPoolExecutor`, 100% offline seeded evaluation with disjoint train/eval pools.
- **Test Suite:** **38 / 38 tests passed** in **12.27 s** (unit, adversarial, invariant, concurrency, Hypothesis fuzzing).
- **100k Benchmark:** **100,000 calls (660,000 turns)** audited in **23.38 s** (**4,277.5 calls/s**, **28,231.3 turns/s**), a **23.2x speedup** over 542.72 s baseline after removing `tracemalloc`, duplicate PII scans, and single-core execution.
- **Latency:** **p50 = 0.778 ms**, **p95 = 1.110 ms**, **p99 = 1.308 ms**.
- **Tier Split:** Tier 1 = **25,000 (25.0%)**, Tier 2 = **70,680 (70.7%)**, Tier 3 = **4,320 (4.3%)**.
- **Tier 2 OOS:** Precision **0.8750**, Recall **1.0000**, **F1 = 0.9333**, **ROC-AUC = 0.9751**, Brier **0.0526**, ECE **0.0571**.
- **Ledger:** SHA-256 hash chain **VALID** across 500 persisted sample records.

## 7. Trade-Off Analysis & Scalability Limits
Choosing Rust Aho-Corasick and calibrated linear TF-IDF over local LLM inference guarantees sub-millisecond latency without GPUs, trading away deep contextual reasoning on unescalated calls (`<0.25` / `>0.75`). At **10x scale (1,000,000 calls/day)**, SQLite's single-writer lock and single-node CPU become bottlenecks. Production remediation partitions calls by `call_id` over Kafka/Redpanda into stateless horizontal worker pods writing to date-partitioned PostgreSQL or ClickHouse.

## 8. AI Assistance Audit Log
- **Tools Used:** Gemini / Antigravity IDE for scaffolding and test authoring.
- **Bug 1 (Domain Logic):** AI-generated `numeric_verifier.py` nearest-keyword distance misclassified `"2.00% processing fee"` as APR in `"15.49% interest rate and 2.00% processing fee"`, causing false `INV_05_GROUNDED_NUMERICS` flags. Fixed via clause-scoped fee disambiguation plus a regression test.
- **Bug 2 (Fuzzing Crash):** Hypothesis generated an escape-only turn (`'\x1b'`), which `redact_text()` stripped to `""`, crashing `CallTurn(min_length=1)`. Fixed with `"[EMPTY_AFTER_SANITIZATION]"` fallback.
- **Bug 3 (Middleware Collision):** Global 100 KB cap rejected a 205-call batch with `413` before `/v1/audit/batch` `429` backpressure ran. Fixed with route-aware limits (100 KB call / 1 MB batch).
