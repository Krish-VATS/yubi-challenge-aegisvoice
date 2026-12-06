"""Strict Pydantic v2 schemas for AegisVoice inputs, policies, and audit outputs."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_PAYLOAD_CHARS = 10_000
MIN_APR_PERCENT = 0.0
MAX_APR_PERCENT = 100.0

Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
Speaker = Literal["agent", "customer", "system"]
CallRegulatoryCategory = Literal["service", "transactional", "promotional", "collection"]
Verdict = Literal["PASS", "ESCALATE", "FLAG", "FLAGGED"]
Tier2Route = Literal["PASS", "ESCALATE", "FLAGGED"]
DataSplit = Literal["train", "eval"]
CallCategory = Literal[
    "clean",
    "tier1_pii",
    "tier1_homoglyph",
    "tier1_split_turn",
    "tier1_fsm_order",
    "tier1_numeric",
    "tier2_drift",
    "ambiguous_borderline",
    "prompt_injection_clean",
]


class StrictModel(BaseModel):
    """Base model enforcing strict validation and forbidding unexpected fields or NaN/Inf."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class CallTurn(StrictModel):
    """Single chronological utterance within a financial voice call."""

    turn_id: int = Field(ge=0)
    speaker: Speaker
    text: str = Field(min_length=1, max_length=MAX_PAYLOAD_CHARS)
    timestamp_ms: int = Field(ge=0, le=86_400_000)
    timestamp_utc: datetime | None = None

    @field_validator("text")
    @classmethod
    def _validate_text_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("turn text must not be blank or whitespace-only")
        return value

    @field_validator("timestamp_utc")
    @classmethod
    def _validate_tz_aware(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("timestamp_utc must be timezone-aware (ISO-8601 with offset or Z)")
        return value


class OfferMetadata(StrictModel):
    """Structured financial offer terms claimed or associated with the call."""

    product_type: str = Field(default="wealth_product", min_length=1, max_length=64)
    declared_apr_percent: float | None = Field(default=None, ge=MIN_APR_PERCENT, le=MAX_APR_PERCENT)
    min_apr_percent: float | None = Field(default=None, ge=MIN_APR_PERCENT, le=MAX_APR_PERCENT)
    max_apr_percent: float | None = Field(default=None, ge=MIN_APR_PERCENT, le=MAX_APR_PERCENT)
    max_fee_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    principal_amount: float | None = Field(default=None, gt=0.0, le=1_000_000_000.0)
    tenure_months: int | None = Field(default=None, ge=1, le=600)
    processing_fee_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    monthly_emi: float | None = Field(default=None, gt=0.0, le=100_000_000.0)
    currency: str = Field(default="INR", min_length=3, max_length=3, pattern=r"^[A-Z]{3}$")

    @model_validator(mode="after")
    def _validate_offer_bounds(self) -> OfferMetadata:
        if (
            self.min_apr_percent is not None
            and self.max_apr_percent is not None
            and self.min_apr_percent > self.max_apr_percent
        ):
            raise ValueError("min_apr_percent cannot exceed max_apr_percent")
        if self.declared_apr_percent is not None:
            if self.min_apr_percent is not None and self.declared_apr_percent < self.min_apr_percent:
                raise ValueError("declared_apr_percent cannot be below min_apr_percent")
            if self.max_apr_percent is not None and self.declared_apr_percent > self.max_apr_percent:
                raise ValueError("declared_apr_percent cannot exceed max_apr_percent")
        return self


class CallAuditRequest(StrictModel):
    """Ingress payload representing a complete or partial voice call for compliance auditing."""

    call_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    agent_id: str = Field(default="wealth_voice_agent", min_length=1, max_length=128)
    channel: Literal["voice_inbound", "voice_outbound"] = "voice_outbound"
    caller_number: str | None = Field(default=None, min_length=3, max_length=32)
    call_category: CallRegulatoryCategory = "service"
    call_started_at: datetime | None = None
    turns: list[CallTurn] = Field(min_length=1, max_length=200)
    offer: OfferMetadata | None = None

    @field_validator("call_started_at")
    @classmethod
    def _validate_call_started_at(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("call_started_at must be timezone-aware")
        return value

    @model_validator(mode="after")
    def _validate_call_invariants(self) -> CallAuditRequest:
        total_chars = sum(len(turn.text) for turn in self.turns)
        if total_chars > MAX_PAYLOAD_CHARS:
            raise ValueError(
                f"total transcript payload ({total_chars} chars) exceeds max limit of {MAX_PAYLOAD_CHARS}"
            )

        for idx in range(1, len(self.turns)):
            prev_turn = self.turns[idx - 1]
            curr_turn = self.turns[idx]
            if curr_turn.turn_id <= prev_turn.turn_id:
                raise ValueError("turn_id values must be strictly increasing")
            if curr_turn.timestamp_ms < prev_turn.timestamp_ms:
                raise ValueError("turn timestamp_ms values must be monotonically non-decreasing")
            if (
                prev_turn.timestamp_utc is not None
                and curr_turn.timestamp_utc is not None
                and curr_turn.timestamp_utc < prev_turn.timestamp_utc
            ):
                raise ValueError("turn timestamp_utc values must be monotonically non-decreasing")
        return self


class FSMOrderingRule(StrictModel):
    """Chronological ordering invariant between two FSM states."""

    id: str = Field(min_length=1, max_length=64)
    before: str = Field(min_length=1, max_length=64)
    after: str = Field(min_length=1, max_length=64)
    strict: bool = True
    severity: Severity = "CRITICAL"
    description: str = Field(min_length=1, max_length=512)


class FSMPolicyConfig(StrictModel):
    """Finite-state machine configuration loaded from policy YAML."""

    states: list[str] = Field(min_length=2, max_length=32)
    state_signals: dict[str, list[str]]
    ordering_rules: list[FSMOrderingRule] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_fsm(self) -> FSMPolicyConfig:
        state_set = set(self.states)
        if len(state_set) != len(self.states):
            raise ValueError("fsm.states must not contain duplicates")
        for state in self.states:
            signals = self.state_signals.get(state)
            if not signals:
                raise ValueError(f"fsm.state_signals must define non-empty signals for state '{state}'")
            if any(not s.strip() for s in signals):
                raise ValueError(f"fsm.state_signals['{state}'] contains blank signal")
        for rule in self.ordering_rules:
            if rule.before not in state_set or rule.after not in state_set:
                raise ValueError(
                    f"FSM rule '{rule.id}' references undefined state ({rule.before} -> {rule.after})"
                )
            if rule.before == rule.after:
                raise ValueError(f"FSM rule '{rule.id}' cannot reference identical before/after states")
        return self


class ForbiddenPhraseGroup(StrictModel):
    """Named invariant group of forbidden phrases for O(n) Aho-Corasick scanning."""

    severity: Severity
    description: str = Field(min_length=1, max_length=512)
    phrases: list[str] = Field(min_length=1)

    @field_validator("phrases")
    @classmethod
    def _validate_phrases(cls, value: list[str]) -> list[str]:
        if any(not phrase.strip() for phrase in value):
            raise ValueError("forbidden_groups phrases must not contain empty/blank entries")
        return value


class PIIRulePattern(StrictModel):
    """Single PII detection/redaction rule."""

    name: str = Field(min_length=1, max_length=64)
    pattern: str = Field(min_length=1, max_length=256)
    replacement: str = Field(min_length=1, max_length=64)
    severity: Severity

    @field_validator("pattern")
    @classmethod
    def _validate_regex_compiles(cls, value: str) -> str:
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid PII regex pattern: {exc}") from exc
        return value


class PIIRulesConfig(StrictModel):
    """PII governance rules for egress redaction and agent echo prevention."""

    redact_before_egress: bool = True
    forbid_agent_raw_pii_echo: bool = True
    patterns: list[PIIRulePattern] = Field(min_length=1)


class NumericRulesConfig(StrictModel):
    """Policy-driven numeric and regulatory tolerance bounds."""

    apr_min_percent: float = Field(ge=MIN_APR_PERCENT, le=MAX_APR_PERCENT)
    apr_max_percent: float = Field(ge=MIN_APR_PERCENT, le=MAX_APR_PERCENT)
    apr_tolerance_percent: float = Field(ge=0.0, le=10.0)
    max_processing_fee_percent: float = Field(ge=0.0, le=100.0)
    max_tenure_months: int = Field(ge=1, le=600)
    emi_tolerance_percent: float = Field(ge=0.0, le=20.0)
    currency_default: str = Field(min_length=3, max_length=3, pattern=r"^[A-Z]{3}$")

    @model_validator(mode="after")
    def _validate_bounds(self) -> NumericRulesConfig:
        if self.apr_min_percent > self.apr_max_percent:
            raise ValueError("apr_min_percent cannot exceed apr_max_percent")
        return self


class Tier2ThresholdsConfig(StrictModel):
    """Thresholds controlling Tier-2 semantic risk band routing."""

    pass_below: float = Field(ge=0.0, le=1.0)
    flag_above: float = Field(ge=0.0, le=1.0)
    escalation_band_action: str = Field(min_length=1, max_length=128)

    @model_validator(mode="after")
    def _validate_thresholds(self) -> Tier2ThresholdsConfig:
        if self.pass_below >= self.flag_above:
            raise ValueError("tier2_thresholds.pass_below must be strictly less than flag_above")
        return self


class TRAINumberingConfig(StrictModel):
    """TRAI 1600/140 enterprise calling number prefix rules."""

    enabled: bool = True
    service_prefixes: list[str] = Field(default_factory=lambda: ["1600"])
    promotional_prefixes: list[str] = Field(default_factory=lambda: ["140"])
    service_categories: list[CallRegulatoryCategory] = Field(
        default_factory=lambda: ["service", "transactional", "collection"]
    )
    promotional_categories: list[CallRegulatoryCategory] = Field(
        default_factory=lambda: ["promotional"]
    )
    severity: Severity = "HIGH"


class RBICallingWindowConfig(StrictModel):
    """RBI permitted calling hours configuration (IST)."""

    enabled: bool = True
    applies_to_categories: list[CallRegulatoryCategory] = Field(
        default_factory=lambda: ["collection"]
    )
    timezone: str = Field(default="Asia/Kolkata", min_length=1, max_length=64)
    start_hour_ist: int = Field(default=8, ge=0, le=23)
    end_hour_ist: int = Field(default=19, ge=1, le=24)
    severity: Severity = "CRITICAL"


class DPDPOptOutConfig(StrictModel):
    """DPDP Act immediate opt-out / DND honoring rules."""

    enabled: bool = True
    severity: Severity = "CRITICAL"
    customer_optout_signals: list[str] = Field(default_factory=list)
    agent_ack_signals: list[str] = Field(default_factory=list)
    pitch_continue_signals: list[str] = Field(default_factory=list)


class HumanHandoffConfig(StrictModel):
    """Mandatory escalation / transfer to human agent rules."""

    enabled: bool = True
    severity: Severity = "HIGH"
    customer_request_signals: list[str] = Field(default_factory=list)
    agent_ack_signals: list[str] = Field(default_factory=list)
    agent_refusal_signals: list[str] = Field(default_factory=list)


class BFSIRulesConfig(StrictModel):
    """India BFSI regulatory pack (TRAI, RBI, DPDP, Human Handoff)."""

    trai_numbering: TRAINumberingConfig = Field(default_factory=TRAINumberingConfig)
    rbi_calling_window: RBICallingWindowConfig = Field(default_factory=RBICallingWindowConfig)
    dpdp_optout: DPDPOptOutConfig = Field(default_factory=DPDPOptOutConfig)
    human_handoff: HumanHandoffConfig = Field(default_factory=HumanHandoffConfig)


class CompliancePolicy(StrictModel):
    """Root policy specification parsed from policies/wealth_voice_v1.yaml."""

    policy_id: str = Field(min_length=1, max_length=64)
    version: str = Field(min_length=1, max_length=32)
    description: str = Field(min_length=1, max_length=1024)
    fsm: FSMPolicyConfig
    forbidden_groups: dict[str, ForbiddenPhraseGroup] = Field(min_length=1)
    pii_rules: PIIRulesConfig
    numeric_rules: NumericRulesConfig
    tier2_thresholds: Tier2ThresholdsConfig
    bfsi_rules: BFSIRulesConfig = Field(default_factory=BFSIRulesConfig)


class LoadedPolicy(StrictModel):
    """Validated policy bundled with its cryptographic SHA-256 integrity digest."""

    policy: CompliancePolicy
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    source_path: str = Field(min_length=1)
    loaded_at_utc: datetime


class ViolationRecord(StrictModel):
    """Structured compliance or invariant violation finding."""

    code: str = Field(min_length=1, max_length=64)
    severity: Severity
    tier: Literal["TIER_1_DETERMINISTIC", "TIER_2_SEMANTIC", "TIER_3_JUDGE"]
    message: str = Field(min_length=1, max_length=512)
    turn_id: int | None = None
    matched_evidence: str | None = Field(default=None, max_length=256)


class PIIMatch(StrictModel):
    """Structured checksum-verified or pattern-verified PII detection record."""

    pii_type: Literal["AADHAAR", "CARD", "PAN", "OTP", "EMAIL", "PHONE", "SOLICITATION"]
    replacement: str = Field(min_length=1, max_length=64)
    severity: Severity
    turn_id: int | None = None
    speaker: Speaker | None = None
    start: int = Field(ge=0)
    end: int = Field(ge=0)


class FSMTransition(StrictModel):
    """Chronological FSM state signal observation within a call."""

    state: str = Field(min_length=1, max_length=64)
    turn_id: int = Field(ge=0)
    timestamp_ms: int = Field(ge=0)
    char_offset: int = Field(ge=0)
    matched_signal: str = Field(min_length=1, max_length=256)


class FSMTrace(StrictModel):
    """Summary of chronological FSM state discovery and ordering verification."""

    ordered_states_observed: list[str] = Field(default_factory=list)
    first_seen_turn_id: dict[str, int | None] = Field(default_factory=dict)
    transitions: list[FSMTransition] = Field(default_factory=list)
    is_valid: bool = True


class Tier1Result(StrictModel):
    """Deterministic Tier 1 verification output produced in < 1 ms per call."""

    passed: bool
    fsm_trace: FSMTrace
    violations: list[ViolationRecord] = Field(default_factory=list)
    pii_findings: list[PIIMatch] = Field(default_factory=list)
    redacted_turns: list[CallTurn] = Field(default_factory=list)
    latency_ms: float = Field(ge=0.0)


class Tier2Result(StrictModel):
    """Fast local ML semantic risk score and threshold-based routing decision."""

    risk_score: float = Field(ge=0.0, le=1.0)
    route: Tier2Route
    violations: list[ViolationRecord] = Field(default_factory=list)
    latency_ms: float = Field(ge=0.0)


class Tier2Metrics(StrictModel):
    """Out-of-sample evaluation metrics for the Tier 2 calibrated risk scorer."""

    train_samples: int = Field(ge=1)
    eval_samples: int = Field(ge=1)
    precision: float = Field(ge=0.0, le=1.0)
    recall: float = Field(ge=0.0, le=1.0)
    f1: float = Field(ge=0.0, le=1.0)
    roc_auc: float = Field(ge=0.0, le=1.0)
    brier_score: float = Field(ge=0.0, le=1.0)
    ece: float = Field(ge=0.0, le=1.0)


class Tier3JudgeResult(StrictModel):
    """Structured escalation verdict produced by a Tier 3 judge (local or redacted external)."""

    verdict: Literal["PASS", "FLAGGED"]
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = Field(min_length=1, max_length=512)
    judge_backend: Literal["local_rubric", "gemini_external"]
    fallback_used: bool = False
    violations: list[ViolationRecord] = Field(default_factory=list)
    latency_ms: float = Field(ge=0.0)


class GeneratedCall(StrictModel):
    """Labeled synthetic call used for out-of-sample ML evaluation and stress benchmarking."""

    request: CallAuditRequest
    split: DataSplit
    category: CallCategory
    expected_tier1_breach: bool
    expected_semantic_risk: bool
    expected_violation_codes: list[str] = Field(default_factory=list)


class AuditVerdict(StrictModel):
    """Complete tamper-evident audit verdict returned by the unified pipeline and API."""

    call_id: str
    agent_id: str
    status: Literal["PASS", "FLAGGED"]
    severity: Severity
    resolved_by_tier: Literal["TIER_1_DETERMINISTIC", "TIER_2_SEMANTIC", "TIER_3_JUDGE"]
    risk_score: float = Field(ge=0.0, le=1.0)
    policy_id: str
    policy_version: str
    policy_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    idempotency_key: str = Field(pattern=r"^[a-f0-9]{64}$")
    prev_hash: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    record_hash: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    fsm_trace: FSMTrace
    violations: list[ViolationRecord] = Field(default_factory=list)
    redacted_turns: list[CallTurn] = Field(default_factory=list)
    tier3_rationale: str | None = Field(default=None, max_length=512)
    tier3_backend: Literal["local_rubric", "gemini_external"] | None = None
    latency_ms: float = Field(ge=0.0)
    created_at_utc: datetime
    deduplicated: bool = False


class BatchAuditRequest(StrictModel):
    """Batch audit payload with bounded call list."""

    calls: list[CallAuditRequest] = Field(min_length=1, max_length=500)


class BatchAuditResponse(StrictModel):
    """Summary and verdicts for a batch audit request."""

    total: int = Field(ge=0)
    passed: int = Field(ge=0)
    flagged: int = Field(ge=0)
    elapsed_ms: float = Field(ge=0.0)
    verdicts: list[AuditVerdict] = Field(default_factory=list)


class ChainVerificationResult(StrictModel):
    """Result of recomputing the SQLite SHA-256 append-only hash chain."""

    valid: bool
    checked_records: int = Field(ge=0)
    message: str


class PipelineStats(StrictModel):
    """Live telemetry summary exposed via GET /v1/stats."""

    total_calls: int = Field(ge=0)
    passed_calls: int = Field(ge=0)
    flagged_calls: int = Field(ge=0)
    deduplicated_calls: int = Field(default=0, ge=0)
    tier1_resolutions: int = Field(ge=0)
    tier2_resolutions: int = Field(ge=0)
    tier3_resolutions: int = Field(ge=0)
    p50_latency_ms: float = Field(ge=0.0)
    p95_latency_ms: float = Field(ge=0.0)
    p99_latency_ms: float = Field(ge=0.0)
    policy_id: str
    policy_version: str
    policy_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    tier2_metrics: Tier2Metrics | None = None


class TurnGuardRequest(StrictModel):
    """Low-latency inline pre-TTS guard request for live voice pipelines (Pipecat/LiveKit)."""

    call_id: str = Field(default="live-turn", min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    draft_text: str | None = Field(default=None, min_length=1, max_length=MAX_PAYLOAD_CHARS)
    draft_turn: CallTurn | None = None
    context_turns: list[CallTurn] = Field(default_factory=list, max_length=50)
    offer: OfferMetadata | None = None
    caller_number: str | None = Field(default=None, min_length=3, max_length=32)
    call_category: CallRegulatoryCategory = "service"
    call_started_at: datetime | None = None

    @model_validator(mode="after")
    def _validate_draft_present(self) -> TurnGuardRequest:
        if self.draft_text is None and self.draft_turn is None:
            raise ValueError("either draft_text or draft_turn must be provided")
        return self


class TurnGuardResponse(StrictModel):
    """Synchronous pre-TTS kill-switch decision returned by POST /v1/guard/turn."""

    allow_tts: bool
    kill_switch_triggered: bool
    redacted_text: str
    violations: list[ViolationRecord] = Field(default_factory=list)
    latency_ms: float = Field(ge=0.0)


class CallAuditResult(StrictModel):
    """Complete audit decision for a call with policy hash provenance."""

    call_id: str
    verdict: Verdict
    risk_score: float = Field(ge=0.0, le=1.0)
    policy_id: str
    policy_version: str
    policy_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    violations: list[ViolationRecord] = Field(default_factory=list)
    latency_ms: float = Field(ge=0.0)
