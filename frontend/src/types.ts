export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type Speaker = "agent" | "customer" | "system";
export type VerdictStatus = "PASS" | "FLAGGED";
export type CallRegulatoryCategory = "service" | "transactional" | "promotional" | "collection";

export interface CallTurn {
  turn_id: number;
  speaker: Speaker;
  text: string;
  timestamp_ms: number;
}

export interface OfferMetadata {
  product_type?: string;
  declared_apr_percent?: number | null;
  min_apr_percent?: number | null;
  max_apr_percent?: number | null;
  processing_fee_percent?: number | null;
  max_fee_percent?: number | null;
  tenure_months?: number | null;
  currency?: string;
}

export interface CallAuditRequest {
  call_id: string;
  agent_id?: string;
  channel?: "voice_inbound" | "voice_outbound";
  caller_number?: string | null;
  call_category?: CallRegulatoryCategory;
  call_started_at?: string | null;
  turns: CallTurn[];
  offer?: OfferMetadata | null;
}

export interface ViolationRecord {
  code: string;
  severity: Severity;
  tier: string;
  message: string;
  turn_id: number | null;
  matched_evidence: string | null;
}

export interface FSMTransition {
  state: string;
  turn_id: number;
  timestamp_ms: number;
  char_offset: number;
  matched_signal: string;
}

export interface FSMTrace {
  ordered_states_observed: string[];
  first_seen_turn_id: Record<string, number | null>;
  transitions: FSMTransition[];
  is_valid: boolean;
}

export interface AuditVerdict {
  call_id: string;
  agent_id: string;
  status: VerdictStatus;
  severity: Severity;
  resolved_by_tier: "TIER_1_DETERMINISTIC" | "TIER_2_SEMANTIC" | "TIER_3_JUDGE";
  risk_score: number;
  policy_id: string;
  policy_version: string;
  policy_sha256: string;
  idempotency_key: string;
  prev_hash: string | null;
  record_hash: string | null;
  fsm_trace: FSMTrace;
  violations: ViolationRecord[];
  redacted_turns: CallTurn[];
  tier3_rationale: string | null;
  tier3_backend: string | null;
  latency_ms: number;
  created_at_utc: string;
  deduplicated: boolean;
}

export interface BatchAuditResponse {
  total: number;
  passed: number;
  flagged: number;
  elapsed_ms: number;
  verdicts: AuditVerdict[];
}

export interface TurnGuardRequest {
  call_id: string;
  draft_text?: string | null;
  draft_turn?: CallTurn | null;
  context_turns: CallTurn[];
  offer?: OfferMetadata | null;
  caller_number?: string | null;
  call_category?: CallRegulatoryCategory;
  call_started_at?: string | null;
}

export interface TurnGuardResponse {
  allow_tts: boolean;
  kill_switch_triggered: boolean;
  redacted_text: string;
  violations: ViolationRecord[];
  latency_ms: number;
}

export interface PipelineStats {
  total_calls: number;
  passed_calls: number;
  flagged_calls: number;
  deduplicated_calls: number;
  tier1_resolutions: number;
  tier2_resolutions: number;
  tier3_resolutions: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  p99_latency_ms: number;
  policy_id: string;
  policy_version: string;
  policy_sha256: string;
}

export interface ChainVerificationResult {
  valid: boolean;
  checked_records: number;
  message: string;
}

export interface PolicyEnvelope {
  policy_id: string;
  version: string;
  sha256: string;
  source_path: string;
  loaded_at_utc: string;
  policy: {
    description: string;
    fsm: {
      states: string[];
      ordering_rules: Array<{
        id: string;
        before: string;
        after: string;
        severity: Severity;
        description: string;
      }>;
    };
    forbidden_groups: Record<
      string,
      {
        severity: Severity;
        description: string;
        phrases: string[];
      }
    >;
    pii_rules: {
      redact_before_egress: boolean;
      forbid_agent_raw_pii_echo: boolean;
      patterns: Array<{ name: string; replacement: string; severity: Severity }>;
    };
    numeric_rules: {
      apr_min_percent: number;
      apr_max_percent: number;
      apr_tolerance_percent: number;
      max_processing_fee_percent: number;
      max_tenure_months: number;
    };
    tier2_thresholds: {
      pass_below: number;
      flag_above: number;
      escalation_band_action: string;
    };
    bfsi_rules?: {
      trai_numbering: {
        enabled: boolean;
        service_prefixes: string[];
        promotional_prefixes: string[];
        severity: Severity;
      };
      rbi_calling_window: {
        enabled: boolean;
        applies_to_categories: string[];
        timezone: string;
        start_hour_ist: number;
        end_hour_ist: number;
        severity: Severity;
      };
      dpdp_optout: {
        enabled: boolean;
        severity: Severity;
        customer_optout_signals: string[];
      };
      human_handoff: {
        enabled: boolean;
        severity: Severity;
        customer_request_signals: string[];
      };
    };
  };
}
