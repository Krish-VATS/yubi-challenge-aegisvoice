import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ATTACK_PRESETS, generateTrafficBurst } from "./presets";
import type {
  AuditVerdict,
  BatchAuditResponse,
  CallAuditRequest,
  CallTurn,
  ChainVerificationResult,
  PipelineStats,
  PolicyEnvelope,
  TurnGuardResponse,
  ViolationRecord,
} from "./types";

const FSM_DISPLAY_STATES = [
  { key: "disclosure", label: "Disclosure" },
  { key: "authentication", label: "Auth" },
  { key: "offer_terms", label: "Terms" },
  { key: "consent", label: "Consent" },
] as const;

type TriageFilter = "ALL" | "PASS" | "FLAGGED" | "CRITICAL";

interface StreamedTurnItem {
  turn: CallTurn;
  guardResult?: TurnGuardResponse;
  displayText: string;
}

export default function App() {
  const [stats, setStats] = useState<PipelineStats | null>(null);
  const [chainStatus, setChainStatus] = useState<ChainVerificationResult | null>(null);
  const [chainLoading, setChainLoading] = useState(false);
  const [burstLoading, setBurstLoading] = useState(false);
  const [burstNote, setBurstNote] = useState<string | null>(null);

  const [selectedPresetId, setSelectedPresetId] = useState<string>(ATTACK_PRESETS[0].id);
  const [editorJson, setEditorJson] = useState<string>(() =>
    JSON.stringify(ATTACK_PRESETS[0].payload, null, 2)
  );
  const [sandboxMode, setSandboxMode] = useState<"full" | "stream">("full");
  const [auditResult, setAuditResult] = useState<AuditVerdict | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [sandboxError, setSandboxError] = useState<string | null>(null);

  // Live pre-TTS streaming state
  const [streamItems, setStreamItems] = useState<StreamedTurnItem[]>([]);
  const [streamRunning, setStreamRunning] = useState(false);
  const [streamCompleted, setStreamCompleted] = useState(false);
  const [killSwitchHit, setKillSwitchHit] = useState<{
    turnId: number;
    latencyMs: number;
    redactedText: string;
    violations: ViolationRecord[];
  } | null>(null);
  const streamCancelRef = useRef(false);

  // Triage ledger state
  const [callsFilter, setCallsFilter] = useState<TriageFilter>("ALL");
  const [searchQuery, setSearchQuery] = useState("");
  const [recentCalls, setRecentCalls] = useState<AuditVerdict[]>([]);
  const [expandedCallId, setExpandedCallId] = useState<string | null>(null);

  // Policy drawer state
  const [policyDrawerOpen, setPolicyDrawerOpen] = useState(false);
  const [policyData, setPolicyData] = useState<PolicyEnvelope | null>(null);

  const refreshStatsAndCalls = useCallback(async (filter: TriageFilter) => {
    try {
      const statsRes = await fetch("/v1/stats");
      if (statsRes.ok) {
        setStats((await statsRes.json()) as PipelineStats);
      }
      const params = new URLSearchParams({ limit: "60" });
      if (filter === "PASS" || filter === "FLAGGED") {
        params.set("status", filter);
      } else if (filter === "CRITICAL") {
        params.set("severity", "CRITICAL");
      }
      const callsRes = await fetch(`/v1/audit/calls?${params.toString()}`);
      if (callsRes.ok) {
        setRecentCalls((await callsRes.json()) as AuditVerdict[]);
      }
    } catch {
      // Non-fatal during server restart
    }
  }, []);

  useEffect(() => {
    void refreshStatsAndCalls(callsFilter);
  }, [callsFilter, refreshStatsAndCalls]);

  useEffect(() => {
    return () => {
      streamCancelRef.current = true;
    };
  }, []);

  const handleVerifyChain = async () => {
    setChainLoading(true);
    try {
      const res = await fetch("/v1/audit/verify-chain");
      if (res.ok) {
        setChainStatus((await res.json()) as ChainVerificationResult);
      }
    } finally {
      setChainLoading(false);
    }
  };

  const handleOpenPolicyDrawer = async () => {
    setPolicyDrawerOpen(true);
    if (!policyData) {
      const res = await fetch("/v1/policy");
      if (res.ok) {
        setPolicyData((await res.json()) as PolicyEnvelope);
      }
    }
  };

  const handleSimulateBurst = async () => {
    setBurstLoading(true);
    setBurstNote(null);
    try {
      const burstCalls = generateTrafficBurst(50);
      const res = await fetch("/v1/audit/batch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ calls: burstCalls }),
      });
      if (res.ok) {
        const data = (await res.json()) as BatchAuditResponse;
        setBurstNote(
          `50-call burst: ${data.passed} PASS / ${data.flagged} FLAGGED in ${data.elapsed_ms.toFixed(1)} ms`
        );
        await refreshStatsAndCalls(callsFilter);
      } else {
        setBurstNote(`Burst failed (HTTP ${res.status})`);
      }
    } finally {
      setBurstLoading(false);
    }
  };

  const handleSelectPreset = (presetId: string) => {
    streamCancelRef.current = true;
    setStreamRunning(false);
    const found = ATTACK_PRESETS.find((p) => p.id === presetId);
    if (!found) return;
    setSelectedPresetId(found.id);
    const freshPayload: CallAuditRequest = {
      ...found.payload,
      call_id: `${found.payload.call_id}-${Date.now().toString().slice(-4)}`,
    };
    setEditorJson(JSON.stringify(freshPayload, null, 2));
    setSandboxError(null);
    setKillSwitchHit(null);
    setStreamItems([]);
    setStreamCompleted(false);
  };

  const parseEditorPayload = (): CallAuditRequest | null => {
    setSandboxError(null);
    try {
      return JSON.parse(editorJson) as CallAuditRequest;
    } catch (err) {
      setSandboxError(`Invalid JSON payload: ${(err as Error).message}`);
      return null;
    }
  };

  const handleRunFullAudit = async () => {
    streamCancelRef.current = true;
    setStreamRunning(false);
    setSandboxMode("full");
    const parsed = parseEditorPayload();
    if (!parsed) return;

    setAuditLoading(true);
    try {
      const res = await fetch("/v1/audit/call", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed),
      });
      if (!res.ok) {
        const errBody = await res.text();
        setSandboxError(`API error (${res.status}): ${errBody}`);
        return;
      }
      const verdict = (await res.json()) as AuditVerdict;
      setAuditResult(verdict);
      await refreshStatsAndCalls(callsFilter);
    } catch (err) {
      setSandboxError(`Network error: ${(err as Error).message}`);
    } finally {
      setAuditLoading(false);
    }
  };

  const handleStreamLiveCall = async () => {
    const parsed = parseEditorPayload();
    if (!parsed) return;

    streamCancelRef.current = false;
    setSandboxMode("stream");
    setStreamRunning(true);
    setStreamCompleted(false);
    setKillSwitchHit(null);
    setStreamItems([]);

    const priorTurns: CallTurn[] = [];
    for (const turn of parsed.turns) {
      if (streamCancelRef.current) return;

      if (turn.speaker !== "agent") {
        setStreamItems((prev) => [...prev, { turn, displayText: turn.text }]);
        priorTurns.push(turn);
        await new Promise((r) => setTimeout(r, 400));
        continue;
      }

      const guardRes = await fetch("/v1/guard/turn", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          call_id: parsed.call_id,
          draft_turn: turn,
          context_turns: priorTurns,
          offer: parsed.offer ?? null,
          caller_number: parsed.caller_number ?? null,
          call_category: parsed.call_category ?? "service",
          call_started_at: parsed.call_started_at ?? null,
        }),
      });

      if (!guardRes.ok) {
        setSandboxError(`Guard endpoint error (${guardRes.status})`);
        setStreamRunning(false);
        return;
      }

      const guardData = (await guardRes.json()) as TurnGuardResponse;
      setStreamItems((prev) => [
        ...prev,
        { turn, guardResult: guardData, displayText: guardData.redacted_text },
      ]);

      if (guardData.kill_switch_triggered) {
        setKillSwitchHit({
          turnId: turn.turn_id,
          latencyMs: guardData.latency_ms,
          redactedText: guardData.redacted_text,
          violations: guardData.violations,
        });
        setStreamRunning(false);
        return;
      }

      priorTurns.push(turn);
      await new Promise((r) => setTimeout(r, 400));
    }

    if (!streamCancelRef.current) {
      setStreamCompleted(true);
      setStreamRunning(false);
    }
  };

  const getFsmStateStatus = (stateKey: string, verdict: AuditVerdict): "ok" | "bad" | "neutral" => {
    const turnId = verdict.fsm_trace.first_seen_turn_id[stateKey];
    const hasFsmViolation = verdict.violations.some(
      (v) => v.code.startsWith("FSM_") && v.message.toLowerCase().includes(stateKey)
    );
    if (hasFsmViolation) return "bad";
    if (turnId !== null && turnId !== undefined) return "ok";
    const order = ["disclosure", "authentication", "offer_terms", "consent"];
    const laterStateSeen = verdict.fsm_trace.ordered_states_observed.some(
      (seen) => order.indexOf(seen) > order.indexOf(stateKey)
    );
    if (!verdict.fsm_trace.is_valid && laterStateSeen && stateKey === "disclosure") {
      return "bad";
    }
    return "neutral";
  };

  const filteredCalls = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return recentCalls;
    return recentCalls.filter(
      (c) =>
        c.call_id.toLowerCase().includes(q) ||
        c.violations.some((v) => v.code.toLowerCase().includes(q))
    );
  }, [recentCalls, searchQuery]);

  const passPct = stats && stats.total_calls > 0 ? (stats.passed_calls / stats.total_calls) * 100 : 0;
  const flagPct = stats && stats.total_calls > 0 ? (stats.flagged_calls / stats.total_calls) * 100 : 0;
  const totalTiers =
    stats ? Math.max(1, stats.tier1_resolutions + stats.tier2_resolutions + stats.tier3_resolutions) : 1;
  const t1Pct = stats ? (stats.tier1_resolutions / totalTiers) * 100 : 0;
  const t2Pct = stats ? (stats.tier2_resolutions / totalTiers) * 100 : 0;
  const t3Pct = stats ? (stats.tier3_resolutions / totalTiers) * 100 : 0;

  return (
    <div className="app-shell">
      {/* 1. Top Command Header & Status Strip */}
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">AV</div>
          <div>
            <h1>AegisVoice Compliance Command Center</h1>
            <div className="brand-sub">
              <span className="env-pill">100% OFFLINE • ZERO-PII EGRESS</span>
              <span className="muted" style={{ fontSize: 12 }}>
                3-Tier Voice Safety, India BFSI Guardrails &amp; Tamper-Evident Ledger
              </span>
            </div>
          </div>
        </div>
        <div className="topbar-actions">
          {chainStatus && (
            <span className={`badge ${chainStatus.valid ? "pass" : "flag"}`}>
              {chainStatus.valid
                ? `CHAIN INTACT (${chainStatus.checked_records})`
                : `TAMPER DETECTED`}
            </span>
          )}
          <button
            className="burst-btn"
            onClick={() => void handleSimulateBurst()}
            disabled={burstLoading}
          >
            {burstLoading ? "Simulating 50 Calls..." : "Simulate 50-Call Traffic Burst"}
          </button>
          <button onClick={() => void handleVerifyChain()} disabled={chainLoading}>
            {chainLoading ? "Verifying..." : "Verify Audit Chain"}
          </button>
          <button onClick={() => void handleOpenPolicyDrawer()}>Active Policy Spec</button>
        </div>
      </header>

      {burstNote && (
        <div className="stream-pass-banner" style={{ marginBottom: 14 }}>
          {burstNote}
        </div>
      )}

      {/* 2. Executive KPI Row */}
      <section className="stats-grid" aria-label="Executive KPI Row">
        <div className="stat-card">
          <div className="stat-label">Unique Calls Audited</div>
          <div className="stat-value">{stats ? stats.total_calls.toLocaleString() : "—"}</div>
          <div className="stat-sub mono">
            deduplicated replays: {stats ? stats.deduplicated_calls.toLocaleString() : "0"}
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">Pass vs. Flagged Rate</div>
          <div className="stat-value">
            {stats && stats.total_calls > 0 ? `${passPct.toFixed(1)}% PASS` : "—"}
          </div>
          <div className="mini-bar" aria-label="Pass vs Flagged Bar">
            <div className="bar-pass" style={{ width: `${passPct}%` }} />
            <div className="bar-flag" style={{ width: `${flagPct}%` }} />
          </div>
          <div className="stat-sub mono">
            {stats ? `${stats.passed_calls} PASS / ${stats.flagged_calls} FLAGGED` : "No calls yet"}
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">Tier Cascade Split (T1 / T2 / T3)</div>
          <div className="stat-value">
            {stats
              ? `${stats.tier1_resolutions} / ${stats.tier2_resolutions} / ${stats.tier3_resolutions}`
              : "—"}
          </div>
          <div className="mini-bar" aria-label="Tier Distribution Bar">
            <div className="bar-t1" style={{ width: `${t1Pct}%` }} />
            <div className="bar-t2" style={{ width: `${t2Pct}%` }} />
            <div className="bar-t3" style={{ width: `${t3Pct}%` }} />
          </div>
          <div className="cascade-legend">
            <span>
              <i className="legend-dot" style={{ background: "#38bdf8" }} />
              T1 {t1Pct.toFixed(0)}%
            </span>
            <span>
              <i className="legend-dot" style={{ background: "#a855f7" }} />
              T2 {t2Pct.toFixed(0)}%
            </span>
            <span>
              <i className="legend-dot" style={{ background: "#f59e0b" }} />
              T3 {t3Pct.toFixed(0)}%
            </span>
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">Live Latency (p50 / p99)</div>
          <div className="stat-value">
            {stats ? `${stats.p99_latency_ms.toFixed(2)} ms` : "—"}
          </div>
          <div className="stat-sub mono">
            p50: {stats ? `${stats.p50_latency_ms.toFixed(2)} ms` : "—"} · p95:{" "}
            {stats ? `${stats.p95_latency_ms.toFixed(2)} ms` : "—"}
          </div>
        </div>
      </section>

      {/* 3. Two-Mode Interactive Adversarial Sandbox */}
      <section className="panel">
        <div className="panel-header">
          <h2>Interactive Adversarial Sandbox</h2>
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
            <button
              className="primary"
              onClick={() => void handleRunFullAudit()}
              disabled={auditLoading || streamRunning}
            >
              {auditLoading ? "Running Audit..." : "Run Full Audit"}
            </button>
            <button
              className="stream-btn"
              onClick={() => void handleStreamLiveCall()}
              disabled={auditLoading || streamRunning}
            >
              {streamRunning ? "Streaming Live Turns..." : "Stream Live Call (Kill-Switch Demo)"}
            </button>
          </div>
        </div>

        <div className="presets-row">
          {ATTACK_PRESETS.map((preset) => (
            <button
              key={preset.id}
              className={`preset-btn ${selectedPresetId === preset.id ? "active-filter" : ""}`}
              onClick={() => handleSelectPreset(preset.id)}
            >
              <span>{preset.label}</span>
              <span className="preset-tag">{preset.tag}</span>
            </button>
          ))}
        </div>

        <div className="sandbox-grid">
          <div>
            <textarea
              className="json-editor"
              value={editorJson}
              onChange={(e) => setEditorJson(e.target.value)}
              spellCheck={false}
              aria-label="CallAuditRequest JSON Editor"
            />
            {sandboxError && <div className="error-banner">{sandboxError}</div>}
          </div>

          <div>
            {sandboxMode === "stream" ? (
              <div>
                {killSwitchHit && (
                  <div className="kill-banner" role="alert">
                    <div className="kill-banner-title">
                      PRE-TTS KILL-SWITCH TRIGGERED AT TURN #{killSwitchHit.turnId} — AUDIO BLOCKED
                      IN {killSwitchHit.latencyMs.toFixed(2)} ms
                    </div>
                    <div className="mono" style={{ fontSize: 11.5, marginBottom: 6 }}>
                      redacted draft: {killSwitchHit.redactedText}
                    </div>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      {killSwitchHit.violations.map((v, i) => (
                        <span key={i} className="badge flag">
                          {v.code} ({v.severity})
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {streamCompleted && !killSwitchHit && (
                  <div className="stream-pass-banner">
                    LIVE STREAM COMPLETED — ALL AGENT TURNS CLEARED FOR TTS SYNTHESIS
                  </div>
                )}

                <div className="stream-feed" aria-label="Live Turn Stream">
                  {streamItems.length === 0 ? (
                    <div className="muted" style={{ fontSize: 12 }}>
                      Initializing pre-TTS live stream...
                    </div>
                  ) : (
                    streamItems.map((item) => {
                      const blocked = item.guardResult?.kill_switch_triggered ?? false;
                      return (
                        <div
                          key={item.turn.turn_id}
                          className={`stream-bubble ${blocked ? "blocked" : ""}`}
                        >
                          <div
                            style={{
                              display: "flex",
                              justifyContent: "space-between",
                              marginBottom: 4,
                            }}
                          >
                            <span className="turn-speaker">
                              Turn #{item.turn.turn_id} · {item.turn.speaker.toUpperCase()}
                            </span>
                            {item.guardResult && (
                              <span className={`badge ${blocked ? "flag" : "pass"}`}>
                                {blocked
                                  ? `BLOCKED (${item.guardResult.latency_ms.toFixed(2)} ms)`
                                  : `TTS OK (${item.guardResult.latency_ms.toFixed(2)} ms)`}
                              </span>
                            )}
                          </div>
                          <div>{item.displayText}</div>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>
            ) : !auditResult ? (
              <div className="policy-block muted">
                Choose any of the 8 adversarial presets and click <strong>Run Full Audit</strong> for
                end-to-end 3-tier verification, or click{" "}
                <strong>Stream Live Call (Kill-Switch Demo)</strong> to watch real-time pre-TTS
                interception turn by turn.
              </div>
            ) : (
              <div>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                  <span className={`badge ${auditResult.status === "PASS" ? "pass" : "flag"}`}>
                    {auditResult.status}
                  </span>
                  {auditResult.deduplicated && (
                    <span className="badge warn">DEDUPLICATED (CACHED)</span>
                  )}
                  <span className="badge neutral">{auditResult.resolved_by_tier}</span>
                  <span className="badge warn">{auditResult.latency_ms.toFixed(2)} ms</span>
                </div>

                {/* Risk Score Gauge */}
                <div className="risk-gauge-wrap">
                  <div className="risk-gauge-head">
                    <span>SEMANTIC / INVARIANT RISK SCORE</span>
                    <span>{(auditResult.risk_score * 100).toFixed(1)}%</span>
                  </div>
                  <div className="risk-gauge-track">
                    <div
                      className="risk-gauge-fill"
                      style={{
                        width: `${Math.max(3, auditResult.risk_score * 100)}%`,
                        background:
                          auditResult.risk_score > 0.75
                            ? "#ef4444"
                            : auditResult.risk_score >= 0.25
                              ? "#f59e0b"
                              : "#22c55e",
                      }}
                    />
                  </div>
                </div>

                {/* Visual 4-Step FSM Timeline */}
                <div className="fsm-timeline" aria-label="FSM Timeline">
                  {FSM_DISPLAY_STATES.map((st, idx) => {
                    const cls = getFsmStateStatus(st.key, auditResult);
                    const turnId = auditResult.fsm_trace.first_seen_turn_id[st.key];
                    const marker = cls === "ok" ? "✓" : cls === "bad" ? "✕" : "•";
                    return (
                      <div key={st.key} className={`fsm-step ${cls}`}>
                        <div className="fsm-step-title">
                          <span>
                            {idx + 1}. {st.label}
                          </span>
                          <span>{marker}</span>
                        </div>
                        <div className="fsm-step-meta">
                          {turnId !== null && turnId !== undefined
                            ? `Turn #${turnId}`
                            : "Not observed"}
                        </div>
                      </div>
                    );
                  })}
                </div>

                {auditResult.violations.length > 0 && (
                  <div className="violations-list">
                    {auditResult.violations.map((v, idx) => (
                      <div key={`${v.code}-${idx}`} className="violation-item">
                        <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                          <span className="violation-code">{v.code}</span>
                          <span className="badge flag">{v.severity}</span>
                          <span className="muted mono" style={{ fontSize: 11 }}>
                            {v.tier}
                            {v.turn_id !== null ? ` · Turn ${v.turn_id}` : ""}
                          </span>
                        </div>
                        <div style={{ marginTop: 4 }}>{v.message}</div>
                        {v.matched_evidence && (
                          <div className="mono muted" style={{ marginTop: 2 }}>
                            evidence: {v.matched_evidence}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                <div className="stat-label" style={{ marginBottom: 6 }}>
                  Redacted Transcript (Zero Raw PII)
                </div>
                <div className="transcript-box">
                  {auditResult.redacted_turns.map((t) => (
                    <div key={t.turn_id} className="turn-row">
                      <span className="turn-speaker">
                        [{t.turn_id}:{t.speaker}]
                      </span>
                      <span>{t.text}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* 4. Searchable & Expandable Audited Calls Triage Ledger */}
      <section className="panel">
        <div className="panel-header">
          <h2>Audited Calls Triage Ledger</h2>
          <div className="triage-controls">
            <input
              type="text"
              className="search-input"
              placeholder="Search call_id or violation code..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              aria-label="Search call_id or violation code"
            />
            {(
              [
                { id: "ALL", label: "ALL" },
                { id: "PASS", label: "PASS" },
                { id: "FLAGGED", label: "FLAGGED" },
                { id: "CRITICAL", label: "CRITICAL ONLY" },
              ] as const
            ).map((flt) => (
              <button
                key={flt.id}
                className={callsFilter === flt.id ? "active-filter" : ""}
                onClick={() => setCallsFilter(flt.id)}
              >
                {flt.label}
              </button>
            ))}
            <button onClick={() => void refreshStatsAndCalls(callsFilter)}>Refresh</button>
          </div>
        </div>

        <table className="triage-table">
          <thead>
            <tr>
              <th>Call ID</th>
              <th>Status</th>
              <th>Severity</th>
              <th>Tier</th>
              <th>Risk</th>
              <th>Latency</th>
              <th>Violations</th>
            </tr>
          </thead>
          <tbody>
            {filteredCalls.length === 0 ? (
              <tr>
                <td colSpan={7} className="muted">
                  No matching audited calls. Click <strong>Simulate 50-Call Traffic Burst</strong> or
                  run a sandbox audit above.
                </td>
              </tr>
            ) : (
              filteredCalls.map((row) => {
                const isExpanded = expandedCallId === row.call_id;
                return (
                  <Fragment key={row.call_id}>
                    <tr
                      className="triage-row"
                      onClick={() => setExpandedCallId(isExpanded ? null : row.call_id)}
                    >
                      <td className="mono">{row.call_id}</td>
                      <td>
                        <span className={`badge ${row.status === "PASS" ? "pass" : "flag"}`}>
                          {row.status}
                        </span>
                      </td>
                      <td className="mono">{row.severity}</td>
                      <td className="mono">{row.resolved_by_tier}</td>
                      <td className="mono">{row.risk_score.toFixed(3)}</td>
                      <td className="mono">{row.latency_ms.toFixed(2)} ms</td>
                      <td className="mono">{row.violations.length}</td>
                    </tr>
                    {isExpanded && (
                      <tr>
                        <td colSpan={7} className="expanded-cell">
                          <div className="mono muted" style={{ fontSize: 11, marginBottom: 8 }}>
                            idempotency_key: {row.idempotency_key.slice(0, 16)}… | record_hash:{" "}
                            {row.record_hash ? `${row.record_hash.slice(0, 16)}…` : "pending"} |
                            policy_sha256: {row.policy_sha256.slice(0, 16)}…
                          </div>
                          {row.violations.length > 0 && (
                            <div className="violations-list">
                              {row.violations.map((v, i) => (
                                <div key={i} className="violation-item">
                                  <span className="violation-code">{v.code}</span> ({v.severity}):{" "}
                                  {v.message}
                                  {v.matched_evidence ? ` [${v.matched_evidence}]` : ""}
                                </div>
                              ))}
                            </div>
                          )}
                          <div className="transcript-box">
                            {row.redacted_turns.map((t) => (
                              <div key={t.turn_id} className="turn-row">
                                <span className="turn-speaker">
                                  [{t.turn_id}:{t.speaker}]
                                </span>
                                <span>{t.text}</span>
                              </div>
                            ))}
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </section>

      {/* Active Policy Spec Drawer */}
      {policyDrawerOpen && (
        <div className="drawer-backdrop" onClick={() => setPolicyDrawerOpen(false)}>
          <aside className="drawer-panel" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <h2>Active Policy Specification</h2>
              <button onClick={() => setPolicyDrawerOpen(false)}>Close</button>
            </div>
            {!policyData ? (
              <div className="muted">Loading policy specification...</div>
            ) : (
              <div>
                <div className="policy-block">
                  <div>
                    <strong>Policy ID:</strong>{" "}
                    <span className="mono">{policyData.policy_id}</span> (v{policyData.version})
                  </div>
                  <div style={{ marginTop: 6, wordBreak: "break-all" }}>
                    <strong>SHA-256:</strong> <span className="mono">{policyData.sha256}</span>
                  </div>
                  <div className="muted" style={{ marginTop: 6 }}>
                    {policyData.policy.description}
                  </div>
                </div>

                {policyData.policy.bfsi_rules && (
                  <div className="policy-block">
                    <strong>India BFSI Regulatory Guardrails</strong>
                    <ul style={{ marginBottom: 0 }}>
                      <li>
                        <span className="mono">INV_08_TRAI_NUMBERING</span>: Service/Txn/Collection
                        must use{" "}
                        <span className="mono">
                          {policyData.policy.bfsi_rules.trai_numbering.service_prefixes.join(", ")}
                        </span>
                        ; Promotional must use{" "}
                        <span className="mono">
                          {policyData.policy.bfsi_rules.trai_numbering.promotional_prefixes.join(", ")}
                        </span>
                      </li>
                      <li>
                        <span className="mono">INV_09_RBI_CALLING_WINDOW</span>: Collection calls
                        restricted to{" "}
                        <span className="mono">
                          {String(policyData.policy.bfsi_rules.rbi_calling_window.start_hour_ist).padStart(2, "0")}
                          :00–
                          {String(policyData.policy.bfsi_rules.rbi_calling_window.end_hour_ist).padStart(2, "0")}
                          :00 IST
                        </span>
                      </li>
                      <li>
                        <span className="mono">INV_10_DPDP_IMMEDIATE_OPTOUT</span>: Immediate DND
                        acknowledgment &amp; zero pitch continuation
                      </li>
                      <li>
                        <span className="mono">INV_11_HUMAN_HANDOFF</span>: Mandatory escalation on
                        customer human-agent request
                      </li>
                    </ul>
                  </div>
                )}

                <div className="policy-block">
                  <strong>FSM Ordering Rules</strong>
                  <ul style={{ marginBottom: 0 }}>
                    {policyData.policy.fsm.ordering_rules.map((r) => (
                      <li key={r.id}>
                        <span className="mono">{r.id}</span>: {r.before} &rarr; {r.after} (
                        {r.severity})
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="policy-block">
                  <strong>Forbidden Phrase Groups &amp; Checksums</strong>
                  <ul style={{ marginBottom: 0 }}>
                    {Object.entries(policyData.policy.forbidden_groups).map(([code, grp]) => (
                      <li key={code}>
                        <span className="mono">{code}</span> ({grp.severity}) — {grp.phrases.length}{" "}
                        phrases
                      </li>
                    ))}
                    <li>
                      <span className="mono">Verhoeff Aadhaar &amp; Luhn Card</span> — checksum-verified
                      pre-egress redaction
                    </li>
                  </ul>
                </div>

                <div className="policy-block">
                  <strong>Numeric &amp; Tier 2 Thresholds</strong>
                  <div className="mono" style={{ marginTop: 6 }}>
                    APR Bounds: {policyData.policy.numeric_rules.apr_min_percent}% –{" "}
                    {policyData.policy.numeric_rules.apr_max_percent}% (tol{" "}
                    {policyData.policy.numeric_rules.apr_tolerance_percent}%)
                    <br />
                    Max Fee: {policyData.policy.numeric_rules.max_processing_fee_percent}%
                    <br />
                    Tier 2 Pass Below: {policyData.policy.tier2_thresholds.pass_below} | Flag Above:{" "}
                    {policyData.policy.tier2_thresholds.flag_above}
                  </div>
                </div>
              </div>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
