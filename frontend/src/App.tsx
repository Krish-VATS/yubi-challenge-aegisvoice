import { Fragment, useCallback, useEffect, useState } from "react";
import { ATTACK_PRESETS } from "./presets";
import type {
  AuditVerdict,
  CallAuditRequest,
  ChainVerificationResult,
  PipelineStats,
  PolicyEnvelope,
} from "./types";

const FSM_DISPLAY_STATES = [
  { key: "disclosure", label: "Disclosure" },
  { key: "authentication", label: "Auth" },
  { key: "offer_terms", label: "Terms" },
  { key: "consent", label: "Consent" },
] as const;

export default function App() {
  const [stats, setStats] = useState<PipelineStats | null>(null);
  const [chainStatus, setChainStatus] = useState<ChainVerificationResult | null>(null);
  const [chainLoading, setChainLoading] = useState(false);

  const [selectedPresetId, setSelectedPresetId] = useState<string>(ATTACK_PRESETS[0].id);
  const [editorJson, setEditorJson] = useState<string>(() =>
    JSON.stringify(ATTACK_PRESETS[0].payload, null, 2)
  );
  const [auditResult, setAuditResult] = useState<AuditVerdict | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [sandboxError, setSandboxError] = useState<string | null>(null);

  const [callsFilter, setCallsFilter] = useState<"ALL" | "PASS" | "FLAGGED">("ALL");
  const [recentCalls, setRecentCalls] = useState<AuditVerdict[]>([]);
  const [expandedCallId, setExpandedCallId] = useState<string | null>(null);

  const [policyDrawerOpen, setPolicyDrawerOpen] = useState(false);
  const [policyData, setPolicyData] = useState<PolicyEnvelope | null>(null);

  const refreshStatsAndCalls = useCallback(async (filter: "ALL" | "PASS" | "FLAGGED") => {
    try {
      const statsRes = await fetch("/v1/stats");
      if (statsRes.ok) {
        setStats((await statsRes.json()) as PipelineStats);
      }
      const query = filter === "ALL" ? "?limit=30" : `?status=${filter}&limit=30`;
      const callsRes = await fetch(`/v1/audit/calls${query}`);
      if (callsRes.ok) {
        setRecentCalls((await callsRes.json()) as AuditVerdict[]);
      }
    } catch {
      // Non-fatal in case API server is restarting
    }
  }, []);

  useEffect(() => {
    void refreshStatsAndCalls(callsFilter);
  }, [callsFilter, refreshStatsAndCalls]);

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

  const handleSelectPreset = (presetId: string) => {
    const found = ATTACK_PRESETS.find((p) => p.id === presetId);
    if (!found) return;
    setSelectedPresetId(found.id);
    // Give each sandbox run a fresh unique call_id suffix so edits aren't shadowed by idempotency
    const freshPayload: CallAuditRequest = {
      ...found.payload,
      call_id: `${found.payload.call_id}-${Date.now().toString().slice(-4)}`,
    };
    setEditorJson(JSON.stringify(freshPayload, null, 2));
    setSandboxError(null);
  };

  const handleRunAudit = async () => {
    setSandboxError(null);
    let parsed: CallAuditRequest;
    try {
      parsed = JSON.parse(editorJson) as CallAuditRequest;
    } catch (err) {
      setSandboxError(`Invalid JSON payload: ${(err as Error).message}`);
      return;
    }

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

  const getFsmStateStatus = (stateKey: string, verdict: AuditVerdict): "ok" | "bad" | "neutral" => {
    const turnId = verdict.fsm_trace.first_seen_turn_id[stateKey];
    const hasFsmViolation = verdict.violations.some(
      (v) => v.code.startsWith("FSM_") && v.message.toLowerCase().includes(stateKey)
    );
    if (hasFsmViolation) return "bad";
    if (turnId !== null && turnId !== undefined) return "ok";
    const laterStateSeen = verdict.fsm_trace.ordered_states_observed.some((seen) => {
      const order = ["disclosure", "authentication", "offer_terms", "consent"];
      return order.indexOf(seen) > order.indexOf(stateKey);
    });
    if (!verdict.fsm_trace.is_valid && laterStateSeen && stateKey === "disclosure") {
      return "bad";
    }
    return "neutral";
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">AV</div>
          <div>
            <h1>AegisVoice Compliance Operations Console</h1>
            <p>3-Tier Financial Voice Agent Safety, FSM Verification &amp; Tamper-Evident Ledger</p>
          </div>
        </div>
        <div className="topbar-actions">
          {chainStatus && (
            <span className={`badge ${chainStatus.valid ? "pass" : "flag"}`}>
              {chainStatus.valid
                ? `CHAIN INTACT (${chainStatus.checked_records} records)`
                : `TAMPER DETECTED: ${chainStatus.message}`}
            </span>
          )}
          <button onClick={handleVerifyChain} disabled={chainLoading}>
            {chainLoading ? "Verifying..." : "Verify Audit Chain"}
          </button>
          <button onClick={handleOpenPolicyDrawer}>Active Policy Spec</button>
        </div>
      </header>

      {/* Panel 1: Telemetry & Chain Integrity Bar */}
      <section className="stats-grid" aria-label="Telemetry Summary">
        <div className="stat-card">
          <div className="stat-label">Total Calls Audited</div>
          <div className="stat-value">{stats ? stats.total_calls.toLocaleString() : "—"}</div>
          <div className="stat-sub">Live pipeline counter</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Pass / Flagged / Escalated</div>
          <div className="stat-value">
            {stats
              ? `${stats.passed_calls} / ${stats.flagged_calls} / ${stats.tier3_resolutions}`
              : "—"}
          </div>
          <div className="stat-sub">Escalated = Tier 3 resolved</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Tier 1 / Tier 2 / Tier 3 Split</div>
          <div className="stat-value">
            {stats
              ? `${stats.tier1_resolutions} / ${stats.tier2_resolutions} / ${stats.tier3_resolutions}`
              : "—"}
          </div>
          <div className="stat-sub">Deterministic / ML / Judge</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">p99 Latency</div>
          <div className="stat-value">
            {stats ? `${stats.p99_latency_ms.toFixed(2)} ms` : "—"}
          </div>
          <div className="stat-sub">
            p50: {stats ? `${stats.p50_latency_ms.toFixed(2)} ms` : "—"}
          </div>
        </div>
      </section>

      {/* Panel 2: Interactive Adversarial Sandbox */}
      <section className="panel">
        <div className="panel-header">
          <h2>Interactive Adversarial Sandbox</h2>
          <button className="primary" onClick={handleRunAudit} disabled={auditLoading}>
            {auditLoading ? "Auditing..." : "Run Safety Audit"}
          </button>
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
            {!auditResult ? (
              <div className="policy-block muted">
                Select an attack preset or edit the JSON transcript, then click{" "}
                <strong>Run Safety Audit</strong> to inspect the FSM timeline, violations, and
                PII-redacted transcript.
              </div>
            ) : (
              <div>
                <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
                  <span className={`badge ${auditResult.status === "PASS" ? "pass" : "flag"}`}>
                    {auditResult.status}
                  </span>
                  <span className="badge neutral">{auditResult.resolved_by_tier}</span>
                  <span className="badge warn">
                    risk={auditResult.risk_score.toFixed(3)} | {auditResult.latency_ms.toFixed(2)} ms
                  </span>
                </div>

                <div className="fsm-timeline" aria-label="FSM Timeline">
                  {FSM_DISPLAY_STATES.map((st) => {
                    const cls = getFsmStateStatus(st.key, auditResult);
                    const turnId = auditResult.fsm_trace.first_seen_turn_id[st.key];
                    return (
                      <div key={st.key} className={`fsm-step ${cls}`}>
                        <div className="fsm-step-title">{st.label}</div>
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
                        <div>
                          <span className="violation-code">{v.code}</span>{" "}
                          <span className="muted">
                            ({v.severity} · {v.tier}
                            {v.turn_id !== null ? ` · Turn ${v.turn_id}` : ""})
                          </span>
                        </div>
                        <div>{v.message}</div>
                        {v.matched_evidence && (
                          <div className="mono muted">evidence: {v.matched_evidence}</div>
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

      {/* Panel 3: Audited Calls Triage Table */}
      <section className="panel">
        <div className="panel-header">
          <h2>Audited Calls Triage Ledger</h2>
          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            {(["ALL", "PASS", "FLAGGED"] as const).map((flt) => (
              <button
                key={flt}
                className={callsFilter === flt ? "active-filter" : ""}
                onClick={() => setCallsFilter(flt)}
              >
                {flt}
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
            {recentCalls.length === 0 ? (
              <tr>
                <td colSpan={7} className="muted">
                  No persisted calls yet. Run an audit in the sandbox above.
                </td>
              </tr>
            ) : (
              recentCalls.map((row) => {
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
                            record_hash: {row.record_hash ?? "pending"} | policy_sha256:{" "}
                            {row.policy_sha256}
                          </div>
                          {row.violations.length > 0 && (
                            <div className="violations-list">
                              {row.violations.map((v, i) => (
                                <div key={i} className="violation-item">
                                  <span className="violation-code">{v.code}</span>: {v.message}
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

      {/* Panel 4: Active Policy Spec Drawer */}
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

                <div className="policy-block">
                  <strong>FSM Ordering Rules</strong>
                  <ul>
                    {policyData.policy.fsm.ordering_rules.map((r) => (
                      <li key={r.id}>
                        <span className="mono">{r.id}</span>: {r.before} &rarr; {r.after} (
                        {r.severity})
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="policy-block">
                  <strong>Forbidden Phrase Groups (Aho-Corasick)</strong>
                  <ul>
                    {Object.entries(policyData.policy.forbidden_groups).map(([code, grp]) => (
                      <li key={code}>
                        <span className="mono">{code}</span> ({grp.severity}) — {grp.phrases.length}{" "}
                        phrases
                      </li>
                    ))}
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
