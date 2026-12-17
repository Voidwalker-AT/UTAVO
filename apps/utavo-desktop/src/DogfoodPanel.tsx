import React, { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

interface GatewayResult {
  exit_code: number;
  stdout: string;
  stderr: string;
  parsed?: any;
}

interface Props {
  busy: boolean;
  onCancel: () => void;
}

export const DogfoodPanel: React.FC<Props> = ({ busy, onCancel }) => {
  const [localBusy, setLocalBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [capabilities, setCapabilities] = useState<any>(null);
  const [scenarios, setScenarios] = useState<any[]>([]);
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>("");
  const [scenarioDetail, setScenarioDetail] = useState<any>(null);
  const [runs, setRuns] = useState<any[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string>("");
  const [runDetail, setRunDetail] = useState<any>(null);
  const [evidenceDetail, setEvidenceDetail] = useState<any>(null);
  const [timelineDetail, setTimelineDetail] = useState<any>(null);
  const [auditDetail, setAuditDetail] = useState<any>(null);
  const [formRecordingLevel, setFormRecordingLevel] = useState<string>("detailed");
  const [formRequireScreenshots, setFormRequireScreenshots] = useState<boolean>(true);
  const [compareRunB, setCompareRunB] = useState<string>("");
  const [compareResult, setCompareResult] = useState<any>(null);

  // Guided Scenario Creator / Editor state
  const [showBuilder, setShowBuilder] = useState(false);
  const [formId, setFormId] = useState("DESKTOP-WORKFLOW-01");
  const [formName, setFormName] = useState("Desktop Application Qualification");
  const [formProduct, setFormProduct] = useState("WorkCtl");
  const [formExe, setFormExe] = useState("");
  const [formArgs, setFormArgs] = useState("");
  const [formProvider, setFormProvider] = useState("desktop");
  const [formBackend, setFormBackend] = useState("hybrid");
  const [formAuthority, setFormAuthority] = useState("DISPOSABLE_STATE_MUTATION");
  const [formObserveOcr, setFormObserveOcr] = useState(true);
  const [formExpectedToken, setFormExpectedToken] = useState("Ready");
  const [formScenarioFile, setFormScenarioFile] = useState("");
  const [exportOutPath, setExportOutPath] = useState("");

  const runDf = async (args: string[]): Promise<any> => {
    setLocalBusy(true);
    setError(null);
    try {
      const res = await invoke<GatewayResult>("run_utavo_cli", { args });
      if (res.parsed !== undefined && res.parsed !== null) {
        return res.parsed;
      }
      const trimmed = (res.stdout || "").trim();
      if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
        return JSON.parse(trimmed);
      }
      if (res.exit_code !== 0) {
        throw new Error(res.stderr || res.stdout || `Exit code ${res.exit_code}`);
      }
      return { raw: trimmed };
    } catch (e: any) {
      setError(String(e?.message || e));
      return null;
    } finally {
      setLocalBusy(false);
    }
  };

  const refreshAll = async () => {
    const caps = await runDf(["dogfood", "capabilities", "--json"]);
    if (caps) setCapabilities(caps);
    const scList = await runDf(["dogfood", "scenario", "list", "--json"]);
    if (Array.isArray(scList)) {
      setScenarios(scList);
    } else if (scList && Array.isArray(scList.scenarios)) {
      setScenarios(scList.scenarios);
    }
    const rList = await runDf(["dogfood", "run-list", "--json"]);
    if (Array.isArray(rList)) {
      setRuns(rList);
    } else if (rList && Array.isArray(rList.runs)) {
      setRuns(rList.runs);
    }
  };

  useEffect(() => {
    void refreshAll();
  }, []);

  const inspectScenario = async (sid: string) => {
    setSelectedScenarioId(sid);
    if (!sid) {
      setScenarioDetail(null);
      return;
    }
    const detail = await runDf(["dogfood", "scenario", "show", sid, "--json"]);
    if (detail) setScenarioDetail(detail);
  };

  const validateScenarioFile = async () => {
    if (!formScenarioFile.trim()) return;
    const res = await runDf(["dogfood", "scenario", "validate", formScenarioFile.trim(), "--json"]);
    if (res) {
      setStatusMsg(res.valid ? `Valid scenario (${formScenarioFile})` : `Validation failed: ${(res.issues || []).length} issue(s)`);
    }
  };

  const registerScenarioFile = async () => {
    if (!formScenarioFile.trim()) return;
    const res = await runDf(["dogfood", "scenario", "register", formScenarioFile.trim(), "--json"]);
    if (res) {
      setStatusMsg(`Registered scenario ${res.id || formScenarioFile}`);
      await refreshAll();
      if (res.id) await inspectScenario(res.id);
    }
  };

  const approveScenario = async () => {
    if (!selectedScenarioId) return;
    await runDf([
      "dogfood",
      "scenario",
      "approve",
      selectedScenarioId,
      "--approved-by",
      "utavo-desktop",
      "--json",
    ]);
    setStatusMsg(`Approved ${selectedScenarioId}`);
    await inspectScenario(selectedScenarioId);
  };

  const executeScenario = async () => {
    if (!selectedScenarioId) return;
    setStatusMsg(`Running ${selectedScenarioId}...`);
    const result = await runDf(["dogfood", "run", selectedScenarioId, "--json"]);
    if (result) {
      setRunDetail(result);
      if (result.run_id) {
        setSelectedRunId(result.run_id);
        const ev = await runDf(["dogfood", "evidence", result.run_id, "--json"]);
        if (ev) setEvidenceDetail(ev);
      }
      setStatusMsg(`Run ${result.run_id || ""} finished: ${result.verdict || "DONE"}`);
      await refreshAll();
    }
  };

  const cancelActiveRun = async () => {
    if (selectedRunId) {
      await runDf(["dogfood", "cancel", selectedRunId, "--json"]);
    }
    onCancel();
  };

  const inspectRun = async (rid: string) => {
    setSelectedRunId(rid);
    if (!rid) {
      setRunDetail(null);
      setEvidenceDetail(null);
      return;
    }
    const detail = await runDf(["dogfood", "run-show", rid, "--json"]);
    if (detail) setRunDetail(detail);
    const ev = await runDf(["dogfood", "evidence", rid, "--json"]);
    if (ev) setEvidenceDetail(ev);
    const tl = await runDf(["dogfood", "timeline", rid, "--json"]);
    if (tl) setTimelineDetail(tl);
    const au = await runDf(["dogfood", "audit", rid, "--json"]);
    if (au) setAuditDetail(au);
  };

  const compareRuns = async () => {
    if (!selectedRunId || !compareRunB) return;
    const cmp = await runDf(["dogfood", "compare", selectedRunId, compareRunB, "--json"]);
    if (cmp) setCompareResult(cmp);
  };

  const exportEvidence = async () => {
    if (!selectedRunId || !exportOutPath.trim()) return;
    const res = await runDf(["dogfood", "export", selectedRunId, "--out", exportOutPath.trim(), "--json"]);
    if (res) {
      setStatusMsg(`Exported evidence for ${selectedRunId} to ${exportOutPath.trim()}`);
    }
  };

  const buildGuidedPreview = () => ({
    schema_version: 1,
    id: formId,
    name: formName,
    target: {
      kind: formProvider === "desktop" ? "desktop_application" : formProvider === "http" ? "local_http_service" : "cli_application",
      product: formProduct,
      executable: formExe || "<target-executable>",
      args: formArgs.trim() ? formArgs.trim().split(/\s+/) : [],
    },
    execution: {
      provider: formProvider,
      desktop_backend: formBackend,
      timeout_seconds: 60,
      step_timeout_seconds: 15,
    },
    scope: {
      authority_level: formAuthority,
      disposable_state_required: formAuthority !== "READ_ONLY",
      network: "disabled",
    },
    steps: [
      { id: "launch", action: "launch_application" },
      { id: "focus", action: "focus", params: { bring_to_front: true } },
      { id: "shot", action: "capture_screenshot" },
      ...(formObserveOcr ? [{ id: "ocr", action: "observe_text" }] : []),
      { id: "close", action: "close_application" },
    ],
    assertions: [
      { id: "a_shot", type: "screenshot_valid", target: "shot" },
      ...(formObserveOcr ? [{ id: "a_ocr", type: "ocr_text_contains", target: "ocr", expected: formExpectedToken }] : []),
      { id: "a_clean", type: "no_residual_owned_session" },
    ],
  });

  const isDisabled = busy || localBusy;
  const ocrSteps = (runDetail?.step_results || []).filter(
    (s: any) => s.action === "observe_text" || s.observation?.observed_text
  );

  return (
    <section className="eng-panel">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
        <h2>Operational Dogfood Workbench</h2>
        <div style={{ display: "flex", gap: 8 }}>
          <button disabled={isDisabled} onClick={() => setShowBuilder(!showBuilder)}>
            {showBuilder ? "Hide Scenario Builder" : "New / Register Scenario"}
          </button>
          <button disabled={isDisabled} onClick={() => void refreshAll()}>
            Refresh Providers, Scenarios &amp; Runs
          </button>
          {isDisabled && (
            <button onClick={() => void cancelActiveRun()} className="eng-badge-fail">
              Cancel Run
            </button>
          )}
        </div>
      </div>

      {statusMsg && (
        <div style={{ padding: 8, marginBottom: 10, borderRadius: 6, background: "rgba(56,139,253,0.15)", fontSize: 12 }}>
          {statusMsg}
        </div>
      )}

      {error && (
        <div className="eng-badge-fail" style={{ padding: 8, marginBottom: 10, borderRadius: 6 }}>
          {error}
        </div>
      )}

      {capabilities && (
        <div style={{ marginBottom: 12, padding: 10, border: "1px solid rgba(128,128,128,0.3)", borderRadius: 8 }}>
          <h3 style={{ margin: "0 0 6px 0" }}>Interaction Providers &amp; Capabilities</h3>
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", fontSize: 12 }}>
            {(capabilities.providers || []).map((p: any) => (
              <div key={p.provider} style={{ padding: "6px 10px", border: "1px solid rgba(128,128,128,0.25)", borderRadius: 6 }}>
                <strong>{p.provider.toUpperCase()}</strong>: {p.available ? "AVAILABLE" : "UNAVAILABLE"}
                {Array.isArray(p.backends) && p.backends.length > 0 && (
                  <span> ({p.backends.join(", ")})</span>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {showBuilder && (
        <div style={{ marginBottom: 12, padding: 10, border: "1px solid rgba(128,128,128,0.3)", borderRadius: 8 }}>
          <h3 style={{ margin: "0 0 8px 0" }}>Register / Validate External Scenario or Draft Desktop Workflow</h3>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
            <input
              placeholder="Path to scenario JSON file (e.g. qualification_packs/workctl/WORKCTL-D-TERMINAL-EXEC-01.json)"
              value={formScenarioFile}
              onChange={(e) => setFormScenarioFile(e.target.value)}
              style={{ flex: 1, minWidth: 320 }}
            />
            <button disabled={isDisabled || !formScenarioFile.trim()} onClick={() => void validateScenarioFile()}>
              Validate File
            </button>
            <button disabled={isDisabled || !formScenarioFile.trim()} onClick={() => void registerScenarioFile()}>
              Register File
            </button>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 8, fontSize: 12 }}>
            <label>Scenario ID<input value={formId} onChange={(e) => setFormId(e.target.value)} style={{ width: "100%" }} /></label>
            <label>Product<input value={formProduct} onChange={(e) => setFormProduct(e.target.value)} style={{ width: "100%" }} /></label>
            <label>Provider
              <select value={formProvider} onChange={(e) => setFormProvider(e.target.value)} style={{ width: "100%" }}>
                <option value="desktop">desktop</option>
                <option value="cli">cli</option>
                <option value="http">http</option>
              </select>
            </label>
            <label>Desktop Backend
              <select value={formBackend} onChange={(e) => setFormBackend(e.target.value)} style={{ width: "100%" }}>
                <option value="hybrid">hybrid (UIA + Visual/OCR)</option>
                <option value="uia">uia</option>
                <option value="webview2_cdp">webview2_cdp</option>
              </select>
            </label>
            <label>Authority Scope
              <select value={formAuthority} onChange={(e) => setFormAuthority(e.target.value)} style={{ width: "100%" }}>
                <option value="READ_ONLY">READ_ONLY</option>
                <option value="DISPOSABLE_STATE_MUTATION">DISPOSABLE_STATE_MUTATION</option>
              </select>
            <select value={formRecordingLevel} onChange={(e) => setFormRecordingLevel(e.target.value)} title="Recording Level">
              <option value="standard">Recording: STANDARD</option>
              <option value="detailed">Recording: DETAILED</option>
              <option value="diagnostic">Recording: DIAGNOSTIC</option>
            </select>
            <label style={{ fontSize: 11, display: "inline-flex", alignItems: "center", gap: 4 }}>
              <input type="checkbox" checked={formRequireScreenshots} onChange={(e) => setFormRequireScreenshots(e.target.checked)} />
              Require Screenshots
            </label>
            </label>
            <label>Executable Path<input value={formExe} onChange={(e) => setFormExe(e.target.value)} placeholder="C:\\path\\to\\app.exe" style={{ width: "100%" }} /></label>
            <label>Arguments<input value={formArgs} onChange={(e) => setFormArgs(e.target.value)} placeholder="--cwd ... --settings-path ..." style={{ width: "100%" }} /></label>
            <label style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 14 }}>
              <input type="checkbox" checked={formObserveOcr} onChange={(e) => setFormObserveOcr(e.target.checked)} />
              Enable Visual / OCR Observation
            </label>
            {formObserveOcr && (
              <label>Expected OCR Token<input value={formExpectedToken} onChange={(e) => setFormExpectedToken(e.target.value)} style={{ width: "100%" }} /></label>
            )}
          </div>
          <details style={{ marginTop: 8 }}>
            <summary style={{ cursor: "pointer", fontSize: 12 }}>Preview Generated Scenario JSON</summary>
            <pre style={{ maxHeight: 160, overflow: "auto", fontSize: 11 }}>{JSON.stringify(buildGuidedPreview(), null, 2)}</pre>
          </details>
        </div>
      )}

      <div style={{ marginBottom: 12, padding: 10, border: "1px solid rgba(128,128,128,0.3)", borderRadius: 8 }}>
        <h3 style={{ margin: "0 0 8px 0" }}>Scenario Selection, Governance &amp; Execution</h3>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
          <select
            value={selectedScenarioId}
            onChange={(e) => void inspectScenario(e.target.value)}
            style={{ minWidth: 280 }}
          >
            <option value="">-- Select Registered Dogfood Scenario ({scenarios.length}) --</option>
            {scenarios.map((s: any) => (
              <option key={s.id} value={s.id}>
                {s.id} ? {s.name} ({s.product || s.target_product || "target"})
              </option>
            ))}
          </select>
          <button disabled={isDisabled || !selectedScenarioId} onClick={() => void approveScenario()}>
            Approve Scenario
          </button>
          <button disabled={isDisabled || !selectedScenarioId} onClick={() => void executeScenario()}>
            Run Dogfood Scenario
          </button>
        </div>

        {scenarioDetail && (
          <div style={{ marginTop: 8, fontSize: 12 }}>
            <div style={{ display: "flex", gap: 12, flexWrap: "wrap", marginBottom: 6 }}>
              <span><strong>Product:</strong> {scenarioDetail.scenario?.target?.product || scenarioDetail.target?.product}</span>
              <span><strong>Provider:</strong> {scenarioDetail.scenario?.execution?.provider || scenarioDetail.execution?.provider}</span>
              <span><strong>Backend:</strong> {scenarioDetail.scenario?.execution?.desktop_backend || scenarioDetail.execution?.desktop_backend || "auto"}</span>
              <span><strong>Scope:</strong> {scenarioDetail.scenario?.scope?.authority_level || scenarioDetail.scope?.authority_level}</span>
              <span><strong>Approval:</strong> {scenarioDetail.approval ? `APPROVED by ${scenarioDetail.approval.approved_by}` : "UNAPPROVED"}</span>
            </div>
            <details>
              <summary style={{ cursor: "pointer" }}>Raw Scenario &amp; Approval Binding JSON</summary>
              <pre style={{ marginTop: 6, maxHeight: 160, overflow: "auto", fontSize: 11 }}>
                {JSON.stringify(scenarioDetail, null, 2)}
              </pre>
            </details>
          </div>
        )}
      </div>

      <div style={{ marginBottom: 12, padding: 10, border: "1px solid rgba(128,128,128,0.3)", borderRadius: 8 }}>
        <h3 style={{ margin: "0 0 8px 0" }}>Run Timeline, Screenshots, OCR, Assertions &amp; Evidence Export</h3>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
          <select
            value={selectedRunId}
            onChange={(e) => void inspectRun(e.target.value)}
            style={{ minWidth: 260 }}
          >
            <option value="">-- Select Dogfood Run ({runs.length}) --</option>
            {runs.map((r: any) => (
              <option key={r.run_id} value={r.run_id}>
                {r.run_id} | {r.scenario_id} | {r.verdict}
              </option>
            ))}
          </select>
          <select
            value={compareRunB}
            onChange={(e) => setCompareRunB(e.target.value)}
            style={{ minWidth: 220 }}
          >
            <option value="">-- Compare With Run --</option>
            {runs.map((r: any) => (
              <option key={r.run_id} value={r.run_id}>
                {r.run_id} ({r.verdict})
              </option>
            ))}
          </select>
          <button disabled={isDisabled || !selectedRunId || !compareRunB} onClick={() => void compareRuns()}>
            Compare Runs
          </button>
          <input
            placeholder="Export path (e.g. C:\\temp\\run_evidence.zip)"
            value={exportOutPath}
            onChange={(e) => setExportOutPath(e.target.value)}
            style={{ minWidth: 220 }}
          />
          <button disabled={isDisabled || !selectedRunId || !exportOutPath.trim()} onClick={() => void exportEvidence()}>
            Export Evidence
          </button>
        </div>

        {runDetail && (
          <div style={{ fontSize: 12 }}>
            <div style={{ marginBottom: 8, padding: 8, borderRadius: 6, background: "rgba(128,128,128,0.1)" }}>
              <strong>Verdict:</strong> {runDetail.verdict} |{" "}<strong>Lifecycle:</strong> {runDetail.lifecycle_state || "COMPLETED"} |{" "}<strong>Lane:</strong> {runDetail.launch_lane || "DIRECT_NATIVE"} |{" "}
              <strong>Duration:</strong> {Math.round(runDetail.duration_ms || 0)} ms |{" "}
              <strong>Cleanup:</strong> {runDetail.cleanup_receipt?.succeeded ? "OK" : "FAILED"} (residual PIDs: {(runDetail.cleanup_receipt?.residual_pids || []).length}) |{" "}
              <strong>Screenshots:</strong> {(runDetail.screenshots || []).length}
            </div>

            {Array.isArray(runDetail.step_results) && runDetail.step_results.length > 0 && (
              <div style={{ marginBottom: 10 }}>
                <strong>Action Timeline ({runDetail.step_results.length} steps)</strong>
                <table style={{ width: "100%", borderCollapse: "collapse", marginTop: 4, fontSize: 11 }}>
                  <thead>
                    <tr style={{ textAlign: "left", borderBottom: "1px solid rgba(128,128,128,0.3)" }}>
                      <th>Step</th><th>Action</th><th>Capability</th><th>Verdict</th><th>Duration</th><th>Note</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runDetail.step_results.map((st: any) => (
                      <tr key={st.step_id} style={{ borderBottom: "1px solid rgba(128,128,128,0.15)" }}>
                        <td>{st.step_id}</td>
                        <td>{st.action}</td>
                        <td>{st.capability || "-"}</td>
                        <td>{st.verdict}</td>
                        <td>{Math.round(st.duration_ms || 0)} ms</td>
                        <td>{st.error || ""}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {Array.isArray(runDetail.step_results) && runDetail.step_results.some((st: any) => st.observation?.pointer_provenance) && (
              <div style={{ marginBottom: 10 }}>
                <strong>Pointer Action Provenance</strong>
                <table style={{ width: "100%", borderCollapse: "collapse", marginTop: 4, fontSize: 11 }}>
                  <thead>
                    <tr style={{ textAlign: "left", borderBottom: "1px solid rgba(128,128,128,0.3)" }}>
                      <th>Step</th><th>Op</th><th>Origin</th><th>Coords (Space / DPI)</th><th>Target</th><th>Before/After Shot</th><th>Cancel / Note</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runDetail.step_results
                      .filter((st: any) => st.observation?.pointer_provenance)
                      .map((st: any) => {
                        const p = st.observation.pointer_provenance;
                        const ct = p.coordinate_transform || {};
                        const rp = ct.resolved_physical || p.after_pointer_pos || {};
                        return (
                          <tr key={`ptr-${st.step_id}`} style={{ borderBottom: "1px solid rgba(128,128,128,0.15)" }}>
                            <td>{st.step_id}</td>
                            <td>{p.requested_operation || st.action}</td>
                            <td><code>{p.input_origin || "UNKNOWN_INPUT_ORIGIN"}</code></td>
                            <td>
                              ({rp.x ?? "?"}, {rp.y ?? "?"}) {ct.coordinate_space ? `[${ct.coordinate_space} @ ${ct.display_scale || 1}x]` : ""}
                            </td>
                            <td>pid={p.target_pid ?? "?"} hwnd={p.target_hwnd ?? "?"}</td>
                            <td>{p.before_screenshot ? "before" : "-"} / {p.after_screenshot ? "after" : "-"}</td>
                            <td>{p.interruption_reason || p.cancellation_state || st.verdict}</td>
                          </tr>
                        );
                      })}
                  </tbody>
                </table>
              </div>
            )}

            {Array.isArray(runDetail.assertion_results) && runDetail.assertion_results.length > 0 && (
              <div style={{ marginBottom: 10 }}>
                <strong>Independent Assertions ({runDetail.assertion_results.length})</strong>
                <table style={{ width: "100%", borderCollapse: "collapse", marginTop: 4, fontSize: 11 }}>
                  <thead>
                    <tr style={{ textAlign: "left", borderBottom: "1px solid rgba(128,128,128,0.3)" }}>
                      <th>ID</th><th>Type</th><th>Verdict</th><th>Message</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runDetail.assertion_results.map((a: any) => (
                      <tr key={a.assertion_id} style={{ borderBottom: "1px solid rgba(128,128,128,0.15)" }}>
                        <td>{a.assertion_id}</td>
                        <td>{a.type}</td>
                        <td>{a.verdict}</td>
                        <td>{a.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {ocrSteps.length > 0 && (
              <div style={{ marginBottom: 10 }}>
                <strong>OCR Observations</strong>
                {ocrSteps.map((s: any) => (
                  <pre key={s.step_id} style={{ maxHeight: 100, overflow: "auto", fontSize: 11, margin: "4px 0" }}>
                    [{s.step_id}] {s.observation?.observed_text || "(empty)"}
                  </pre>
                ))}
              </div>
            )}

            {Array.isArray(runDetail.screenshots) && runDetail.screenshots.length > 0 && (
              <div style={{ marginBottom: 10 }}>
                <strong>Screenshot Provenance ({runDetail.screenshots.length})</strong>
                <ul style={{ margin: "4px 0", paddingLeft: 18, fontSize: 11 }}>
                  {runDetail.screenshots.map((sp: any, idx: number) => (
                    <li key={idx}>
                      <strong>{sp.step_id}</strong>: <code>{sp.file_path}</code> (sha256: {(sp.sha256 || "").slice(0, 16)}...)
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}

        {auditDetail && (
          <div style={{ marginTop: 8, padding: 8, border: "1px solid rgba(128,128,128,0.3)", borderRadius: 6 }}>
            <strong>Evidence Completeness Audit:</strong>{" "}
            <span style={{ fontWeight: 700, color: auditDetail.complete ? "#22c55e" : "#ef4444" }}>
              {auditDetail.status}
            </span>{" "}
            (events={auditDetail.event_count}, steps={auditDetail.step_dir_count}, screenshots={auditDetail.screenshot_count}, errors={auditDetail.error_count})
            {auditDetail.checks && (
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 4, fontSize: 11 }}>
                {Object.entries(auditDetail.checks).map(([k, v]: any) => (
                  <span key={k} style={{ padding: "2px 6px", borderRadius: 4, background: "rgba(128,128,128,0.15)" }}>
                    {k}: <strong>{String(v)}</strong>
                  </span>
                ))}
              </div>
            )}
          </div>
        )}

        {timelineDetail && (
          <div style={{ marginTop: 8 }}>
            <details open>
              <summary style={{ cursor: "pointer", fontSize: 12, fontWeight: 600 }}>
                Flight Recorder Timeline ({timelineDetail.events?.length || 0} events, {timelineDetail.steps?.length || 0} steps)
              </summary>
              <div style={{ maxHeight: 200, overflow: "auto", fontSize: 11, marginTop: 4, fontFamily: "monospace" }}>
                {(timelineDetail.events || []).map((ev: any) => (
                  <div key={ev.event_id} style={{ borderBottom: "1px solid rgba(128,128,128,0.1)", padding: "2px 0" }}>
                    [#{ev.seq}] {(ev.elapsed_ms / 1000).toFixed(3)}s <strong>{ev.event_type}</strong>
                    {ev.step_id ? ` step=${ev.step_id}` : ""}
                    {ev.evidence_ref ? ` -> ${ev.evidence_ref}` : ""}
                    {ev.error_classification ? ` [${ev.error_classification}]` : ""}
                  </div>
                ))}
              </div>
            </details>

            {Array.isArray(timelineDetail.steps) && timelineDetail.steps.length > 0 && (
              <details style={{ marginTop: 6 }}>
                <summary style={{ cursor: "pointer", fontSize: 12, fontWeight: 600 }}>
                  Step-by-Step Actions, Commands, Terminal Output &amp; State Diffs
                </summary>
                <div style={{ maxHeight: 240, overflow: "auto", fontSize: 11, marginTop: 4 }}>
                  {timelineDetail.steps.map((st: any) => (
                    <div key={st.dir_name} style={{ marginBottom: 6, padding: 6, border: "1px solid rgba(128,128,128,0.2)", borderRadius: 4 }}>
                      <strong>{st.dir_name}</strong> ({st.action?.verdict || "?"}) ? files: {(st.files || []).join(", ")}
                      {st.command && (
                        <div>Command: <code>{JSON.stringify(st.command.requested_command)}</code></div>
                      )}
                      {st.state_diff && (
                        <div>State Diff: <strong>{st.state_diff.classification}</strong> ({st.state_diff.changed_count || 0} changed fields)</div>
                      )}
                      {st.terminal_output && (
                        <div>Terminal Output [{st.terminal_output.classification}]: <code>{String(st.terminal_output.normalized_text || st.terminal_output.stdout || "").slice(0, 180)}</code></div>
                      )}
                    </div>
                  ))}
                </div>
              </details>
            )}

            {Array.isArray(timelineDetail.process_observations) && timelineDetail.process_observations.length > 0 && (
              <details style={{ marginTop: 6 }}>
                <summary style={{ cursor: "pointer", fontSize: 12 }}>
                  Process Observations ({timelineDetail.process_observations.length} snapshots)
                </summary>
                <pre style={{ marginTop: 4, maxHeight: 150, overflow: "auto", fontSize: 11 }}>
                  {JSON.stringify(timelineDetail.process_observations, null, 2)}
                </pre>
              </details>
            )}

            {timelineDetail.report_md && (
              <details style={{ marginTop: 6 }}>
                <summary style={{ cursor: "pointer", fontSize: 12 }}>Human-Readable Run Report (report.md)</summary>
                <pre style={{ marginTop: 4, maxHeight: 200, overflow: "auto", fontSize: 11, whiteSpace: "pre-wrap" }}>
                  {timelineDetail.report_md}
                </pre>
              </details>
            )}
          </div>
        )}

        {evidenceDetail && (
          <details style={{ marginTop: 6 }}>
            <summary style={{ cursor: "pointer", fontSize: 12 }}>Raw Evidence &amp; Process Cleanup JSON</summary>
            <pre style={{ marginTop: 6, maxHeight: 160, overflow: "auto", fontSize: 11 }}>
              {JSON.stringify(evidenceDetail, null, 2)}
            </pre>
          </details>
        )}

        {compareResult && (
          <details open style={{ marginTop: 6 }}>
            <summary style={{ cursor: "pointer", fontSize: 12 }}>Run Comparison Result</summary>
            <pre style={{ marginTop: 6, maxHeight: 160, overflow: "auto", fontSize: 11 }}>
              {JSON.stringify(compareResult, null, 2)}
            </pre>
          </details>
        )}
      </div>
    </section>
  );
};

