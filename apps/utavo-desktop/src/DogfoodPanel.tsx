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
  const [capabilities, setCapabilities] = useState<any>(null);
  const [scenarios, setScenarios] = useState<any[]>([]);
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>("");
  const [scenarioDetail, setScenarioDetail] = useState<any>(null);
  const [runs, setRuns] = useState<any[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string>("");
  const [runDetail, setRunDetail] = useState<any>(null);
  const [evidenceDetail, setEvidenceDetail] = useState<any>(null);
  const [compareRunB, setCompareRunB] = useState<string>("");
  const [compareResult, setCompareResult] = useState<any>(null);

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
    await inspectScenario(selectedScenarioId);
  };

  const executeScenario = async () => {
    if (!selectedScenarioId) return;
    const result = await runDf(["dogfood", "run", selectedScenarioId, "--json"]);
    if (result) {
      setRunDetail(result);
      if (result.run_id) setSelectedRunId(result.run_id);
      await refreshAll();
    }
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
  };

  const compareRuns = async () => {
    if (!selectedRunId || !compareRunB) return;
    const cmp = await runDf(["dogfood", "compare", selectedRunId, compareRunB, "--json"]);
    if (cmp) setCompareResult(cmp);
  };

  const isDisabled = busy || localBusy;

  return (
    <section className="eng-panel">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
        <h2>Operational Dogfood Workbench</h2>
        <div style={{ display: "flex", gap: 8 }}>
          <button disabled={isDisabled} onClick={() => void refreshAll()}>
            Refresh Providers, Scenarios &amp; Runs
          </button>
          {isDisabled && (
            <button onClick={onCancel} className="eng-badge-fail">
              Cancel Run
            </button>
          )}
        </div>
      </div>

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

      <div style={{ marginBottom: 12, padding: 10, border: "1px solid rgba(128,128,128,0.3)", borderRadius: 8 }}>
        <h3 style={{ margin: "0 0 8px 0" }}>Scenario Selection, Governance &amp; Execution</h3>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
          <select
            value={selectedScenarioId}
            onChange={(e) => void inspectScenario(e.target.value)}
            style={{ minWidth: 260 }}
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
          <pre style={{ marginTop: 8, maxHeight: 160, overflow: "auto", fontSize: 11 }}>
            {JSON.stringify(scenarioDetail, null, 2)}
          </pre>
        )}
      </div>

      <div style={{ marginBottom: 12, padding: 10, border: "1px solid rgba(128,128,128,0.3)", borderRadius: 8 }}>
        <h3 style={{ margin: "0 0 8px 0" }}>Historical Runs, Step/Assertion Trace &amp; Evidence</h3>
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
        </div>

        {runDetail && (
          <div style={{ fontSize: 12 }}>
            <div style={{ marginBottom: 6 }}>
              <strong>Verdict:</strong> {runDetail.verdict} |{" "}
              <strong>Duration:</strong> {Math.round(runDetail.duration_ms || 0)} ms |{" "}
              <strong>Cleanup:</strong> {runDetail.cleanup_receipt?.succeeded ? "OK" : "FAILED"} |{" "}
              <strong>Screenshots:</strong> {(runDetail.screenshots || []).length}
            </div>
            {Array.isArray(runDetail.step_results) && runDetail.step_results.length > 0 && (
              <div style={{ marginBottom: 6 }}>
                <strong>Steps:</strong>{" "}
                {runDetail.step_results.map((st: any) => `${st.step_id}[${st.action}:${st.verdict}]`).join(" -> ")}
              </div>
            )}
            {Array.isArray(runDetail.assertion_results) && runDetail.assertion_results.length > 0 && (
              <div style={{ marginBottom: 6 }}>
                <strong>Assertions:</strong>{" "}
                {runDetail.assertion_results.map((asrt: any) => `${asrt.assertion_id}:${asrt.verdict}`).join(", ")}
              </div>
            )}
          </div>
        )}

        {evidenceDetail && (
          <pre style={{ marginTop: 8, maxHeight: 160, overflow: "auto", fontSize: 11 }}>
            {JSON.stringify(evidenceDetail, null, 2)}
          </pre>
        )}

        {compareResult && (
          <pre style={{ marginTop: 8, maxHeight: 160, overflow: "auto", fontSize: 11 }}>
            {JSON.stringify(compareResult, null, 2)}
          </pre>
        )}
      </div>
    </section>
  );
};
