import React, { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

interface GatewayResult {
  ok?: boolean;
  exit_code: number;
  duration_ms?: number;
  stdout: string;
  stderr: string;
  parsed_json?: any;
  parsed?: any;
}

interface Props {
  busy: boolean;
  onCancel: () => void;
}

function verdictBadgeClass(value?: string | null): string {
  const v = String(value || "").toUpperCase();
  if (v.includes("PASS") || v === "CLEAN" || v === "READY" || v === "COMPLETED") {
    return "eng-badge-pass";
  }
  if (v.includes("BLOCKED") || v.includes("WARN") || v.includes("PENDING") || v.includes("NOT_EXECUTED") || v.includes("UNKNOWN")) {
    return "eng-badge-warn";
  }
  if (v.includes("FAIL") || v.includes("ERROR") || v.includes("DIRTY") || v.includes("CANCEL")) {
    return "eng-badge-fail";
  }
  return "";
}

export const ReleaseQualificationPanel: React.FC<Props> = ({ busy, onCancel }) => {
  const [localBusy, setLocalBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  // Project / profile / plan inputs
  const [repoRoot, setRepoRoot] = useState<string>("");
  const [profilePath, setProfilePath] = useState<string>("");
  const [workingDir, setWorkingDir] = useState<string>("");
  const [targetRevision, setTargetRevision] = useState<string>("");
  const [executionEnv, setExecutionEnv] = useState<string>("windows_native");
  const [planId, setPlanId] = useState<string>("");
  const [approvedBy, setApprovedBy] = useState<string>("operator");
  const [approvalNotes, setApprovalNotes] = useState<string>("");

  // Run & evidence inputs
  const [runId, setRunId] = useState<string>("");
  const [exportZipPath, setExportZipPath] = useState<string>("");
  const [selectedStageIdx, setSelectedStageIdx] = useState<number>(0);

  // Live backend payloads (never mocked)
  const [workflowsData, setWorkflowsData] = useState<any>(null);
  const [profileValidation, setProfileValidation] = useState<any>(null);
  const [planData, setPlanData] = useState<any>(null);
  const [preflightData, setPreflightData] = useState<any>(null);
  const [approvalData, setApprovalData] = useState<any>(null);
  const [activeRuns, setActiveRuns] = useState<any[]>([]);
  const [runStatus, setRunStatus] = useState<any>(null);
  const [timelineData, setTimelineData] = useState<any>(null);
  const [auditData, setAuditData] = useState<any>(null);
  const [exportData, setExportData] = useState<any>(null);

  const isDisabled = busy || localBusy;

  const callReleaseCli = async (args: string[]): Promise<any> => {
    setLocalBusy(true);
    setError(null);
    try {
      const res = await invoke<GatewayResult>("run_utavo_cli", { args: ["release-qual", ...args] });
      const parsed = res.parsed_json ?? res.parsed ?? null;
      if (parsed !== null && parsed !== undefined) {
        if (res.exit_code !== 0 && parsed?.error) {
          setError(String(parsed.error));
        }
        return parsed;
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

  const refreshActiveRuns = async () => {
    const res = await callReleaseCli(["active"]);
    if (!res) return;
    const list = Array.isArray(res) ? res : Array.isArray(res.runs) ? res.runs : [];
    setActiveRuns(list);
  };

  useEffect(() => {
    void refreshActiveRuns();
  }, []);

  const handleInspectWorkflows = async () => {
    if (!repoRoot.trim()) return;
    const res = await callReleaseCli(["inspect-workflows", repoRoot.trim()]);
    if (res) {
      setWorkflowsData(res);
      setStatusMsg("Discovered .github/workflows definitions.");
    }
  };

  const handleValidateProfile = async () => {
    if (!profilePath.trim()) return;
    const res = await callReleaseCli(["validate-profile", profilePath.trim()]);
    if (res) {
      setProfileValidation(res);
      setStatusMsg(res.valid ? "Release profile validated." : "Release profile has validation issues.");
    }
  };

  const handleResolvePlan = async () => {
    if (!profilePath.trim() || !(workingDir.trim() || repoRoot.trim())) return;
    const wd = workingDir.trim() || repoRoot.trim();
    const args = ["resolve-plan", profilePath.trim(), "--working-dir", wd];
    if (targetRevision.trim()) {
      args.push("--revision", targetRevision.trim());
    }
    if (executionEnv.trim()) {
      args.push("--env", executionEnv.trim());
    }
    const res = await callReleaseCli(args);
    if (res) {
      setPlanData(res);
      const pid = res.plan_id || res.plan?.plan_id || "";
      if (pid) setPlanId(pid);
      setStatusMsg(pid ? `Resolved release plan ${pid}.` : "Resolved release plan.");
    }
  };

  const handleShowPlan = async () => {
    if (!planId.trim()) return;
    const res = await callReleaseCli(["show-plan", planId.trim()]);
    if (res) {
      setPlanData(res);
      setStatusMsg(`Loaded plan ${planId.trim()}.`);
    }
  };

  const handlePreflight = async () => {
    if (!planId.trim()) return;
    const res = await callReleaseCli(["preflight", planId.trim()]);
    if (res) {
      setPreflightData(res);
      setStatusMsg(res.ready ? "Preflight ready for approval." : "Preflight reported blockers.");
    }
  };

  const handleApprovePlan = async () => {
    if (!planId.trim() || !approvedBy.trim()) return;
    const args = ["approve-plan", planId.trim(), "--approved-by", approvedBy.trim()];
    if (approvalNotes.trim()) {
      args.push("--notes", approvalNotes.trim());
    }
    const res = await callReleaseCli(args);
    if (res) {
      setApprovalData(res);
      setStatusMsg(`Approved plan ${planId.trim()}.`);
    }
  };

  const handleRunPlan = async () => {
    if (!planId.trim()) return;
    setStatusMsg(`Executing release qualification plan ${planId.trim()}...`);
    const res = await callReleaseCli(["run", planId.trim()]);
    if (res) {
      setRunStatus(res);
      const rid = res.run_id || "";
      if (rid) {
        setRunId(rid);
        await refreshRunDetails(rid);
      }
      await refreshActiveRuns();
      setStatusMsg(rid ? `Completed pipeline run ${rid}.` : "Pipeline execution finished.");
    }
  };

  const refreshRunDetails = async (rid: string) => {
    if (!rid.trim()) return;
    const st = await callReleaseCli(["status", rid.trim()]);
    if (st) setRunStatus(st);
    const tl = await callReleaseCli(["timeline", rid.trim()]);
    if (tl) setTimelineData(tl);
    const au = await callReleaseCli(["audit", rid.trim()]);
    if (au) setAuditData(au);
  };

  const handleCancelRun = async () => {
    if (runId.trim()) {
      const res = await callReleaseCli(["cancel", runId.trim()]);
      if (res) {
        setStatusMsg(`Cancel requested for run ${runId.trim()}.`);
        await refreshRunDetails(runId.trim());
        await refreshActiveRuns();
      }
    } else {
      onCancel();
    }
  };

  const handleReattachRun = async () => {
    if (!runId.trim()) return;
    const res = await callReleaseCli(["reattach", runId.trim()]);
    if (res) {
      setRunStatus(res);
      setStatusMsg(`Reattached to run ${runId.trim()}.`);
      await refreshRunDetails(runId.trim());
    }
  };

  const handleReconcileRun = async () => {
    if (!runId.trim()) return;
    const res = await callReleaseCli(["reconcile", runId.trim()]);
    if (res) {
      setRunStatus(res);
      setStatusMsg(`Reconciled run ${runId.trim()}.`);
      await refreshRunDetails(runId.trim());
      await refreshActiveRuns();
    }
  };

  const handleAuditRun = async () => {
    if (!runId.trim()) return;
    const res = await callReleaseCli(["audit", runId.trim()]);
    if (res) {
      setAuditData(res);
      setStatusMsg(`Audited evidence for run ${runId.trim()}.`);
    }
  };

  const handleExportEvidence = async () => {
    if (!runId.trim() || !exportZipPath.trim()) return;
    const res = await callReleaseCli(["export-evidence", runId.trim(), "--output", exportZipPath.trim()]);
    if (res) {
      setExportData(res);
      setStatusMsg(`Exported evidence bundle to ${exportZipPath.trim()}.`);
    }
  };

  const verdicts = auditData?.verdicts || runStatus?.verdicts || {};
  const behaviorVerdict = verdicts.behavior_verdict || verdicts.behavior || auditData?.behavior_verdict || "NOT_EXECUTED";
  const environmentVerdict = verdicts.environment_verdict || verdicts.environment || auditData?.environment_verdict || "NOT_EXECUTED";
  const evidenceVerdict = verdicts.evidence_verdict || verdicts.evidence || auditData?.evidence_verdict || "NOT_EXECUTED";
  const cleanupVerdict = verdicts.cleanup_verdict || verdicts.cleanup || auditData?.cleanup_verdict || "NOT_EXECUTED";
  const externalCertStatus =
    auditData?.external_certification_status ||
    runStatus?.external_certification_status ||
    "BLOCKED_EXTERNAL (Requires remote CI / Microsoft / package-manager certification)";

  const stages: any[] =
    (Array.isArray(runStatus?.stages) && runStatus.stages) ||
    (Array.isArray(timelineData?.stages) && timelineData.stages) ||
    (Array.isArray(timelineData?.events) && timelineData.events) ||
    [];
  const activeStage = stages[selectedStageIdx] || stages[0] || null;
  const artifacts: any[] =
    (Array.isArray(runStatus?.artifacts) && runStatus.artifacts) ||
    (Array.isArray(auditData?.artifacts) && auditData.artifacts) ||
    [];

  return (
    <section className="eng-panel">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
        <h2>Release Qualification Workbench</h2>
        <div style={{ display: "flex", gap: 8 }}>
          <button disabled={isDisabled} onClick={() => void refreshActiveRuns()}>
            Refresh Active Runs
          </button>
          {isDisabled && (
            <button onClick={() => void handleCancelRun()} className="eng-badge-fail">
              Cancel Active Task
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

      {/* 1. Project, Workflow Discovery & Profile Validation */}
      <div style={{ marginBottom: 12, padding: 10, border: "1px solid rgba(128,128,128,0.3)", borderRadius: 8 }}>
        <h3 style={{ margin: "0 0 8px 0" }}>1. Project, .github/workflows Discovery &amp; Profile Validation</h3>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 8, fontSize: 12, marginBottom: 8 }}>
          <label>
            Repository Root
            <input
              placeholder="E:\Workspace\TempBuild\utavo_v150\utavo_wt"
              value={repoRoot}
              onChange={(e) => setRepoRoot(e.target.value)}
              style={{ width: "100%" }}
            />
          </label>
          <label>
            Release Profile JSON
            <input
              placeholder="path/to/release_profile.json"
              value={profilePath}
              onChange={(e) => setProfilePath(e.target.value)}
              style={{ width: "100%" }}
            />
          </label>
          <label>
            Working Directory (optional)
            <input
              placeholder="Defaults to Repository Root"
              value={workingDir}
              onChange={(e) => setWorkingDir(e.target.value)}
              style={{ width: "100%" }}
            />
          </label>
          <label>
            Target Revision (optional)
            <input
              placeholder="HEAD or commit SHA"
              value={targetRevision}
              onChange={(e) => setTargetRevision(e.target.value)}
              style={{ width: "100%" }}
            />
          </label>
          <label>
            Execution Environment
            <select value={executionEnv} onChange={(e) => setExecutionEnv(e.target.value)} style={{ width: "100%" }}>
              <option value="windows_native">windows_native</option>
              <option value="wsl_linux">wsl_linux</option>
              <option value="docker_linux">docker_linux</option>
              <option value="github_actions_remote">github_actions_remote</option>
            </select>
          </label>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button disabled={isDisabled || !repoRoot.trim()} onClick={() => void handleInspectWorkflows()}>
            Discover .github/workflows
          </button>
          <button disabled={isDisabled || !profilePath.trim()} onClick={() => void handleValidateProfile()}>
            Validate Release Profile
          </button>
          <button disabled={isDisabled || !profilePath.trim() || !(workingDir.trim() || repoRoot.trim())} onClick={() => void handleResolvePlan()}>
            Resolve Execution Plan
          </button>
        </div>

        {workflowsData && (
          <div style={{ marginTop: 8, fontSize: 12 }}>
            <strong>Discovered Workflows:</strong>{" "}
            {Array.isArray(workflowsData.workflows) ? workflowsData.workflows.length : 0} file(s)
            <pre style={{ maxHeight: 160, overflow: "auto", marginTop: 4 }}>{JSON.stringify(workflowsData, null, 2)}</pre>
          </div>
        )}

        {profileValidation && (
          <div style={{ marginTop: 8, fontSize: 12 }}>
            <strong>Profile Validation:</strong>{" "}
            <span className={profileValidation.valid ? "eng-badge-pass" : "eng-badge-fail"}>
              {profileValidation.valid ? "VALID" : "INVALID"}
            </span>
            <pre style={{ maxHeight: 140, overflow: "auto", marginTop: 4 }}>{JSON.stringify(profileValidation, null, 2)}</pre>
          </div>
        )}
      </div>

      {/* 2. Plan Review, Preflight & Operator Approval */}
      <div style={{ marginBottom: 12, padding: 10, border: "1px solid rgba(128,128,128,0.3)", borderRadius: 8 }}>
        <h3 style={{ margin: "0 0 8px 0" }}>2. Plan Review, Preflight &amp; Explicit Operator Approval</h3>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: 8, fontSize: 12, marginBottom: 8 }}>
          <label>
            Plan ID
            <input
              placeholder="relplan_..."
              value={planId}
              onChange={(e) => setPlanId(e.target.value)}
              style={{ width: "100%" }}
            />
          </label>
          <label>
            Approved By
            <input
              placeholder="operator name"
              value={approvedBy}
              onChange={(e) => setApprovedBy(e.target.value)}
              style={{ width: "100%" }}
            />
          </label>
          <label>
            Approval Notes
            <input
              placeholder="Reviewed commands and scope"
              value={approvalNotes}
              onChange={(e) => setApprovalNotes(e.target.value)}
              style={{ width: "100%" }}
            />
          </label>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button disabled={isDisabled || !planId.trim()} onClick={() => void handleShowPlan()}>
            Inspect Plan
          </button>
          <button disabled={isDisabled || !planId.trim()} onClick={() => void handlePreflight()}>
            Run Preflight
          </button>
          <button disabled={isDisabled || !planId.trim() || !approvedBy.trim()} onClick={() => void handleApprovePlan()}>
            Approve Plan
          </button>
          <button disabled={isDisabled || !planId.trim()} onClick={() => void handleRunPlan()}>
            Execute Approved Plan
          </button>
        </div>

        {planData && (
          <div style={{ marginTop: 8, fontSize: 12 }}>
            <strong>Resolved Plan:</strong>
            <pre style={{ maxHeight: 160, overflow: "auto", marginTop: 4 }}>{JSON.stringify(planData, null, 2)}</pre>
          </div>
        )}

        {preflightData && (
          <div style={{ marginTop: 8, fontSize: 12 }}>
            <strong>Preflight:</strong>{" "}
            <span className={preflightData.ready ? "eng-badge-pass" : "eng-badge-warn"}>
              {preflightData.ready ? "READY" : "BLOCKED / NOT READY"}
            </span>
            <pre style={{ maxHeight: 160, overflow: "auto", marginTop: 4 }}>{JSON.stringify(preflightData, null, 2)}</pre>
          </div>
        )}

        {approvalData && (
          <div style={{ marginTop: 8, fontSize: 12 }}>
            <strong>Approval Receipt:</strong>
            <pre style={{ maxHeight: 120, overflow: "auto", marginTop: 4 }}>{JSON.stringify(approvalData, null, 2)}</pre>
          </div>
        )}
      </div>

      {/* 3. Four-Dimensional Verdicts + Separate External Certification */}
      <div style={{ marginBottom: 12, padding: 10, border: "1px solid rgba(128,128,128,0.3)", borderRadius: 8 }}>
        <h3 style={{ margin: "0 0 8px 0" }}>3. Four-Dimensional Verdicts &amp; External Certification Boundary</h3>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 8, fontSize: 12 }}>
          <div style={{ padding: 8, border: "1px solid rgba(128,128,128,0.25)", borderRadius: 6 }}>
            <div><strong>Behavior Verdict</strong></div>
            <div className={verdictBadgeClass(behaviorVerdict)} style={{ marginTop: 4 }}>{String(behaviorVerdict)}</div>
          </div>
          <div style={{ padding: 8, border: "1px solid rgba(128,128,128,0.25)", borderRadius: 6 }}>
            <div><strong>Environment Verdict</strong></div>
            <div className={verdictBadgeClass(environmentVerdict)} style={{ marginTop: 4 }}>{String(environmentVerdict)}</div>
          </div>
          <div style={{ padding: 8, border: "1px solid rgba(128,128,128,0.25)", borderRadius: 6 }}>
            <div><strong>Evidence Verdict</strong></div>
            <div className={verdictBadgeClass(evidenceVerdict)} style={{ marginTop: 4 }}>{String(evidenceVerdict)}</div>
          </div>
          <div style={{ padding: 8, border: "1px solid rgba(128,128,128,0.25)", borderRadius: 6 }}>
            <div><strong>Cleanup Verdict</strong></div>
            <div className={verdictBadgeClass(cleanupVerdict)} style={{ marginTop: 4 }}>{String(cleanupVerdict)}</div>
          </div>
        </div>
        <div style={{ marginTop: 8, padding: 8, border: "1px solid rgba(128,128,128,0.25)", borderRadius: 6, fontSize: 12 }}>
          <strong>External Certification Status (Separate from Local Verification):</strong>{" "}
          <span className={verdictBadgeClass(externalCertStatus)}>{String(externalCertStatus)}</span>
        </div>
      </div>

      {/* 4. Run Lifecycle, Stage Progress, Stdout/Stderr, Artifacts & Failure Diagnostics */}
      <div style={{ marginBottom: 12, padding: 10, border: "1px solid rgba(128,128,128,0.3)", borderRadius: 8 }}>
        <h3 style={{ margin: "0 0 8px 0" }}>4. Run Execution, Stage Progress, Cancellation, Reattach &amp; Reconcile</h3>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
          <input
            placeholder="Run ID (relrun_...)"
            value={runId}
            onChange={(e) => setRunId(e.target.value)}
            style={{ minWidth: 240 }}
          />
          <button disabled={isDisabled || !runId.trim()} onClick={() => void refreshRunDetails(runId)}>
            Inspect Status &amp; Timeline
          </button>
          <button disabled={isDisabled || !runId.trim()} onClick={() => void handleCancelRun()} className="eng-badge-fail">
            Cancel Run
          </button>
          <button disabled={isDisabled || !runId.trim()} onClick={() => void handleReattachRun()}>
            Reattach
          </button>
          <button disabled={isDisabled || !runId.trim()} onClick={() => void handleReconcileRun()}>
            Reconcile
          </button>
          <button disabled={isDisabled || !runId.trim()} onClick={() => void handleAuditRun()}>
            Audit Evidence
          </button>
        </div>

        {activeRuns.length > 0 && (
          <div style={{ marginBottom: 8, fontSize: 12 }}>
            <strong>Active / Recent Runs:</strong>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 4 }}>
              {activeRuns.map((r: any, idx: number) => {
                const id = r.run_id || r.id || `run-${idx}`;
                return (
                  <button
                    key={id}
                    disabled={isDisabled}
                    onClick={() => {
                      setRunId(id);
                      void refreshRunDetails(id);
                    }}
                  >
                    {id} ({r.status || "unknown"})
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {stages.length > 0 && (
          <div style={{ marginTop: 8, fontSize: 12 }}>
            <strong>Stage Progress &amp; Logs ({stages.length}):</strong>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 4, marginBottom: 6 }}>
              {stages.map((st: any, i: number) => (
                <button key={i} onClick={() => setSelectedStageIdx(i)}>
                  {st.stage_id || st.name || `Stage ${i + 1}`} ? {st.status || st.classification || "done"}
                </button>
              ))}
            </div>
            {activeStage && (
              <div style={{ padding: 8, border: "1px solid rgba(128,128,128,0.25)", borderRadius: 6 }}>
                <div>
                  <strong>Stage:</strong> {activeStage.stage_id || activeStage.name || "stage"} |{" "}
                  <strong>Status:</strong> {activeStage.status || "unknown"} |{" "}
                  <strong>Exit Code:</strong> {activeStage.exit_code ?? "n/a"} |{" "}
                  <strong>Failure Class:</strong> {activeStage.failure_class || activeStage.classification || "none"}
                </div>
                {activeStage.stdout && (
                  <div style={{ marginTop: 6 }}>
                    <strong>stdout:</strong>
                    <pre style={{ maxHeight: 140, overflow: "auto" }}>{activeStage.stdout}</pre>
                  </div>
                )}
                {activeStage.stderr && (
                  <div style={{ marginTop: 6 }}>
                    <strong>stderr:</strong>
                    <pre style={{ maxHeight: 140, overflow: "auto" }}>{activeStage.stderr}</pre>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {artifacts.length > 0 && (
          <div style={{ marginTop: 8, fontSize: 12 }}>
            <strong>Artifacts ({artifacts.length}):</strong>
            <pre style={{ maxHeight: 140, overflow: "auto", marginTop: 4 }}>{JSON.stringify(artifacts, null, 2)}</pre>
          </div>
        )}

        {runStatus && (
          <div style={{ marginTop: 8, fontSize: 12 }}>
            <strong>Raw Run Status &amp; Diagnostics:</strong>
            <pre style={{ maxHeight: 160, overflow: "auto", marginTop: 4 }}>{JSON.stringify(runStatus, null, 2)}</pre>
          </div>
        )}
      </div>

      {/* 5. Evidence Audit & Export */}
      <div style={{ padding: 10, border: "1px solid rgba(128,128,128,0.3)", borderRadius: 8 }}>
        <h3 style={{ margin: "0 0 8px 0" }}>5. Evidence Audit &amp; Portable ZIP Export</h3>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
          <input
            placeholder="Output Evidence ZIP path (e.g. E:\Temp\release_evidence.zip)"
            value={exportZipPath}
            onChange={(e) => setExportZipPath(e.target.value)}
            style={{ flex: 1, minWidth: 300 }}
          />
          <button disabled={isDisabled || !runId.trim() || !exportZipPath.trim()} onClick={() => void handleExportEvidence()}>
            Export Evidence ZIP
          </button>
        </div>
        {auditData && (
          <div style={{ fontSize: 12, marginTop: 6 }}>
            <strong>Evidence Audit Result:</strong>
            <pre style={{ maxHeight: 160, overflow: "auto", marginTop: 4 }}>{JSON.stringify(auditData, null, 2)}</pre>
          </div>
        )}
        {exportData && (
          <div style={{ fontSize: 12, marginTop: 6 }}>
            <strong>Evidence Export Receipt:</strong>
            <pre style={{ maxHeight: 120, overflow: "auto", marginTop: 4 }}>{JSON.stringify(exportData, null, 2)}</pre>
          </div>
        )}
      </div>
    </section>
  );
};
