import React, { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

type TabId =
  | "overview"
  | "workbench"
  | "intelligence"
  | "planning"
  | "security"
  | "verification"
  | "results"
  | "evidence"
  | "comparison"
  | "catalog"
  | "settings";

interface BackendHealth {
  healthy: boolean;
  resolution_source: string;
  executable: string | null;
  prefix_args: string[];
  version: string | null;
  error: string | null;
  recovery_guidance: string | null;
}

interface GatewayResult {
  ok: boolean;
  exit_code: number;
  duration_ms: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
  cancelled: boolean;
  parsed_json: unknown | null;
}

export default function App() {
  const [tab, setTab] = useState<TabId>("overview");
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [busy, setBusy] = useState(false);
  const [backendHealth, setBackendHealth] = useState<BackendHealth | null>(null);
  const [doctor, setDoctor] = useState<GatewayResult | null>(null);
  const [securityTarget, setSecurityTarget] = useState("");
  const [securityRes, setSecurityRes] = useState<GatewayResult | null>(null);
  const [projectPath, setProjectPath] = useState("");
  const [projectName, setProjectName] = useState("");
  const [projectId, setProjectId] = useState("");
  const [planId, setPlanId] = useState("");
  const [projectsRes, setProjectsRes] = useState<GatewayResult | null>(null);
  const [inspectRes, setInspectRes] = useState<GatewayResult | null>(null);
  const [capsRes, setCapsRes] = useState<GatewayResult | null>(null);
  const [planRes, setPlanRes] = useState<GatewayResult | null>(null);
  const [runId, setRunId] = useState("");
  const [conclusionRes, setConclusionRes] = useState<GatewayResult | null>(null);
  const [evidenceRes, setEvidenceRes] = useState<GatewayResult | null>(null);
  const [compareBaseline, setCompareBaseline] = useState("");
  const [compareCandidate, setCompareCandidate] = useState("");
  const [compareRes, setCompareRes] = useState<GatewayResult | null>(null);
  const [liveCmd, setLiveCmd] = useState("agent capabilities");
  const [liveRes, setLiveRes] = useState<GatewayResult | null>(null);
  const [wbScope, setWbScope] = useState("single_module");
  const [wbModuleId, setWbModuleId] = useState("");
  const [wbTestId, setWbTestId] = useState("");
  const [wbRes, setWbRes] = useState<GatewayResult | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  const callUtavo = async (args: string[], setter: (r: GatewayResult) => void) => {
    setBusy(true);
    setErr(null);
    try {
      const res = await invoke<GatewayResult>("run_utavo_cli", { args });
      setter(res);
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    void (async () => {
      try {
        const health = await invoke<BackendHealth>("check_utavo_backend_health");
        setBackendHealth(health);
        if (health.healthy) {
          await callUtavo(["doctor", "--json"], setDoctor);
        } else {
          setErr(health.error || "UTAVO backend unavailable.");
        }
      } catch (e) {
        setErr(String(e));
      }
    })();
  }, []);

  const handleCancel = async () => {
    try {
      await invoke<boolean>("cancel_utavo_task");
    } catch (e) {
      setErr(String(e));
    }
  };

  const renderResult = (res: GatewayResult | null, placeholder: string) => {
    if (!res) return <pre className="eng-terminal">{placeholder}</pre>;
    return (
      <div>
        <div style={{ display: "flex", gap: 8, marginBottom: 6, alignItems: "center" }}>
          <span className={`eng-badge ${res.ok ? "eng-badge-pass" : "eng-badge-fail"}`}>
            {res.cancelled ? "CANCELLED" : res.ok ? "PASS" : `EXIT ${res.exit_code}`}
          </span>
          <span className="eng-badge eng-badge-info">{res.duration_ms} ms</span>
          {res.truncated && <span className="eng-badge eng-badge-warn">TRUNCATED</span>}
        </div>
        <pre className="eng-terminal">
          {res.parsed_json ? JSON.stringify(res.parsed_json, null, 2) : res.stdout || res.stderr || "(no output)"}
        </pre>
      </div>
    );
  };

  return (
    <div className="utavo-shell">
      <aside className="utavo-sidebar">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
          <strong>UTAVO Workbench</strong>
          <button onClick={() => setTheme(theme === "dark" ? "light" : "dark")} title="Toggle theme">
            {theme === "dark" ? "Light" : "Dark"}
          </button>
        </div>
        <span className="eng-badge eng-badge-info" style={{ marginBottom: 10 }}>v1.0.0</span>
        {(
          [
            ["overview", "Overview & Health"],
            ["workbench", "Modular Workbench"],
            ["intelligence", "Project Intelligence"],
            ["planning", "Qualification Planning"],
            ["security", "Security & Resilience"],
            ["verification", "Live Verification"],
            ["results", "Results & Evidence"],
            ["evidence", "Evidence Explorer"],
            ["comparison", "Comparison & Benchmarks"],
            ["catalog", "Catalog Explorer"],
            ["settings", "Settings & Policy"],
          ] as [TabId, string][]
        ).map(([id, label]) => (
          <button
            key={id}
            className={`utavo-nav-btn ${tab === id ? "active" : ""}`}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
        {busy && (
          <button onClick={handleCancel} style={{ marginTop: "auto" }} className="eng-badge-fail">
            Cancel Running Task
          </button>
        )}
      </aside>

      <main className="utavo-main">
        {err && (
          <div className="eng-panel eng-badge-fail">
            <div>Error: {err}</div>
            {backendHealth && !backendHealth.healthy && backendHealth.recovery_guidance && (
              <div style={{ marginTop: 6, fontSize: "0.9em" }}>
                Recovery: {backendHealth.recovery_guidance}
              </div>
            )}
          </div>
        )}

        {tab === "overview" && (
          <section className="eng-panel">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <h2>UTAVO Platform Overview & Health</h2>
              <div style={{ display: "flex", gap: 8 }}>
                {backendHealth && (
                  <span className={`eng-badge ${backendHealth.healthy ? "eng-badge-pass" : "eng-badge-fail"}`}>
                    {backendHealth.healthy
                      ? `Backend: ${backendHealth.version} (${backendHealth.resolution_source})`
                      : "Backend Unavailable"}
                  </span>
                )}
                <button disabled={busy} onClick={() => callUtavo(["doctor", "--json"], setDoctor)}>
                  Run Doctor
                </button>
                <button disabled={busy} onClick={() => callUtavo(["project", "list", "--json"], setProjectsRes)}>
                  List Projects
                </button>
              </div>
            </div>
            {renderResult(doctor, "Loading UTAVO doctor telemetry...")}
            {projectsRes && (
              <div style={{ marginTop: 12 }}>
                <h3>Registered Projects</h3>
                {renderResult(projectsRes, "")}
              </div>
            )}
          </section>
        )}

        {tab === "workbench" && (
          <section className="eng-panel">
            <h2>Universal Modular Testing & Architecture Workbench</h2>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
              <input
                value={projectId}
                onChange={(e) => setProjectId(e.target.value)}
                placeholder="Project ID (UUID)"
              />
              <input
                value={wbModuleId}
                onChange={(e) => setWbModuleId(e.target.value)}
                placeholder="Module ID (optional)"
              />
              <input
                value={wbTestId}
                onChange={(e) => setWbTestId(e.target.value)}
                placeholder="Custom Test ID (optional)"
              />
              <select value={wbScope} onChange={(e) => setWbScope(e.target.value)}>
                <option value="whole_product">whole_product</option>
                <option value="single_module">single_module</option>
                <option value="selected_modules">selected_modules</option>
                <option value="cross_module_integration">cross_module_integration</option>
                <option value="selected_features">selected_features</option>
                <option value="selected_tests">selected_tests</option>
              </select>
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
              <button disabled={busy || !projectId.trim()} onClick={() => callUtavo(["workbench", "arch-discover", projectId.trim()], setWbRes)}>
                Discover Architecture
              </button>
              <button disabled={busy || !projectId.trim()} onClick={() => callUtavo(["workbench", "arch-show", projectId.trim()], setWbRes)}>
                Inspect Modules
              </button>
              <button disabled={busy || !projectId.trim()} onClick={() => callUtavo(["workbench", "test-list", projectId.trim()], setWbRes)}>
                List Custom Tests
              </button>
              <button
                disabled={busy || !projectId.trim()}
                onClick={() => {
                  const args = ["workbench", "scope-plan", projectId.trim(), "--scope", wbScope];
                  if (wbModuleId.trim()) args.push("--module", wbModuleId.trim());
                  void callUtavo(args, setWbRes);
                }}
              >
                Resolve Scoped Plan
              </button>
              <button
                disabled={busy || !projectId.trim()}
                onClick={() => {
                  const args = ["workbench", "plan-run", projectId.trim(), "--scope", wbScope];
                  if (wbModuleId.trim()) args.push("--module", wbModuleId.trim());
                  if (wbTestId.trim()) args.push("--test", wbTestId.trim());
                  void callUtavo(args, setWbRes);
                }}
              >
                Execute Scoped Plan
              </button>
              <button
                disabled={busy || !projectId.trim() || !wbTestId.trim()}
                onClick={() => callUtavo(["workbench", "test-run", projectId.trim(), wbTestId.trim()], setWbRes)}
              >
                Run Custom Test
              </button>
              <button disabled={busy || !projectId.trim()} onClick={() => callUtavo(["workbench", "policy-get", projectId.trim()], setWbRes)}>
                Automation Policy
              </button>
              <button disabled={busy || !projectId.trim()} onClick={() => callUtavo(["workbench", "backlog", projectId.trim()], setWbRes)}>
                Improvement Backlog
              </button>
            </div>
            {renderResult(wbRes, "Enter a registered Project ID to discover architecture, inspect modules, resolve/execute scoped plans, or view the improvement backlog.")}
          </section>
        )}

        {tab === "intelligence" && (
          <section className="eng-panel">
            <h2>Universal Product Understanding & Onboarding</h2>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
              <input
                value={projectPath}
                onChange={(e) => setProjectPath(e.target.value)}
                placeholder="Target repository or project path"
                style={{ flex: 2, minWidth: 260 }}
              />
              <input
                value={projectName}
                onChange={(e) => setProjectName(e.target.value)}
                placeholder="Optional project name"
                style={{ flex: 1, minWidth: 160 }}
              />
              <button
                disabled={busy || !projectPath.trim()}
                onClick={() => callUtavo(["project", "inspect", projectPath.trim(), "--json"], setInspectRes)}
              >
                Inspect Target
              </button>
              <button
                disabled={busy || !projectPath.trim()}
                onClick={() =>
                  callUtavo(
                    [
                      "project",
                      "register",
                      projectPath.trim(),
                      ...(projectName.trim() ? ["--name", projectName.trim()] : []),
                      "--json",
                    ],
                    setInspectRes
                  )
                }
              >
                Register Project
              </button>
            </div>
            {renderResult(inspectRes, "Enter a target path to inspect its architecture, domain, and candidate bindings.")}
          </section>
        )}

        {tab === "planning" && (
          <section className="eng-panel">
            <h2>Qualification Planner</h2>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
              <input
                value={projectId}
                onChange={(e) => setProjectId(e.target.value)}
                placeholder="Project ID"
                style={{ flex: 1, minWidth: 200 }}
              />
              <button
                disabled={busy || !projectId.trim()}
                onClick={() => callUtavo(["qualify", "plan", projectId.trim(), "--json"], setPlanRes)}
              >
                Generate Plan
              </button>
              <input
                value={planId}
                onChange={(e) => setPlanId(e.target.value)}
                placeholder="Plan ID to execute"
                style={{ flex: 1, minWidth: 200 }}
              />
              <button
                disabled={busy || !planId.trim()}
                onClick={() => callUtavo(["qualify", "run", planId.trim(), "--json"], setPlanRes)}
              >
                Execute Plan
              </button>
            </div>
            {renderResult(planRes, "Generate or execute a qualification plan by Project ID / Plan ID.")}
          </section>
        )}

        {tab === "security" && (
          <section className="eng-panel">
            <h2>Integrated Security Assessment & Loopback Resilience Lab</h2>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
              <button disabled={busy} onClick={() => callUtavo(["security", "profiles", "--json"], setSecurityRes)}>
                List Security Profiles
              </button>
              <input
                value={securityTarget}
                onChange={(e) => setSecurityTarget(e.target.value)}
                placeholder="Repository path for read-only security assessment"
                style={{ flex: 2, minWidth: 240 }}
              />
              <button
                disabled={busy || !securityTarget.trim()}
                onClick={() => callUtavo(["security", "assess", securityTarget.trim(), "--json"], setSecurityRes)}
              >
                Assess Repository
              </button>
              <button
                disabled={busy}
                onClick={() =>
                  callUtavo(
                    ["security", "resilience-lab", "--mode", "DEFENSE_COMPARISON", "--approved", "--json"],
                    setSecurityRes
                  )
                }
              >
                Run Loopback Resilience Lab
              </button>
            </div>
            {renderResult(
              securityRes,
              "Inspect security profiles, run read-only repository security assessments with secret redaction, or run the 127.0.0.1 loopback resilience lab."
            )}
          </section>
        )}

        {tab === "verification" && (
          <section className="eng-panel">
            <h2>Live Execution & Bounded CLI Runner</h2>
            <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
              <input
                value={liveCmd}
                onChange={(e) => setLiveCmd(e.target.value)}
                placeholder="UTAVO CLI args (e.g. agent capabilities)"
                style={{ flex: 1 }}
              />
              <button
                disabled={busy || !liveCmd.trim()}
                onClick={() => callUtavo(liveCmd.trim().split(/\s+/), setLiveRes)}
              >
                Run
              </button>
            </div>
            {renderResult(liveRes, "Execute any bounded UTAVO command with live cancellation and structured JSON output.")}
          </section>
        )}

        {tab === "results" && (
          <section className="eng-panel">
            <h2>Results & Structured Conclusions</h2>
            <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
              <input
                value={runId}
                onChange={(e) => setRunId(e.target.value)}
                placeholder="Qualification Run ID"
                style={{ flex: 1 }}
              />
              <button
                disabled={busy || !runId.trim()}
                onClick={() => callUtavo(["qualify", "show", runId.trim(), "--json"], setConclusionRes)}
              >
                Inspect Run Conclusion
              </button>
            </div>
            {renderResult(conclusionRes, "Enter a Run ID to view verdict, coverage, defects, and structured conclusions.")}
          </section>
        )}

        {tab === "evidence" && (
          <section className="eng-panel">
            <h2>Evidence Explorer</h2>
            <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
              <input
                value={runId}
                onChange={(e) => setRunId(e.target.value)}
                placeholder="Verification / Qualification Run ID"
                style={{ flex: 1 }}
              />
              <button
                disabled={busy || !runId.trim()}
                onClick={() => callUtavo(["verify", "show", runId.trim(), "--json"], setEvidenceRes)}
              >
                Load Evidence Receipt
              </button>
            </div>
            {renderResult(evidenceRes, "Inspect immutable execution receipts, stdout/stderr captures, and artifact paths.")}
          </section>
        )}

        {tab === "comparison" && (
          <section className="eng-panel">
            <h2>Comparison & Regression Benchmarking</h2>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
              <input
                value={compareBaseline}
                onChange={(e) => setCompareBaseline(e.target.value)}
                placeholder="Baseline Run ID"
                style={{ flex: 1, minWidth: 180 }}
              />
              <input
                value={compareCandidate}
                onChange={(e) => setCompareCandidate(e.target.value)}
                placeholder="Candidate Run ID"
                style={{ flex: 1, minWidth: 180 }}
              />
              <button
                disabled={busy || !compareBaseline.trim() || !compareCandidate.trim()}
                onClick={() =>
                  callUtavo(["verify", "compare", compareBaseline.trim(), compareCandidate.trim(), "--json"], setCompareRes)
                }
              >
                Compare Runs
              </button>
            </div>
            {renderResult(compareRes, "Compare baseline and candidate qualification runs for regressions and metric deltas.")}
          </section>
        )}

        {tab === "catalog" && (
          <section className="eng-panel">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
              <h2>Qualification Catalog Explorer</h2>
              <button disabled={busy} onClick={() => callUtavo(["agent", "capabilities"], setCapsRes)}>
                Load Catalog & Capabilities
              </button>
            </div>
            {renderResult(capsRes, "Click 'Load Catalog & Capabilities' to inspect all supported domains, profiles, and evaluators.")}
          </section>
        )}

        {tab === "settings" && (
          <section className="eng-panel">
            <h2>Settings, Runtime & Safety Authority</h2>
            <p>
              UTAVO Workbench v1.0.0 delegates all discovery, qualification, and evidence storage to the authoritative
              UTAVO CLI/MCP backend. Real host Windows services are strictly read-only, installed applications default to
              allowlisted non-mutating probes, and all execution runs under bounded timeout and process-tree cleanup.
            </p>
            <div style={{ display: "flex", gap: 8 }}>
              <button onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>
                Switch Theme ({theme === "dark" ? "Light" : "Dark"})
              </button>
              <button disabled={busy} onClick={() => callUtavo(["--version"], setLiveRes)}>
                Verify Backend Version
              </button>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}


