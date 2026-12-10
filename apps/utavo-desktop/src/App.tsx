import React, { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

type TabId =
  | "overview"
  | "intelligence"
  | "planning"
  | "verification"
  | "results"
  | "evidence"
  | "comparison"
  | "catalog"
  | "settings";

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
  const [doctor, setDoctor] = useState<GatewayResult | null>(null);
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
    void callUtavo(["doctor", "--json"], setDoctor);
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
            ["intelligence", "Project Intelligence"],
            ["planning", "Qualification Planning"],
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
        {err && <div className="eng-panel eng-badge-fail">Error: {err}</div>}

        {tab === "overview" && (
          <section className="eng-panel">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <h2>UTAVO Platform Overview & Health</h2>
              <div style={{ display: "flex", gap: 8 }}>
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


