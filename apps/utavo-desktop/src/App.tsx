import React, { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

type TabId = "overview" | "intelligence" | "planning" | "verification" | "results";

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

  return (
    <div className="utavo-shell">
      <aside className="utavo-sidebar">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
          <strong>UTAVO Workbench</strong>
          <button onClick={() => setTheme(theme === "dark" ? "light" : "dark")} title="Toggle theme">
            {theme === "dark" ? "Light" : "Dark"}
          </button>
        </div>
        <span className="eng-badge eng-badge-info" style={{ marginBottom: 10 }}>v0.1.0-beta.3</span>
        {(
          [
            ["overview", "Overview & Health"],
            ["intelligence", "Project Intelligence"],
            ["planning", "Qualification Planning"],
            ["verification", "Live Verification"],
            ["results", "Results & Evidence"],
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
              <h2>Environment &amp; Catalog Health</h2>
              <button onClick={() => callUtavo(["doctor", "--json"], setDoctor)} disabled={busy}>
                Refresh Health
              </button>
            </div>
            <pre className="eng-terminal">
              {doctor ? (doctor.parsed_json ? JSON.stringify(doctor.parsed_json, null, 2) : doctor.stdout || doctor.stderr) : "Checking UTAVO doctor..."}
            </pre>
          </section>
        )}

        {tab === "intelligence" && (
          <section className="eng-panel">
            <h2>Universal Project Registration &amp; Read-Only AST Discovery</h2>
            <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
              <input
                value={projectPath}
                onChange={(e) => setProjectPath(e.target.value)}
                placeholder="Enter local project directory path..."
                style={{ flex: 2 }}
              />
              <input
                value={projectName}
                onChange={(e) => setProjectName(e.target.value)}
                placeholder="Optional project name"
                style={{ flex: 1 }}
              />
              <button onClick={() => callUtavo(["inspect", projectPath, "--json"], setInspectRes)} disabled={busy || !projectPath.trim()}>
                Inspect Read-Only
              </button>
              <button
                onClick={() =>
                  callUtavo(
                    projectName.trim()
                      ? ["project", "add", projectPath, "--name", projectName.trim(), "--json"]
                      : ["project", "add", projectPath, "--json"],
                    setProjectsRes
                  )
                }
                disabled={busy || !projectPath.trim()}
              >
                Register Project
              </button>
              <button onClick={() => callUtavo(["project", "list", "--json"], setProjectsRes)} disabled={busy}>
                List Projects
              </button>
            </div>
            {projectsRes && (
              <pre className="eng-terminal" style={{ marginBottom: 10 }}>
                {JSON.stringify(projectsRes.parsed_json ?? projectsRes.stdout, null, 2)}
              </pre>
            )}
            <pre className="eng-terminal">
              {inspectRes ? JSON.stringify(inspectRes.parsed_json ?? inspectRes.stdout, null, 2) : "Enter a project path and click Inspect Read-Only or Register Project."}
            </pre>
          </section>
        )}

        {tab === "planning" && (
          <section className="eng-panel">
            <h2>Qualification Planning, Catalog &amp; Approval</h2>
            <div style={{ display: "flex", gap: 8, marginBottom: 10, flexWrap: "wrap" }}>
              <button onClick={() => callUtavo(["agent", "capabilities"], setCapsRes)} disabled={busy}>
                Load Gateway Capabilities (21 Ops)
              </button>
              <button onClick={() => callUtavo(["qualify", "profiles", "--json"], setCapsRes)} disabled={busy}>
                Browse Central Profiles
              </button>
              <input
                value={projectId}
                onChange={(e) => setProjectId(e.target.value)}
                placeholder="Registered Project UUID"
                style={{ flex: 1, minWidth: 220 }}
              />
              <button onClick={() => callUtavo(["agent", "plan", projectId], setPlanRes)} disabled={busy || !projectId.trim()}>
                Resolve Plan
              </button>
              <input
                value={planId}
                onChange={(e) => setPlanId(e.target.value)}
                placeholder="Exact Plan ID to Approve"
                style={{ flex: 1, minWidth: 220 }}
              />
              <button
                onClick={() => callUtavo(["agent", "execute", projectId, "--plan-id", planId, "--approve"], setLiveRes)}
                disabled={busy || !projectId.trim() || !planId.trim()}
              >
                Approve &amp; Execute Plan
              </button>
            </div>
            {planRes && (
              <pre className="eng-terminal" style={{ marginBottom: 10 }}>
                {JSON.stringify(planRes.parsed_json ?? planRes.stdout, null, 2)}
              </pre>
            )}
            <pre className="eng-terminal">
              {capsRes ? JSON.stringify(capsRes.parsed_json ?? capsRes.stdout, null, 2) : "Browse central profiles, load gateway capabilities, or resolve/approve a project plan."}
            </pre>
          </section>
        )}

        {tab === "verification" && (
          <section className="eng-panel">
            <h2>Live Verification &amp; Bounded Execution</h2>
            <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
              <input value={liveCmd} onChange={(e) => setLiveCmd(e.target.value)} style={{ flex: 1 }} />
              <button
                onClick={() => callUtavo(liveCmd.trim().split(/\s+/).filter(Boolean), setLiveRes)}
                disabled={busy}
              >
                Execute
              </button>
            </div>
            {liveRes && (
              <div style={{ marginBottom: 8 }}>
                <span className={`eng-badge ${liveRes.ok ? "eng-badge-pass" : "eng-badge-fail"}`}>
                  {liveRes.cancelled ? "CANCELLED" : liveRes.ok ? "OK" : `EXIT ${liveRes.exit_code}`}
                </span>{" "}
                <span>{liveRes.duration_ms} ms</span>
              </div>
            )}
            <pre className="eng-terminal">
              {liveRes ? (liveRes.stdout || liveRes.stderr || "(no output)") : "Ready to execute UTAVO commands with bounded output & cancellation."}
            </pre>
          </section>
        )}

        {tab === "results" && (
          <section className="eng-panel">
            <h2>Universal Qualification Conclusions (L0–L4 vs V0–V4)</h2>
            <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
              <input
                value={runId}
                onChange={(e) => setRunId(e.target.value)}
                placeholder="Consolidated verification run UUID"
                style={{ flex: 1 }}
              />
              <button
                onClick={() => callUtavo(["conclude", runId.trim(), "--format", "json"], setConclusionRes)}
                disabled={busy || !runId.trim()}
              >
                Load Conclusion
              </button>
            </div>
            <pre className="eng-terminal">
              {conclusionRes ? JSON.stringify(conclusionRes.parsed_json ?? conclusionRes.stdout ?? conclusionRes.stderr, null, 2) : "Provide a verification run UUID to inspect L0–L4 vs V0–V4 conclusions."}
            </pre>
          </section>
        )}
      </main>
    </div>
  );
}
