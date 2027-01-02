import React, { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { getVersion } from "@tauri-apps/api/app";
import { DogfoodPanel } from "./DogfoodPanel";
import { ReleaseQualificationPanel } from "./ReleaseQualificationPanel";

type TabId =
  | "overview"
  | "workbench"
  | "dogfood"
  | "release"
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
  executable_sha256?: string | null;
  invocation_chain?: string[];
  prefix_args: string[];
  version: string | null;
  parsed_version?: string | null;
  version_compatible?: boolean;
  required_version_range?: string;
  pinned?: boolean;
  rejected_candidates?: string[];
  native_available?: boolean;
  active_provider?: string;
  ulvo_available?: boolean;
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

interface ProjectItem {
  id: string;
  name?: string;
  path?: string;
}

interface ModuleItem {
  id: string;
  name: string;
  kind?: string;
  confidence?: string;
  uncertainty?: string | null;
  source_bindings?: string[];
}

interface CustomTestItem {
  id: string;
  name: string;
  test_type?: string;
  approval_state?: string;
  module_ids?: string[];
}

interface WorkbenchRunItem {
  run_id: string;
  run_kind?: string;
  scope_kind?: string;
  verdict?: string;
  overall_verdict?: string;
  whole_product_qualified?: boolean;
  executed_at?: string;
}

export default function App() {
  const [tab, setTab] = useState<TabId>("overview");
  const [appVersion, setAppVersion] = useState<string>("");
  useEffect(() => { getVersion().then(setAppVersion).catch(() => {}); }, []);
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
  const [wbSelectedModules, setWbSelectedModules] = useState<string[]>([]);
  const [wbTestId, setWbTestId] = useState("");
  const [wbPolicyPreset, setWbPolicyPreset] = useState("assisted");
  const [wbPlanHash, setWbPlanHash] = useState("");
  const [wbProjects, setWbProjects] = useState<ProjectItem[]>([]);
  const [wbModules, setWbModules] = useState<ModuleItem[]>([]);
  const [wbTests, setWbTests] = useState<CustomTestItem[]>([]);
  const [wbRuns, setWbRuns] = useState<WorkbenchRunItem[]>([]);
  const [wbRes, setWbRes] = useState<GatewayResult | null>(null);
  const [providerMode, setProviderMode] = useState<"auto" | "native" | "ulvo">("auto");
  const [providerRes, setProviderRes] = useState<GatewayResult | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  const callUtavo = async (args: string[], setter?: (r: GatewayResult) => void): Promise<GatewayResult | null> => {
    setBusy(true);
    setErr(null);
    try {
      const res = await invoke<GatewayResult>("run_utavo_cli", { args });
      if (setter) setter(res);
      return res;
    } catch (e) {
      setErr(String(e));
      return null;
    } finally {
      setBusy(false);
    }
  };

  const refreshProjects = async () => {
    const res = await callUtavo(["project", "list", "--json"], setProjectsRes);
    const parsed = res?.parsed_json as any;
    const list: ProjectItem[] = Array.isArray(parsed)
      ? parsed
      : Array.isArray(parsed?.projects)
      ? parsed.projects
      : [];
    setWbProjects(list);
    if (!projectId && list.length > 0 && list[0].id) {
      setProjectId(list[0].id);
    }
  };

  const loadWorkbenchContext = async (pid: string) => {
    if (!pid.trim()) return;
    const archRes = await callUtavo(["workbench", "arch-show", pid.trim()], setWbRes);
    const arch = archRes?.parsed_json as any;
    if (arch && Array.isArray(arch.modules)) {
      setWbModules(arch.modules);
    }
    const testsRes = await callUtavo(["workbench", "test-list", pid.trim()]);
    if (Array.isArray(testsRes?.parsed_json)) {
      setWbTests(testsRes.parsed_json as CustomTestItem[]);
    }
    const runsRes = await callUtavo(["workbench", "run-list", pid.trim(), "--limit", "25"]);
    if (Array.isArray(runsRes?.parsed_json)) {
      setWbRuns(runsRes.parsed_json as WorkbenchRunItem[]);
    }
  };

  const toggleModuleSelection = (mid: string) => {
    setWbSelectedModules((prev) => {
      const next = prev.includes(mid) ? prev.filter((x) => x !== mid) : [...prev, mid];
      setWbModuleId(next[0] || "");
      return next;
    });
  };

  useEffect(() => {
    void (async () => {
      try {
        const health = await invoke<BackendHealth>("check_utavo_backend_health");
        setBackendHealth(health);
        if (health.healthy) {
          await callUtavo(["doctor", "--json"], setDoctor);
          await refreshProjects();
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

  const verdictBadgeClass = (rawVerdict: unknown): string => {
    const v = String(rawVerdict || "").toLowerCase();
    if (v === "verified_pass" || v === "passed" || v === "pass") return "eng-badge-pass";
    if (v === "inconclusive" || v === "not_verified") return "eng-badge-warn";
    if (v === "no_tests") return "eng-badge-notests";
    if (v === "blocked") return "eng-badge-blocked";
    if (v === "cancelled" || v === "canceled") return "eng-badge-cancelled";
    if (v === "timeout" || v === "timed_out") return "eng-badge-timeout";
    if (v === "unsupported") return "eng-badge-unsupported";
    return "eng-badge-fail";
  };

  const renderResult = (res: GatewayResult | null, placeholder: string) => {
    if (!res) {
      return (
        <div className="eng-empty-state">
          <strong>Waiting for data</strong>
          <span>{placeholder}</span>
        </div>
      );
    }
    const isEmptyArray = Array.isArray(res.parsed_json) && res.parsed_json.length === 0;
    const obj = (res.parsed_json && typeof res.parsed_json === "object" && !Array.isArray(res.parsed_json))
      ? (res.parsed_json as Record<string, any>)
      : null;
    const verdict = obj?.overall_verdict || obj?.verdict || obj?.status;
    const skippedItems = Array.isArray(obj?.items)
      ? obj.items.filter((i: any) => i && (i.status === "skipped" || i.status === "xfailed"))
      : [];
    return (
      <div>
        <div style={{ display: "flex", gap: 8, marginBottom: 6, alignItems: "center", flexWrap: "wrap" }}>
          <span className={`eng-badge ${res.ok ? "eng-badge-pass" : "eng-badge-fail"}`}>
            {res.cancelled ? "CANCELLED" : res.ok ? "CLI OK" : `EXIT ${res.exit_code}`}
          </span>
          {verdict && (
            <span className={`eng-badge ${verdictBadgeClass(verdict)}`}>
              VERDICT: {String(verdict).toUpperCase()}
            </span>
          )}
          {typeof obj?.exit_code === "number" && (
            <span className="eng-badge eng-badge-info">Raw Exit: {obj.exit_code}</span>
          )}
          {typeof obj?.whole_product_qualified === "boolean" && (
            <span className={`eng-badge ${obj.whole_product_qualified ? "eng-badge-pass" : "eng-badge-warn"}`}>
              {obj.whole_product_qualified ? "WHOLE PRODUCT QUALIFIED" : "PARTIAL / NOT WHOLE-PRODUCT QUALIFIED"}
            </span>
          )}
          {obj?.plan_hash && (
            <span className="eng-badge eng-badge-info">Plan Hash: {String(obj.plan_hash).slice(0, 12)}</span>
          )}
          <span className="eng-badge eng-badge-info">{res.duration_ms} ms</span>
          {res.truncated && <span className="eng-badge eng-badge-warn">TRUNCATED</span>}
        </div>
        {obj && (obj.summary || obj.selected_module_ids || obj.evaluation || obj.reason || obj.notes || typeof obj.skipped === "number") && (
          <div style={{ border: "1px solid var(--border, #334)", borderRadius: 6, padding: 10, marginBottom: 8, fontSize: "0.9em" }}>
            {obj.reason && <div style={{ marginBottom: 4 }}><strong>Reason:</strong> {String(obj.reason)}</div>}
            {obj.notes && <div style={{ marginBottom: 4 }}><strong>Notes:</strong> {String(obj.notes)}</div>}
            {typeof obj.total === "number" && !obj.summary && (
              <div style={{ display: "flex", gap: 12, flexWrap: "wrap", marginBottom: 4 }}>
                <span>Total: <strong>{obj.total ?? 0}</strong></span>
                <span>Passed: <strong>{obj.passed ?? 0}</strong></span>
                <span>Failed: <strong>{obj.failed ?? 0}</strong></span>
                <span>Errors: <strong>{obj.errors ?? 0}</strong></span>
                <span>Skipped: <strong>{obj.skipped ?? 0}</strong></span>
                {typeof obj.xfailed === "number" && obj.xfailed > 0 && (
                  <span>XFailed: <strong>{obj.xfailed}</strong></span>
                )}
              </div>
            )}
            {skippedItems.length > 0 && (
              <div style={{ marginBottom: 4 }}>
                <strong>Skip/XFail Reasons:</strong>{" "}
                {skippedItems.map((i: any) => `${i.name}: ${i.message || "(no reason)"}`).join("; ")}
              </div>
            )}
            {obj.summary && (
              <div style={{ display: "flex", gap: 12, flexWrap: "wrap", marginBottom: 4 }}>
                <span>Total: <strong>{obj.summary.total ?? 0}</strong></span>
                <span>Passed: <strong>{obj.summary.passed ?? 0}</strong></span>
                <span>Failed: <strong>{obj.summary.failed ?? 0}</strong></span>
                <span>Blocked: <strong>{obj.summary.blocked ?? 0}</strong></span>
                <span>Timeouts: <strong>{obj.summary.timeouts ?? 0}</strong></span>
              </div>
            )}
            {Array.isArray(obj.selected_module_ids) && (
              <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
                <span>In Scope: <strong>{obj.selected_module_ids.length}</strong></span>
                {Array.isArray(obj.exercised_module_ids) && <span>Exercised: <strong>{obj.exercised_module_ids.length}</strong></span>}
                {Array.isArray(obj.untested_module_ids) && <span>Untested: <strong>{obj.untested_module_ids.length}</strong></span>}
              </div>
            )}
            {obj.evaluation && (
              <div style={{ marginTop: 4 }}>
                <strong>Independent Evaluation:</strong>{" "}
                {obj.evaluation.requirements_satisfied ? "Requirements Satisfied" : `Failed ${obj.evaluation.failed_assertions ?? "?"} assertion(s)`}
              </div>
            )}
          </div>
        )}
        {obj && !obj.summary && !obj.selected_module_ids && !obj.evaluation && !obj.reason && !obj.notes && typeof obj.skipped !== "number" && (
          <div style={{ border: "1px solid var(--border-subtle, #334)", borderRadius: 6, padding: 10, marginBottom: 8, fontSize: "0.9em", display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 8 }}>
            {Object.entries(obj).slice(0, 8).map(([k, v]) => (
              <div key={k} style={{ padding: "4px 6px", background: "var(--bg-elevated, rgba(128,128,128,0.08))", borderRadius: 4 }}>
                <div style={{ fontSize: "0.75em", opacity: 0.7, textTransform: "uppercase" }}>{k.replace(/_/g, " ")}</div>
                <div style={{ fontWeight: 600, wordBreak: "break-word" }}>
                  {Array.isArray(v) ? `${v.length} item(s)` : v && typeof v === "object" ? `${Object.keys(v).length} field(s)` : String(v ?? "—")}
                </div>
              </div>
            ))}
          </div>
        )}
        {isEmptyArray && (
          <div className="eng-empty-state">
            <strong>No items found</strong>
            <span>No records exist yet for this view. Register a project or run a qualification check to populate results.</span>
          </div>
        )}
        <details className="eng-disclosure" open={!obj && !isEmptyArray}>
          <summary>Raw Evidence / JSON Payload</summary>
          <pre className="eng-terminal">
            {res.parsed_json ? JSON.stringify(res.parsed_json, null, 2) : res.stdout || res.stderr || "(no output)"}
          </pre>
        </details>
      </div>
    );
  };

  return (
    <div className="utavo-shell">
      <aside className="utavo-sidebar">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
          <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}><svg width="22" height="22" viewBox="0 0 512 512" aria-hidden="true"><polygon points="256,26 455,141 455,371 256,486 57,371 57,141" fill="#7C3AED"/><polygon points="256,72 415,164 415,348 256,440 97,348 97,164" fill="#1E1B4B"/><polyline points="164,261 236,333 358,184" fill="none" stroke="#38BDF8" strokeWidth="52" strokeLinecap="round" strokeLinejoin="round"/></svg><strong>UTAVO Workbench</strong></span>
          <button
            onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
            aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            title="Toggle dark/light theme"
          >
            {theme === "dark" ? "Light" : "Dark"}
          </button>
        </div>
        <span className="eng-badge eng-badge-info" data-testid="desktop-version-badge" style={{ marginBottom: 10 }}>{appVersion ? `v${appVersion}` : "Desktop"}</span>
        {(
          [
            ["overview", "Overview & Health"],
            ["workbench", "Modular Workbench"],
            ["dogfood", "Dogfood Workbench"],
            ["release", "Release Qualification"],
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
            aria-current={tab === id ? "page" : undefined}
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

        {tab === "dogfood" && <DogfoodPanel busy={busy} onCancel={handleCancel} />}
        {tab === "release" && <ReleaseQualificationPanel busy={busy} onCancel={handleCancel} />}

        {tab === "workbench" && (
          <section className="eng-panel">
            <h2>Universal Modular Testing & Architecture Workbench</h2>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10, alignItems: "center" }}>
              <select
                value={projectId}
                onChange={(e) => {
                  setProjectId(e.target.value);
                  setWbSelectedModules([]);
                  setWbPlanHash("");
                  void loadWorkbenchContext(e.target.value);
                }}
                style={{ minWidth: 220 }}
              >
                <option value="">-- Select Registered Project --</option>
                {wbProjects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name || p.id} ({p.id.slice(0, 8)})
                  </option>
                ))}
              </select>
              <input
                value={projectId}
                onChange={(e) => setProjectId(e.target.value)}
                placeholder="Or paste Project UUID"
                style={{ width: 190 }}
              />
              <button disabled={busy} onClick={() => void refreshProjects()}>
                Refresh Projects
              </button>
              <button disabled={busy || !projectId.trim()} onClick={() => void loadWorkbenchContext(projectId)}>
                Load Modules & Tests
              </button>
              <select value={wbScope} onChange={(e) => setWbScope(e.target.value)}>
                <option value="whole_product">whole_product</option>
                <option value="single_module">single_module</option>
                <option value="selected_modules">selected_modules</option>
                <option value="cross_module_integration">cross_module_integration</option>
                <option value="selected_features">selected_features</option>
                <option value="selected_tests">selected_tests</option>
              </select>
            </div>

            {wbModules.length > 0 && (
              <div style={{ marginBottom: 10, padding: 8, border: "1px solid var(--border, #334)", borderRadius: 6 }}>
                <div style={{ fontSize: "0.85em", marginBottom: 6 }}>
                  <strong>Discovered Modules ({wbModules.length})</strong> — click to select for scoped testing:
                </div>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {wbModules.map((m) => {
                    const selected = wbSelectedModules.includes(m.id);
                    return (
                      <button
                        key={m.id}
                        type="button"
                        onClick={() => toggleModuleSelection(m.id)}
                        className={selected ? "eng-badge-pass" : ""}
                        style={{ fontSize: "0.82em", padding: "4px 8px" }}
                        title={`${m.kind || "module"} | confidence: ${m.confidence || "medium"}`}
                      >
                        {selected ? "✓ " : ""}{m.name}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10, alignItems: "center" }}>
              <select value={wbTestId} onChange={(e) => setWbTestId(e.target.value)} style={{ minWidth: 220 }}>
                <option value="">-- Select Custom Test ({wbTests.length}) --</option>
                {wbTests.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} [{t.approval_state || "draft"}]
                  </option>
                ))}
              </select>
              <button
                disabled={busy || !wbTestId.trim()}
                onClick={() => void callUtavo(["workbench", "test-validate", wbTestId.trim()], setWbRes)}
              >
                Validate Test
              </button>
              <button
                disabled={busy || !wbTestId.trim()}
                onClick={async () => {
                  await callUtavo(["workbench", "test-approve", wbTestId.trim(), "--approved-by", "desktop-operator"], setWbRes);
                  await loadWorkbenchContext(projectId);
                }}
              >
                Approve Test
              </button>
              <select value={wbPolicyPreset} onChange={(e) => setWbPolicyPreset(e.target.value)}>
                <option value="manual">Policy: manual</option>
                <option value="assisted">Policy: assisted</option>
                <option value="automatic">Policy: automatic</option>
              </select>
              <button
                disabled={busy || !projectId.trim()}
                onClick={() => void callUtavo(["workbench", "policy-set", projectId.trim(), "--preset", wbPolicyPreset], setWbRes)}
              >
                Apply Policy
              </button>
            </div>

            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
              <button
                disabled={busy || !projectId.trim()}
                onClick={async () => {
                  const r = await callUtavo(["workbench", "arch-discover", projectId.trim()], setWbRes);
                  const arch = r?.parsed_json as any;
                  if (arch && Array.isArray(arch.modules)) setWbModules(arch.modules);
                }}
              >
                Discover Architecture
              </button>
              <button
                disabled={busy || !projectId.trim()}
                onClick={async () => {
                  const args = ["workbench", "scope-plan", projectId.trim(), "--scope", wbScope];
                  const mods = wbSelectedModules.length > 0 ? wbSelectedModules : wbModuleId.trim() ? [wbModuleId.trim()] : [];
                  for (const m of mods) args.push("--module", m);
                  const r = await callUtavo(args, setWbRes);
                  const p = r?.parsed_json as any;
                  if (p?.plan_hash) setWbPlanHash(String(p.plan_hash));
                }}
              >
                Resolve Scoped Plan
              </button>
              <button
                disabled={busy || !projectId.trim()}
                onClick={async () => {
                  const args = ["workbench", "plan-run", projectId.trim(), "--scope", wbScope];
                  const mods = wbSelectedModules.length > 0 ? wbSelectedModules : wbModuleId.trim() ? [wbModuleId.trim()] : [];
                  for (const m of mods) args.push("--module", m);
                  if (wbTestId.trim()) args.push("--test", wbTestId.trim());
                  if (wbPlanHash.trim()) args.push("--approved-plan-hash", wbPlanHash.trim());
                  await callUtavo(args, setWbRes);
                  await loadWorkbenchContext(projectId);
                }}
              >
                Execute Scoped Plan{wbPlanHash ? " (Bound)" : ""}
              </button>
              <button
                disabled={busy || !projectId.trim() || !wbTestId.trim()}
                onClick={async () => {
                  await callUtavo(["workbench", "test-run", projectId.trim(), wbTestId.trim()], setWbRes);
                  await loadWorkbenchContext(projectId);
                }}
              >
                Run Custom Test
              </button>
              <button disabled={busy || !projectId.trim()} onClick={() => void callUtavo(["workbench", "policy-get", projectId.trim()], setWbRes)}>
                Show Policy
              </button>
              <button disabled={busy || !projectId.trim()} onClick={() => void callUtavo(["workbench", "backlog", projectId.trim()], setWbRes)}>
                Improvement Backlog
              </button>
            </div>

            {wbRuns.length > 0 && (
              <div style={{ marginBottom: 10, padding: 8, border: "1px solid var(--border, #334)", borderRadius: 6 }}>
                <div style={{ fontSize: "0.85em", marginBottom: 6 }}>
                  <strong>Persisted Workbench Runs ({wbRuns.length})</strong> — click to inspect:
                </div>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {wbRuns.slice(0, 10).map((r) => (
                    <button
                      key={r.run_id}
                      type="button"
                      style={{ fontSize: "0.8em", padding: "3px 7px" }}
                      onClick={() => void callUtavo(["workbench", "run-get", r.run_id], setWbRes)}
                    >
                      {r.run_id.slice(0, 12)} [{r.overall_verdict || r.verdict || "?"}]
                    </button>
                  ))}
                </div>
              </div>
            )}

            {renderResult(wbRes, "Select a registered project to discover architecture, choose modules, validate/approve custom tests, resolve/execute bound scoped plans, and inspect persisted runs.")}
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
                Compare Qualification Runs
              </button>
              <button
                disabled={busy || !compareBaseline.trim() || !compareCandidate.trim()}
                onClick={() =>
                  callUtavo(["workbench", "run-compare", compareBaseline.trim(), compareCandidate.trim()], setCompareRes)
                }
              >
                Compare Workbench Runs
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
            <h2>Settings, Execution Providers & Safety Authority</h2>
            <p>
              UTAVO Workbench <strong data-testid="about-desktop-version">{appVersion ? `v${appVersion}` : "Desktop"}</strong> runs standalone using the built-in native execution provider and optionally
              accelerates runs with ULVO when installed. All discovery, qualification, and evidence storage delegate to
              the authoritative UTAVO CLI/MCP backend under bounded timeout, semver compatibility gating, and process-tree cleanup.
            </p>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 12 }}>
              <label>
                Provider Mode:&nbsp;
                <select
                  value={providerMode}
                  onChange={(e) => setProviderMode(e.target.value as "auto" | "native" | "ulvo")}
                >
                  <option value="auto">auto (prefer ULVO if available, else native)</option>
                  <option value="native">native (standalone, no ULVO)</option>
                  <option value="ulvo">ulvo (require ULVO, fail closed if absent)</option>
                </select>
              </label>
              <button
                disabled={busy}
                onClick={() => callUtavo(["provider", "status", "--provider", providerMode, "--json"], setProviderRes)}
              >
                Inspect Provider
              </button>
              <button
                disabled={busy}
                onClick={() => callUtavo(["provider", "set-default", providerMode, "--json"], setProviderRes)}
              >
                Save Default Provider
              </button>
              <button
                disabled={busy}
                onClick={() => callUtavo(["provider", "runtimes", "--json"], setProviderRes)}
              >
                Discover Runtimes
              </button>
              <button onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>
                Switch Theme ({theme === "dark" ? "Light" : "Dark"})
              </button>
              <button disabled={busy} onClick={() => callUtavo(["--version"], setLiveRes)}>
                Verify Backend Version
              </button>
            </div>
            {backendHealth && (
              <div style={{ fontSize: 12, opacity: 0.9, marginBottom: 10, padding: "8px 10px", border: "1px solid rgba(128,128,128,0.3)", borderRadius: 6 }}>
                <div>
                  Active Provider: <strong>{backendHealth.active_provider || "native"}</strong> | Native:{" "}
                  <strong>{backendHealth.native_available !== false ? "Ready" : "Unavailable"}</strong> | Optional ULVO:{" "}
                  <strong>{backendHealth.ulvo_available ? "Available" : "Not Installed (Optional)"}</strong>
                </div>
                <div style={{ marginTop: 4 }}>
                  Desktop App: <strong>{appVersion ? `v${appVersion}` : "Loading..."}</strong> | Backend Identity: <strong>{backendHealth.version || "Unavailable"}</strong>{" "}
                  ({backendHealth.version_compatible ? "Compatible" : "Incompatible"} {backendHealth.required_version_range || ">=1.1.3, <2.0.0"}){" "}
                  | Pinned: <strong>{backendHealth.pinned ? "Yes" : "No"}</strong> | Source: <code>{backendHealth.resolution_source}</code>
                </div>
                {backendHealth.executable && (
                  <div style={{ marginTop: 4 }}>
                    Executable: <code>{backendHealth.executable}</code>
                    {backendHealth.executable_sha256 && (
                      <> | SHA-256: <code title={backendHealth.executable_sha256}>{backendHealth.executable_sha256.slice(0, 16)}...</code></>
                    )}
                  </div>
                )}
                {backendHealth.invocation_chain && backendHealth.invocation_chain.length > 0 && (
                  <div style={{ marginTop: 4 }}>
                    Invocation Chain: <code>{backendHealth.invocation_chain.join(" ")}</code>
                  </div>
                )}
                {backendHealth.rejected_candidates && backendHealth.rejected_candidates.length > 0 && (
                  <div style={{ marginTop: 4, color: "#f59e0b" }}>
                    Rejected Incompatible/Failed Candidates ({backendHealth.rejected_candidates.length}):{" "}
                    {backendHealth.rejected_candidates.join("; ")}
                  </div>
                )}
              </div>
            )}
            {renderResult(providerRes, "Inspect execution provider status, set default mode, or discover installed local runtimes.")}
            <div style={{ marginTop: 16, padding: 12, border: "1px solid rgba(128,128,128,0.3)", borderRadius: 8 }}>
              <h4 style={{ margin: "0 0 6px 0" }}>Privacy &amp; Diagnostics (Optional — Disabled by Default)</h4>
              <p style={{ fontSize: 12, opacity: 0.85, margin: "0 0 8px 0" }}>
                UTAVO operates 100% locally without ULVO or telemetry. Source code, custom tests, pytest output, and security findings are never collected.
              </p>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
                <button disabled={busy} onClick={() => callUtavo(["telemetry", "status", "--json"], setLiveRes)}>Telemetry Status</button>
                <button disabled={busy} onClick={() => callUtavo(["telemetry", "disable", "--json"], setLiveRes)}>Disabled (Default)</button>
                <button disabled={busy} onClick={() => callUtavo(["telemetry", "enable", "--level", "basic", "--json"], setLiveRes)}>Enable Basic</button>
                <button disabled={busy} onClick={() => callUtavo(["telemetry", "enable", "--level", "extended", "--json"], setLiveRes)}>Enable Extended</button>
                <button disabled={busy} onClick={() => callUtavo(["telemetry", "preview", "--json"], setLiveRes)}>Preview Queue</button>
                <button disabled={busy} onClick={() => callUtavo(["telemetry", "clear", "--json"], setLiveRes)}>Clear Queue</button>
                <button disabled={busy} onClick={() => callUtavo(["telemetry", "export", "--json"], setLiveRes)}>Export Local Bundle</button>
                <button disabled={busy} onClick={() => callUtavo(["legal", "terms"], setLiveRes)}>Terms of Use</button>
                <button disabled={busy} onClick={() => callUtavo(["legal", "privacy"], setLiveRes)}>Privacy Policy</button>
              </div>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}


