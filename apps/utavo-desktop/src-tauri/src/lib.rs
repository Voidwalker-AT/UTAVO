use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tauri::State;

const MAX_OUTPUT_BYTES: usize = 65_536;

#[derive(Default)]
struct UtavoShellState {
    active_pid: Arc<Mutex<Option<u32>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GatewayResult {
    ok: bool,
    exit_code: i32,
    duration_ms: u64,
    stdout: String,
    stderr: String,
    truncated: bool,
    cancelled: bool,
    parsed_json: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackendHealth {
    healthy: bool,
    resolution_source: String,
    executable: Option<String>,
    prefix_args: Vec<String>,
    version: Option<String>,
    error: Option<String>,
    recovery_guidance: Option<String>,
}

#[derive(Debug, Clone)]
struct ResolvedBackend {
    source: String,
    exe: PathBuf,
    prefix_args: Vec<String>,
    version: String,
}

fn parse_utavo_version_output(stdout: &str, stderr: &str, exit_code: i32) -> Option<String> {
    if exit_code != 0 {
        return None;
    }
    let combined = format!("{stdout}\n{stderr}");
    for line in combined.lines() {
        let trimmed = line.trim();
        if trimmed.to_ascii_lowercase().starts_with("utavo version ") {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn probe_backend_candidate(source: &str, exe: &Path, prefix_args: &[String]) -> Option<ResolvedBackend> {
    let mut cmd = Command::new(exe);
    cmd.args(prefix_args);
    cmd.arg("--version");
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let out = cmd.output().ok()?;
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let version = parse_utavo_version_output(&stdout, &stderr, code)?;
    Some(ResolvedBackend {
        source: source.to_string(),
        exe: exe.to_path_buf(),
        prefix_args: prefix_args.to_vec(),
        version,
    })
}

fn find_on_path(exe_name: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(exe_name);
            if cand.is_file() {
                found.push(cand);
            }
        }
    }
    found
}

fn find_utavo_project_dir() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("UTAVO_PROJECT_DIR") {
        let p = PathBuf::from(dir);
        if p.join("pyproject.toml").is_file() && p.join(".ulvo").is_dir() {
            return Some(p);
        }
    }
    if let Ok(exe_path) = std::env::current_exe() {
        let mut cur = exe_path.parent();
        while let Some(d) = cur {
            if d.join("pyproject.toml").is_file() && d.join(".ulvo").is_dir() && d.join("src").join("utavo").is_dir() {
                return Some(d.to_path_buf());
            }
            cur = d.parent();
        }
    }
    None
}

fn resolve_validated_utavo_invocation() -> Result<ResolvedBackend, BackendHealth> {
    let mut tried = Vec::new();
    let utavo_exe_name = if cfg!(target_os = "windows") { "utavo.exe" } else { "utavo" };
    let ulvo_exe_name = if cfg!(target_os = "windows") { "ulvo.exe" } else { "ulvo" };

    // 1. Explicit UTAVO_BIN env override
    if let Ok(bin) = std::env::var("UTAVO_BIN") {
        let p = PathBuf::from(&bin);
        if p.is_file() {
            if let Some(ok) = probe_backend_candidate("env:UTAVO_BIN", &p, &[]) {
                return Ok(ok);
            }
            tried.push(format!("UTAVO_BIN={} (failed --version)", p.display()));
        }
    }

    // 2. Explicit UTAVO_PYTHON env override
    if let Ok(py) = std::env::var("UTAVO_PYTHON") {
        let p = PathBuf::from(&py);
        let prefix = vec!["-m".to_string(), "utavo.cli.main".to_string()];
        if p.is_file() {
            if let Some(ok) = probe_backend_candidate("env:UTAVO_PYTHON", &p, &prefix) {
                return Ok(ok);
            }
            tried.push(format!("UTAVO_PYTHON={} (failed -m utavo.cli.main --version)", p.display()));
        }
    }

    // 3. Sibling installed `utavo` executable next to `utavo-desktop.exe`
    if let Ok(cur_exe) = std::env::current_exe() {
        if let Some(dir) = cur_exe.parent() {
            let sibling = dir.join(utavo_exe_name);
            if sibling.is_file() {
                if let Some(ok) = probe_backend_candidate("sibling:utavo", &sibling, &[]) {
                    return Ok(ok);
                }
                tried.push(format!("sibling {} (failed --version)", sibling.display()));
            }
        }
    }

    // 4. Installed `utavo` executable on PATH
    for cand in find_on_path(utavo_exe_name) {
        if let Some(ok) = probe_backend_candidate("path:utavo", &cand, &[]) {
            return Ok(ok);
        }
        tried.push(format!("PATH {} (failed --version)", cand.display()));
    }

    // 5. ULVO-managed canonical runtime (`ulvo run <project_dir> -- python -m utavo.cli.main`)
    if let Some(proj_dir) = find_utavo_project_dir() {
        let mut ulvo_candidates = Vec::new();
        if let Ok(u) = std::env::var("UTAVO_ULVO_BIN") {
            let p = PathBuf::from(u);
            if p.is_file() {
                ulvo_candidates.push(p);
            }
        }
        ulvo_candidates.extend(find_on_path(ulvo_exe_name));
        for ulvo_exe in ulvo_candidates {
            let prefix = vec![
                "run".to_string(),
                proj_dir.to_string_lossy().to_string(),
                "--".to_string(),
                "python".to_string(),
                "-m".to_string(),
                "utavo.cli.main".to_string(),
            ];
            if let Some(ok) = probe_backend_candidate("ulvo:managed_runtime", &ulvo_exe, &prefix) {
                return Ok(ok);
            }
            tried.push(format!("ULVO {} run {} (failed --version)", ulvo_exe.display(), proj_dir.display()));
        }
    }

    // 6. Verified `python -m utavo.cli.main` on PATH (ONLY if `utavo` is actually importable)
    let py_cmd = if cfg!(target_os = "windows") { "python.exe" } else { "python3" };
    let py_prefix = vec!["-m".to_string(), "utavo.cli.main".to_string()];
    for py in find_on_path(py_cmd) {
        if let Some(ok) = probe_backend_candidate("path:python", &py, &py_prefix) {
            return Ok(ok);
        }
        tried.push(format!("PATH {} (utavo module unavailable)", py.display()));
    }

    Err(BackendHealth {
        healthy: false,
        resolution_source: "none".to_string(),
        executable: None,
        prefix_args: vec![],
        version: None,
        error: Some(format!(
            "No validated UTAVO backend found. Probed candidates: {}",
            if tried.is_empty() { "none".to_string() } else { tried.join("; ") }
        )),
        recovery_guidance: Some(
            "Install the UTAVO CLI on PATH (`utavo`), set UTAVO_BIN to a verified utavo executable, or ensure `ulvo` is on PATH with UTAVO_PROJECT_DIR configured.".to_string()
        ),
    })
}

fn bound_utf8(bytes: &[u8]) -> (String, bool) {
    if bytes.len() <= MAX_OUTPUT_BYTES {
        (String::from_utf8_lossy(bytes).to_string(), false)
    } else {
        (String::from_utf8_lossy(&bytes[..MAX_OUTPUT_BYTES]).to_string(), true)
    }
}

#[tauri::command]
async fn check_utavo_backend_health() -> Result<BackendHealth, String> {
    tauri::async_runtime::spawn_blocking(move || match resolve_validated_utavo_invocation() {
        Ok(b) => BackendHealth {
            healthy: true,
            resolution_source: b.source,
            executable: Some(b.exe.to_string_lossy().to_string()),
            prefix_args: b.prefix_args,
            version: Some(b.version),
            error: None,
            recovery_guidance: None,
        },
        Err(h) => h,
    })
    .await
    .map_err(|e| format!("Join error: {e}"))
}

#[tauri::command]
async fn run_utavo_cli(
    state: State<'_, UtavoShellState>,
    args: Vec<String>,
) -> Result<GatewayResult, String> {
    if args.is_empty() {
        return Err("UTAVO CLI args cannot be empty.".to_string());
    }
    let pid_slot = state.active_pid.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let start = Instant::now();
        let backend = resolve_validated_utavo_invocation().map_err(|h| {
            format!(
                "{} {}",
                h.error.unwrap_or_else(|| "UTAVO backend unavailable.".to_string()),
                h.recovery_guidance.unwrap_or_default()
            )
        })?;
        let mut full_args = backend.prefix_args;
        full_args.extend(args);
        let child = Command::new(&backend.exe)
            .args(&full_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to spawn UTAVO backend ({}): {e}", backend.exe.display()))?;
        let pid = child.id();
        if let Ok(mut g) = pid_slot.lock() {
            *g = Some(pid);
        }
        let out = child.wait_with_output().map_err(|e| format!("Wait error: {e}"))?;
        let cancelled = if let Ok(mut g) = pid_slot.lock() {
            let was_none = g.is_none();
            *g = None;
            was_none
        } else {
            false
        };
        let (stdout, t1) = bound_utf8(&out.stdout);
        let (stderr, t2) = bound_utf8(&out.stderr);
        let parsed_json = serde_json::from_str::<serde_json::Value>(&stdout).ok();
        let code = out.status.code().unwrap_or(-1);
        Ok(GatewayResult {
            ok: code == 0 && !cancelled,
            exit_code: code,
            duration_ms: start.elapsed().as_millis() as u64,
            stdout,
            stderr,
            truncated: t1 || t2,
            cancelled,
            parsed_json,
        })
    })
    .await
    .map_err(|e| format!("Join error: {e}"))?
}

#[tauri::command]
fn cancel_utavo_task(state: State<'_, UtavoShellState>) -> Result<bool, String> {
    let mut g = state.active_pid.lock().map_err(|e| e.to_string())?;
    if let Some(pid) = g.take() {
        #[cfg(target_os = "windows")]
        let _ = Command::new("taskkill").args(["/PID", &pid.to_string(), "/T", "/F"]).output();
        #[cfg(not(target_os = "windows"))]
        let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).output();
        return Ok(true);
    }
    Ok(false)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(UtavoShellState::default())
        .invoke_handler(tauri::generate_handler![
            check_utavo_backend_health,
            run_utavo_cli,
            cancel_utavo_task
        ])
        .run(tauri::generate_context!())
        .expect("error while running UTAVO desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_utf8_enforces_limit() {
        let data = vec![b'x'; MAX_OUTPUT_BYTES + 10];
        let (s, trunc) = bound_utf8(&data);
        assert!(trunc);
        assert_eq!(s.len(), MAX_OUTPUT_BYTES);
    }

    #[test]
    fn parse_utavo_version_output_accepts_valid_and_rejects_broken() {
        assert_eq!(
            parse_utavo_version_output("UTAVO version 1.0.0\n", "", 0),
            Some("UTAVO version 1.0.0".to_string())
        );
        assert_eq!(
            parse_utavo_version_output("", "ModuleNotFoundError: No module named 'utavo'", 1),
            None
        );
        assert_eq!(parse_utavo_version_output("Python 3.13.0", "", 0), None);
    }
}
