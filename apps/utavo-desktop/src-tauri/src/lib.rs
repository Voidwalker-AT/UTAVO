use serde::{Deserialize, Serialize};
use std::path::PathBuf;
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

fn resolve_utavo_invocation() -> (PathBuf, Vec<String>) {
    // 1. Explicit UTAVO_BIN env override
    if let Ok(bin) = std::env::var("UTAVO_BIN") {
        let p = PathBuf::from(bin);
        if p.is_file() {
            return (p, vec![]);
        }
    }
    // 2. Explicit UTAVO_PYTHON env override
    if let Ok(py) = std::env::var("UTAVO_PYTHON") {
        let p = PathBuf::from(py);
        if p.is_file() {
            return (p, vec!["-m".to_string(), "utavo.cli.main".to_string()]);
        }
    }
    // 3. Installed `utavo` executable on PATH
    if let Ok(path_var) = std::env::var("PATH") {
        let exe_name = if cfg!(target_os = "windows") { "utavo.exe" } else { "utavo" };
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(exe_name);
            if cand.is_file() {
                return (cand, vec![]);
            }
        }
    }
    // 4. Fallback to python -m utavo.cli.main on PATH
    let py_cmd = if cfg!(target_os = "windows") { "python" } else { "python3" };
    (PathBuf::from(py_cmd), vec!["-m".to_string(), "utavo.cli.main".to_string()])
}

fn bound_utf8(bytes: &[u8]) -> (String, bool) {
    if bytes.len() <= MAX_OUTPUT_BYTES {
        (String::from_utf8_lossy(bytes).to_string(), false)
    } else {
        (String::from_utf8_lossy(&bytes[..MAX_OUTPUT_BYTES]).to_string(), true)
    }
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
    let (exe, prefix_args) = resolve_utavo_invocation();
    tauri::async_runtime::spawn_blocking(move || {
        let start = Instant::now();
        let mut full_args = prefix_args;
        full_args.extend(args);
        let child = Command::new(&exe)
            .args(&full_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to spawn UTAVO backend ({}): {e}", exe.display()))?;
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
        .invoke_handler(tauri::generate_handler![run_utavo_cli, cancel_utavo_task])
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
}
