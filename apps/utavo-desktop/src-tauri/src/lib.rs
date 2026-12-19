use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;
use tauri::State;

const MAX_OUTPUT_BYTES: usize = 65_536;
const MIN_BACKEND_SEMVER: (u64, u64, u64) = (1, 1, 3);
const MAX_BACKEND_MAJOR_EXCLUSIVE: u64 = 2;
const REQUIRED_VERSION_RANGE: &str = ">=1.1.3, <2.0.0";

#[cfg(target_os = "windows")]
fn configure_no_console(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(target_os = "windows"))]
fn configure_no_console(_cmd: &mut Command) {}

/// Pure-Rust FIPS 180-4 SHA-256 (zero external crate dependencies) for deterministic executable identity.
fn sha256_bytes(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

fn sha256_file_hex(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    Some(sha256_bytes(&buf))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum RunProcessStatus {
    Running,
    StopRequested,
    ExitConfirmed,
    CleanupConfirmed,
    CleanupUnconfirmed,
}

#[derive(Debug, Clone)]
struct TrackedRun {
    run_id: u64,
    pid: u32,
    status: RunProcessStatus,
    cancel_requested: bool,
}

#[derive(Default, Clone)]
struct RunRegistry {
    next_id: Arc<AtomicU64>,
    runs: Arc<Mutex<HashMap<u64, TrackedRun>>>,
}

impl RunRegistry {
    fn register(&self, pid: u32) -> u64 {
        let run_id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut g) = self.runs.lock() {
            g.insert(
                run_id,
                TrackedRun {
                    run_id,
                    pid,
                    status: RunProcessStatus::Running,
                    cancel_requested: false,
                },
            );
        }
        run_id
    }

    fn mark_exited(&self, run_id: u64) -> (bool, RunProcessStatus) {
        if let Ok(mut g) = self.runs.lock() {
            if let Some(entry) = g.remove(&run_id) {
                let final_status = if entry.cancel_requested {
                    RunProcessStatus::CleanupConfirmed
                } else {
                    RunProcessStatus::ExitConfirmed
                };
                return (entry.cancel_requested, final_status);
            }
        }
        (false, RunProcessStatus::ExitConfirmed)
    }

    fn snapshot_targets(&self, run_id: Option<u64>) -> Vec<(u64, u32)> {
        if let Ok(mut g) = self.runs.lock() {
            let ids: Vec<u64> = match run_id {
                Some(id) if g.contains_key(&id) => vec![id],
                Some(_) => vec![],
                None => g.keys().copied().collect(),
            };
            let mut out = Vec::with_capacity(ids.len());
            for id in ids {
                if let Some(entry) = g.get_mut(&id) {
                    entry.cancel_requested = true;
                    entry.status = RunProcessStatus::StopRequested;
                    out.push((entry.run_id, entry.pid));
                }
            }
            return out;
        }
        vec![]
    }

    fn finalize_stop_outcome(&self, run_id: u64, confirmed: bool) {
        if let Ok(mut g) = self.runs.lock() {
            if confirmed {
                g.remove(&run_id);
            } else if let Some(entry) = g.get_mut(&run_id) {
                entry.status = RunProcessStatus::CleanupUnconfirmed;
            }
        }
    }

    fn active_count(&self) -> usize {
        self.runs.lock().map(|g| g.len()).unwrap_or(0)
    }
}

#[derive(Default)]
struct UtavoShellState {
    registry: RunRegistry,
    pinned_backend: Arc<Mutex<Option<ResolvedBackend>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StopTaskResult {
    stopped: bool,
    status: String,
    targeted_pids: Vec<u32>,
    confirmed_exited_pids: Vec<u32>,
    unconfirmed_pids: Vec<u32>,
    errors: Vec<String>,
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
    run_id: u64,
    process_status: RunProcessStatus,
    parsed_json: Option<serde_json::Value>,
}

/// Bounded streaming pipe reader: caps retained RAM at `max_bytes` while draining the pipe
/// completely so the child process can never block on a full OS pipe buffer.
fn read_bounded_stream<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> thread::JoinHandle<(Vec<u8>, bool, usize)> {
    thread::spawn(move || {
        let mut kept: Vec<u8> = Vec::with_capacity(max_bytes.min(8192));
        let mut chunk = [0u8; 4096];
        let mut truncated = false;
        let mut total_bytes: usize = 0;
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    total_bytes = total_bytes.saturating_add(n);
                    if kept.len() < max_bytes {
                        let room = max_bytes - kept.len();
                        let take = room.min(n);
                        kept.extend_from_slice(&chunk[..take]);
                        if take < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(_) => break,
            }
        }
        (kept, truncated, total_bytes)
    })
}

fn terminate_pid_tree_with_probe(pid: u32) -> (bool, Option<String>) {
    #[cfg(target_os = "windows")]
    {
        let mut kcmd = Command::new("taskkill");
        configure_no_console(&mut kcmd);
        match kcmd.args(["/PID", &pid.to_string(), "/T", "/F"]).output() {
            Ok(out) => {
                let code = out.status.code().unwrap_or(-1);
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if out.status.success() {
                    return (true, None);
                }
                // taskkill exit code 128 ("not found") means process already exited.
                let combined = format!("{stdout} {stderr}").to_lowercase();
                if code == 128 || combined.contains("not found") || combined.contains("not running") {
                    return (true, None);
                }
                (
                    false,
                    Some(format!(
                        "taskkill failed for PID {pid} (exit={code}): {}",
                        if !stderr.is_empty() { stderr } else { stdout }
                    )),
                )
            }
            Err(e) => (false, Some(format!("failed to invoke taskkill for PID {pid}: {e}"))),
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        match Command::new("kill").args(["-TERM", &pid.to_string()]).output() {
            Ok(out) => {
                if out.status.success() {
                    (true, None)
                } else {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    if stderr.to_lowercase().contains("no such process") {
                        (true, None)
                    } else {
                        (false, Some(format!("kill failed for PID {pid}: {stderr}")))
                    }
                }
            }
            Err(e) => (false, Some(format!("failed to invoke kill for PID {pid}: {e}"))),
        }
    }
}

fn stop_runs_with_terminator<F>(
    registry: &RunRegistry,
    run_id: Option<u64>,
    terminator: F,
) -> StopTaskResult
where
    F: Fn(u32) -> (bool, Option<String>),
{
    let targets = registry.snapshot_targets(run_id);
    if targets.is_empty() {
        return StopTaskResult {
            stopped: false,
            status: "NO_ACTIVE_RUN".to_string(),
            targeted_pids: vec![],
            confirmed_exited_pids: vec![],
            unconfirmed_pids: vec![],
            errors: vec![],
        };
    }
    let mut targeted_pids = Vec::with_capacity(targets.len());
    let mut confirmed_exited_pids = Vec::new();
    let mut unconfirmed_pids = Vec::new();
    let mut errors = Vec::new();

    for (rid, pid) in targets {
        targeted_pids.push(pid);
        let (ok, err) = terminator(pid);
        registry.finalize_stop_outcome(rid, ok);
        if ok {
            confirmed_exited_pids.push(pid);
        } else {
            unconfirmed_pids.push(pid);
            if let Some(e) = err {
                errors.push(e);
            }
        }
    }

    let all_confirmed = unconfirmed_pids.is_empty() && !confirmed_exited_pids.is_empty();
    StopTaskResult {
        stopped: all_confirmed,
        status: if all_confirmed {
            "CLEANUP_CONFIRMED".to_string()
        } else {
            "CLEANUP_UNCONFIRMED".to_string()
        },
        targeted_pids,
        confirmed_exited_pids,
        unconfirmed_pids,
        errors,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackendHealth {
    healthy: bool,
    resolution_source: String,
    executable: Option<String>,
    executable_sha256: Option<String>,
    invocation_chain: Vec<String>,
    prefix_args: Vec<String>,
    version: Option<String>,
    parsed_version: Option<String>,
    version_compatible: bool,
    required_version_range: String,
    pinned: bool,
    rejected_candidates: Vec<String>,
    capabilities_count: usize,
    capabilities_verified: bool,
    database_available: bool,
    catalog_available: bool,
    native_available: bool,
    active_provider: String,
    ulvo_available: bool,
    ulvo_executable: Option<String>,
    error: Option<String>,
    recovery_guidance: Option<String>,
}

#[derive(Debug, Clone)]
struct ResolvedBackend {
    source: String,
    exe: PathBuf,
    executable_sha256: String,
    prefix_args: Vec<String>,
    version: String,
    parsed_version: String,
    rejected_candidates: Vec<String>,
}

impl ResolvedBackend {
    fn invocation_chain(&self) -> Vec<String> {
        let mut chain = Vec::with_capacity(1 + self.prefix_args.len());
        chain.push(self.exe.to_string_lossy().to_string());
        chain.extend(self.prefix_args.iter().cloned());
        chain
    }

    fn verify_pinned_identity(&self) -> Result<(), String> {
        if !self.exe.is_file() {
            return Err(format!(
                "Pinned UTAVO backend executable no longer exists: {}",
                self.exe.display()
            ));
        }
        let current_hash = sha256_file_hex(&self.exe).ok_or_else(|| {
            format!(
                "Failed to read pinned UTAVO backend executable for identity verification: {}",
                self.exe.display()
            )
        })?;
        if current_hash != self.executable_sha256 {
            return Err(format!(
                "Pinned UTAVO backend binary identity changed on disk ({}): expected SHA-256 {}, got {}. Re-run backend health check before executing.",
                self.exe.display(),
                self.executable_sha256,
                current_hash
            ));
        }
        Ok(())
    }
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

fn parse_semver_triple(version_str: &str) -> Option<(u64, u64, u64)> {
    let stripped = version_str
        .trim()
        .strip_prefix("UTAVO version ")
        .or_else(|| version_str.trim().strip_prefix("utavo version "))
        .unwrap_or(version_str.trim());
    let core = stripped
        .split(|c: char| c == '-' || c == '+' || c.is_whitespace())
        .next()?
        .trim_start_matches('v');
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    let patch: u64 = parts.next()?.parse().ok()?;
    Some((major, minor, patch))
}

fn check_backend_version_compatibility(version_str: &str) -> Result<(u64, u64, u64), String> {
    let Some(v) = parse_semver_triple(version_str) else {
        return Err(format!(
            "unparseable UTAVO version '{version_str}' (requires {REQUIRED_VERSION_RANGE})"
        ));
    };
    if v.0 >= MAX_BACKEND_MAJOR_EXCLUSIVE || v < MIN_BACKEND_SEMVER {
        return Err(format!(
            "incompatible UTAVO backend version {}.{}.{} (requires {REQUIRED_VERSION_RANGE})",
            v.0, v.1, v.2
        ));
    }
    Ok(v)
}

enum CandidateProbeOutcome {
    Compatible(ResolvedBackend),
    Incompatible(String),
    Failed(String),
}

fn probe_backend_candidate(source: &str, exe: &Path, prefix_args: &[String]) -> CandidateProbeOutcome {
    let canonical_exe = exe.canonicalize().unwrap_or_else(|_| exe.to_path_buf());
    let mut cmd = Command::new(&canonical_exe);
    configure_no_console(&mut cmd);
    cmd.args(prefix_args);
    cmd.arg("--version");
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let out = match cmd.output() {
        Ok(o) => o,
        Err(e) => {
            return CandidateProbeOutcome::Failed(format!(
                "{source} {} (spawn failed: {e})",
                canonical_exe.display()
            ));
        }
    };
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let Some(version) = parse_utavo_version_output(&stdout, &stderr, code) else {
        return CandidateProbeOutcome::Failed(format!(
            "{source} {} (failed --version, rc={code})",
            canonical_exe.display()
        ));
    };
    let parsed = match check_backend_version_compatibility(&version) {
        Ok((maj, min, pat)) => format!("{maj}.{min}.{pat}"),
        Err(reason) => {
            return CandidateProbeOutcome::Incompatible(format!(
                "{source} {}: {reason}",
                canonical_exe.display()
            ));
        }
    };
    let Some(hash) = sha256_file_hex(&canonical_exe) else {
        return CandidateProbeOutcome::Failed(format!(
            "{source} {} (failed to compute SHA-256 identity)",
            canonical_exe.display()
        ));
    };
    CandidateProbeOutcome::Compatible(ResolvedBackend {
        source: source.to_string(),
        exe: canonical_exe,
        executable_sha256: hash,
        prefix_args: prefix_args.to_vec(),
        version,
        parsed_version: parsed,
        rejected_candidates: Vec::new(),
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
        if p.join("pyproject.toml").is_file() {
            return Some(p);
        }
    }
    if let Ok(exe_path) = std::env::current_exe() {
        let mut cur = exe_path.parent();
        while let Some(d) = cur {
            if d.join("pyproject.toml").is_file() && d.join("src").join("utavo").is_dir() {
                return Some(d.to_path_buf());
            }
            cur = d.parent();
        }
    }
    None
}

fn resolve_from_candidates(
    candidates: Vec<(String, PathBuf, Vec<String>)>,
) -> Result<ResolvedBackend, BackendHealth> {
    let mut rejected = Vec::new();
    let mut saw_incompatible = false;

    for (source, exe, prefix) in candidates {
        if !exe.is_file() {
            continue;
        }
        match probe_backend_candidate(&source, &exe, &prefix) {
            CandidateProbeOutcome::Compatible(mut backend) => {
                backend.rejected_candidates = rejected;
                return Ok(backend);
            }
            CandidateProbeOutcome::Incompatible(reason) => {
                saw_incompatible = true;
                rejected.push(reason);
            }
            CandidateProbeOutcome::Failed(reason) => {
                rejected.push(reason);
            }
        }
    }

    let guidance = if saw_incompatible {
        format!(
            "An older or incompatible UTAVO backend was detected on this machine (requires {REQUIRED_VERSION_RANGE}). Upgrade UTAVO (`pip install --upgrade \"utavo{REQUIRED_VERSION_RANGE}\"`), remove stale older `utavo` binaries from PATH, or set UTAVO_BIN to a compatible UTAVO >=1.1.3 executable."
        )
    } else {
        format!(
            "Install a compatible UTAVO CLI ({REQUIRED_VERSION_RANGE}) on PATH (`utavo`), set UTAVO_BIN to a verified utavo executable, or configure UTAVO_PYTHON."
        )
    };

    Err(BackendHealth {
        healthy: false,
        resolution_source: "none".to_string(),
        executable: None,
        executable_sha256: None,
        invocation_chain: vec![],
        prefix_args: vec![],
        version: None,
        parsed_version: None,
        version_compatible: false,
        required_version_range: REQUIRED_VERSION_RANGE.to_string(),
        pinned: false,
        rejected_candidates: rejected.clone(),
        capabilities_count: 0,
        capabilities_verified: false,
        database_available: false,
        catalog_available: false,
        native_available: false,
        active_provider: "unavailable".to_string(),
        ulvo_available: false,
        ulvo_executable: None,
        error: Some(format!(
            "No compatible UTAVO backend ({REQUIRED_VERSION_RANGE}) found. Rejected candidates: {}",
            if rejected.is_empty() { "none".to_string() } else { rejected.join("; ") }
        )),
        recovery_guidance: Some(guidance),
    })
}

fn resolve_validated_utavo_invocation() -> Result<ResolvedBackend, BackendHealth> {
    let utavo_exe_name = if cfg!(target_os = "windows") { "utavo.exe" } else { "utavo" };
    let ulvo_exe_name = if cfg!(target_os = "windows") { "ulvo.exe" } else { "ulvo" };
    let mut candidates: Vec<(String, PathBuf, Vec<String>)> = Vec::new();

    // 1. Explicit UTAVO_BIN env override
    if let Ok(bin) = std::env::var("UTAVO_BIN") {
        let p = PathBuf::from(&bin);
        if p.is_file() {
            candidates.push(("env:UTAVO_BIN".to_string(), p, vec![]));
        }
    }

    // 2. Explicit UTAVO_PYTHON env override
    if let Ok(py) = std::env::var("UTAVO_PYTHON") {
        let p = PathBuf::from(&py);
        if p.is_file() {
            candidates.push((
                "env:UTAVO_PYTHON".to_string(),
                p,
                vec!["-m".to_string(), "utavo.cli.main".to_string()],
            ));
        }
    }

    // 3. Sibling installed `utavo` executable next to `utavo-desktop.exe`
    if let Ok(cur_exe) = std::env::current_exe() {
        if let Some(dir) = cur_exe.parent() {
            let sibling = dir.join(utavo_exe_name);
            if sibling.is_file() {
                candidates.push(("sibling:utavo".to_string(), sibling, vec![]));
            }
        }
    }

    // 4. Installed `utavo` executables on PATH
    for cand in find_on_path(utavo_exe_name) {
        candidates.push(("path:utavo".to_string(), cand, vec![]));
    }

    // 5. Optional ULVO-managed canonical runtime (`ulvo run <project_dir> -- python -m utavo.cli.main`)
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
            candidates.push(("ulvo:managed_runtime".to_string(), ulvo_exe, prefix));
        }
    }

    // 6. Verified `python -m utavo.cli.main` on PATH
    let py_cmd = if cfg!(target_os = "windows") { "python.exe" } else { "python3" };
    let py_prefix = vec!["-m".to_string(), "utavo.cli.main".to_string()];
    for py in find_on_path(py_cmd) {
        candidates.push(("path:python".to_string(), py, py_prefix.clone()));
    }

    resolve_from_candidates(candidates)
}

fn bound_utf8(bytes: &[u8]) -> (String, bool) {
    if bytes.len() <= MAX_OUTPUT_BYTES {
        (String::from_utf8_lossy(bytes).to_string(), false)
    } else {
        (String::from_utf8_lossy(&bytes[..MAX_OUTPUT_BYTES]).to_string(), true)
    }
}

fn probe_deep_backend_health(b: &ResolvedBackend, pinned: bool) -> BackendHealth {
    let mut cmd = Command::new(&b.exe);
    configure_no_console(&mut cmd);
    cmd.args(&b.prefix_args)
        .args(["agent", "capabilities"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let (caps_ok, caps_count, db_ok, cap_err) = match cmd.output() {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                let ops = val
                    .get("result")
                    .and_then(|r| r.get("operations"))
                    .and_then(|o| o.as_array());
                let ok_flag = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                if let Some(arr) = ops {
                    let has_core = arr.iter().any(|v| v.as_str() == Some("discover_capabilities"))
                        && arr.iter().any(|v| v.as_str() == Some("run_security_assessment"))
                        && arr.iter().any(|v| v.as_str() == Some("resolve_verification_plan"));
                    (
                        ok_flag && has_core,
                        arr.len(),
                        ok_flag,
                        if has_core {
                            None
                        } else {
                            Some("Backend missing required capabilities".to_string())
                        },
                    )
                } else {
                    (false, 0, false, Some("Backend capabilities response missing operations list".to_string()))
                }
            } else {
                (false, 0, false, Some("Backend capabilities did not return valid JSON".to_string()))
            }
        }
        Ok(out) => (
            false,
            0,
            false,
            Some(format!(
                "Backend capabilities failed (rc={}): {}",
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stderr).trim()
            )),
        ),
        Err(e) => (false, 0, false, Some(format!("Failed to invoke backend capabilities: {e}"))),
    };

    let mut cat_cmd = Command::new(&b.exe);
    configure_no_console(&mut cat_cmd);
    let catalog_ok = cat_cmd
        .args(&b.prefix_args)
        .args(["qualify", "catalog"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let ulvo_exe_name = if cfg!(target_os = "windows") { "ulvo.exe" } else { "ulvo" };
    let ulvo_exe = std::env::var("UTAVO_CANDIDATE_ULVO")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| find_on_path(ulvo_exe_name).into_iter().next());
    let ulvo_ok = ulvo_exe.is_some();

    let healthy = caps_ok && db_ok;
    let active_provider = if ulvo_ok { "auto (ulvo)" } else { "native" }.to_string();
    BackendHealth {
        healthy,
        resolution_source: b.source.clone(),
        executable: Some(b.exe.to_string_lossy().to_string()),
        executable_sha256: Some(b.executable_sha256.clone()),
        invocation_chain: b.invocation_chain(),
        prefix_args: b.prefix_args.clone(),
        version: Some(b.version.clone()),
        parsed_version: Some(b.parsed_version.clone()),
        version_compatible: true,
        required_version_range: REQUIRED_VERSION_RANGE.to_string(),
        pinned: healthy && pinned,
        rejected_candidates: b.rejected_candidates.clone(),
        capabilities_count: caps_count,
        capabilities_verified: caps_ok,
        database_available: db_ok,
        catalog_available: catalog_ok,
        native_available: healthy,
        active_provider,
        ulvo_available: ulvo_ok,
        ulvo_executable: ulvo_exe.map(|p| p.to_string_lossy().to_string()),
        error: if healthy { None } else { cap_err },
        recovery_guidance: if healthy {
            None
        } else {
            Some(format!(
                "Verify the UTAVO package installation (`utavo agent capabilities`) or set UTAVO_BIN to a compatible UTAVO ({REQUIRED_VERSION_RANGE}) executable."
            ))
        },
    }
}

#[tauri::command]
async fn check_utavo_backend_health(
    state: State<'_, UtavoShellState>,
) -> Result<BackendHealth, String> {
    let pinned_slot = state.pinned_backend.clone();
    tauri::async_runtime::spawn_blocking(move || match resolve_validated_utavo_invocation() {
        Ok(b) => {
            let health = probe_deep_backend_health(&b, true);
            if let Ok(mut guard) = pinned_slot.lock() {
                if health.healthy && health.version_compatible {
                    *guard = Some(b);
                } else {
                    *guard = None;
                }
            }
            health
        }
        Err(h) => {
            if let Ok(mut guard) = pinned_slot.lock() {
                *guard = None;
            }
            h
        }
    })
    .await
    .map_err(|e| format!("Join error: {e}"))
}

fn acquire_pinned_or_resolve_backend(
    pinned_slot: &Arc<Mutex<Option<ResolvedBackend>>>,
) -> Result<ResolvedBackend, String> {
    if let Ok(guard) = pinned_slot.lock() {
        if let Some(ref pinned) = *guard {
            pinned.verify_pinned_identity()?;
            return Ok(pinned.clone());
        }
    }
    let resolved = resolve_validated_utavo_invocation().map_err(|h| {
        format!(
            "{} {}",
            h.error.unwrap_or_else(|| "Compatible UTAVO backend unavailable.".to_string()),
            h.recovery_guidance.unwrap_or_default()
        )
    })?;
    if let Ok(mut guard) = pinned_slot.lock() {
        *guard = Some(resolved.clone());
    }
    Ok(resolved)
}

#[tauri::command]
async fn run_utavo_cli(
    state: State<'_, UtavoShellState>,
    args: Vec<String>,
) -> Result<GatewayResult, String> {
    if args.is_empty() {
        return Err("UTAVO CLI args cannot be empty.".to_string());
    }
    let registry = state.registry.clone();
    let pinned_slot = state.pinned_backend.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let start = Instant::now();
        let backend = acquire_pinned_or_resolve_backend(&pinned_slot)?;
        let mut full_args = backend.prefix_args;
        full_args.extend(args);
        let mut cmd = Command::new(&backend.exe);
        configure_no_console(&mut cmd);
        let mut child = cmd
            .args(&full_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to spawn UTAVO backend ({}): {e}", backend.exe.display()))?;
        let pid = child.id();
        let run_id = registry.register(pid);

        let stdout_handle = child
            .stdout
            .take()
            .map(|r| read_bounded_stream(r, MAX_OUTPUT_BYTES));
        let stderr_handle = child
            .stderr
            .take()
            .map(|r| read_bounded_stream(r, MAX_OUTPUT_BYTES));

        let status = child.wait().map_err(|e| {
            let _ = registry.mark_exited(run_id);
            format!("Wait error: {e}")
        })?;
        let (cancelled, process_status) = registry.mark_exited(run_id);

        let (out_bytes, t1, _) = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_else(|| (Vec::new(), false, 0));
        let (err_bytes, t2, _) = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_else(|| (Vec::new(), false, 0));

        let stdout = String::from_utf8_lossy(&out_bytes).to_string();
        let stderr = String::from_utf8_lossy(&err_bytes).to_string();
        let parsed_json = if !t1 {
            serde_json::from_str::<serde_json::Value>(&stdout).ok()
        } else {
            None
        };
        let code = status.code().unwrap_or(-1);
        Ok(GatewayResult {
            ok: code == 0 && !cancelled,
            exit_code: code,
            duration_ms: start.elapsed().as_millis() as u64,
            stdout,
            stderr,
            truncated: t1 || t2,
            cancelled,
            run_id,
            process_status,
            parsed_json,
        })
    })
    .await
    .map_err(|e| format!("Join error: {e}"))?
}

#[tauri::command]
fn cancel_utavo_task(
    state: State<'_, UtavoShellState>,
    run_id: Option<u64>,
) -> Result<StopTaskResult, String> {
    Ok(stop_runs_with_terminator(
        &state.registry,
        run_id,
        terminate_pid_tree_with_probe,
    ))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let shell_state = UtavoShellState::default();
    let exit_registry = shell_state.registry.clone();
    tauri::Builder::default()
        .manage(shell_state)
        .on_window_event(move |_window, event| {
            if let tauri::WindowEvent::Destroyed = event {
                let _ = stop_runs_with_terminator(&exit_registry, None, terminate_pid_tree_with_probe);
            }
        })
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
    use std::fs;

    fn mk_fake_cli(dir: &Path, name: &str, version_line: &str) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        #[cfg(target_os = "windows")]
        {
            let p = dir.join(format!("{name}.cmd"));
            fs::write(&p, format!("@echo off\r\necho {version_line}\r\n")).unwrap();
            p
        }
        #[cfg(not(target_os = "windows"))]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.join(name);
            fs::write(&p, format!("#!/bin/sh\necho \"{version_line}\"\n")).unwrap();
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
            p
        }
    }

    #[test]
    fn test_a_semver_compatibility_matrix() {
        assert_eq!(check_backend_version_compatibility("UTAVO version 1.1.3").unwrap(), (1, 1, 3));
        assert_eq!(check_backend_version_compatibility("UTAVO version 1.1.4").unwrap(), (1, 1, 4));
        assert_eq!(check_backend_version_compatibility("UTAVO version 1.1.5").unwrap(), (1, 1, 5));
        assert_eq!(check_backend_version_compatibility("UTAVO version 1.9.0-rc1").unwrap(), (1, 9, 0));
        assert!(check_backend_version_compatibility("UTAVO version 1.0.0").is_err());
        assert!(check_backend_version_compatibility("UTAVO version 1.1.0").is_err());
        assert!(check_backend_version_compatibility("UTAVO version 1.1.2").is_err());
        assert!(check_backend_version_compatibility("UTAVO version 2.0.0").is_err());
        assert!(check_backend_version_compatibility("not a version").is_err());
    }

    #[test]
    fn test_b_sha256_matches_nist_vector() {
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_c_compatible_candidate_records_sha256_and_invocation_chain() {
        let dir = std::env::temp_dir().join(format!("utavo_dt_c_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cli = mk_fake_cli(&dir, "utavo_ok", "UTAVO version 1.1.5");
        let res = probe_backend_candidate("test:compat", &cli, &[]);
        match res {
            CandidateProbeOutcome::Compatible(b) => {
                assert_eq!(b.parsed_version, "1.1.5");
                assert_eq!(b.executable_sha256.len(), 64);
                assert_eq!(b.invocation_chain().len(), 1);
            }
            _ => panic!("expected compatible backend"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_d_older_incompatible_backend_rejected_with_guidance() {
        let dir = std::env::temp_dir().join(format!("utavo_dt_d_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let old_cli = mk_fake_cli(&dir, "utavo_old", "UTAVO version 1.0.0");
        let err = resolve_from_candidates(vec![("path:utavo".into(), old_cli, vec![])]).unwrap_err();
        assert!(!err.healthy);
        assert!(!err.version_compatible);
        assert_eq!(err.rejected_candidates.len(), 1);
        assert!(err.rejected_candidates[0].contains("1.0.0"));
        assert!(err.recovery_guidance.unwrap().contains("Upgrade UTAVO"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_e_skips_older_path_candidate_and_selects_compatible() {
        let dir = std::env::temp_dir().join(format!("utavo_dt_e_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let old_cli = mk_fake_cli(&dir, "utavo_112", "UTAVO version 1.1.2");
        let new_cli = mk_fake_cli(&dir, "utavo_115", "UTAVO version 1.1.5");
        let ok = resolve_from_candidates(vec![
            ("path:utavo".into(), old_cli, vec![]),
            ("path:utavo".into(), new_cli, vec![]),
        ])
        .unwrap();
        assert_eq!(ok.parsed_version, "1.1.5");
        assert_eq!(ok.rejected_candidates.len(), 1);
        assert!(ok.rejected_candidates[0].contains("1.1.2"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_f_explicit_incompatible_override_rejected() {
        let dir = std::env::temp_dir().join(format!("utavo_dt_f_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bad_override = mk_fake_cli(&dir, "utavo_200", "UTAVO version 2.0.0");
        let err = resolve_from_candidates(vec![("env:UTAVO_BIN".into(), bad_override, vec![])]).unwrap_err();
        assert!(!err.version_compatible);
        assert!(err.rejected_candidates[0].contains("2.0.0"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_g_pinned_backend_detects_binary_swap_fail_closed() {
        let dir = std::env::temp_dir().join(format!("utavo_dt_g_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cli = mk_fake_cli(&dir, "utavo_pin", "UTAVO version 1.1.5");
        let backend = resolve_from_candidates(vec![("sibling:utavo".into(), cli.clone(), vec![])]).unwrap();
        let slot = Arc::new(Mutex::new(Some(backend.clone())));
        assert!(acquire_pinned_or_resolve_backend(&slot).is_ok());
        // Tamper with binary on disk after pinning
        fs::write(&cli, "@echo off\r\necho UTAVO version 1.0.0\r\n").unwrap();
        let err = acquire_pinned_or_resolve_backend(&slot).unwrap_err();
        assert!(err.contains("identity changed on disk"), "unexpected err: {err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_h_parse_utavo_version_output_accepts_valid_and_rejects_broken() {
        assert_eq!(
            parse_utavo_version_output("UTAVO version 1.1.5\n", "", 0),
            Some("UTAVO version 1.1.5".to_string())
        );
        assert_eq!(
            parse_utavo_version_output("", "ModuleNotFoundError: No module named 'utavo'", 1),
            None
        );
        assert_eq!(parse_utavo_version_output("Python 3.13.0", "", 0), None);
    }

    #[test]
    fn test_i_backend_health_serializes_identity_fields() {
        let dir = std::env::temp_dir().join(format!("utavo_dt_i_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let old_cli = mk_fake_cli(&dir, "utavo_old_i", "UTAVO version 1.0.0");
        let h = resolve_from_candidates(vec![("path:utavo".into(), old_cli, vec![])]).unwrap_err();
        let val = serde_json::to_value(&h).unwrap();
        assert_eq!(val["version_compatible"], false);
        assert_eq!(val["required_version_range"], REQUIRED_VERSION_RANGE);
        assert_eq!(val["pinned"], false);
        assert!(val["rejected_candidates"].as_array().unwrap().len() == 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_j_bound_utf8_enforces_limit() {
        let data = vec![b'x'; MAX_OUTPUT_BYTES + 10];
        let (s, trunc) = bound_utf8(&data);
        assert!(trunc);
        assert_eq!(s.len(), MAX_OUTPUT_BYTES);
    }

    #[test]
    fn test_u09_bounded_stream_caps_memory_and_drains() {
        let payload = vec![b'A'; 262_144];
        let cursor = std::io::Cursor::new(payload);
        let handle = read_bounded_stream(cursor, MAX_OUTPUT_BYTES);
        let (kept, truncated, total) = handle.join().unwrap();
        assert_eq!(kept.len(), MAX_OUTPUT_BYTES);
        assert!(truncated);
        assert_eq!(total, 262_144);
    }

    #[test]
    fn test_u09_multi_run_registry_tracks_independent_pids_without_overwrite() {
        let reg = RunRegistry::default();
        let r1 = reg.register(41001);
        let r2 = reg.register(41002);
        assert_ne!(r1, r2);
        assert_eq!(reg.active_count(), 2);

        let res1 = stop_runs_with_terminator(&reg, Some(r1), |_pid| (true, None));
        assert!(res1.stopped);
        assert_eq!(res1.status, "CLEANUP_CONFIRMED");
        assert_eq!(res1.confirmed_exited_pids, vec![41001]);
        assert_eq!(reg.active_count(), 1);

        let res2 = stop_runs_with_terminator(&reg, None, |_pid| (true, None));
        assert!(res2.stopped);
        assert_eq!(res2.confirmed_exited_pids, vec![41002]);
        assert_eq!(reg.active_count(), 0);
    }

    #[test]
    fn test_u09_stop_result_truthful_on_no_active_and_failed_kill() {
        let reg = RunRegistry::default();
        let idle = stop_runs_with_terminator(&reg, None, |_pid| (true, None));
        assert!(!idle.stopped);
        assert_eq!(idle.status, "NO_ACTIVE_RUN");

        let _r1 = reg.register(42001);
        let failed = stop_runs_with_terminator(&reg, None, |pid| {
            (false, Some(format!("access denied for PID {pid}")))
        });
        assert!(!failed.stopped);
        assert_eq!(failed.status, "CLEANUP_UNCONFIRMED");
        assert_eq!(failed.unconfirmed_pids, vec![42001]);
        assert_eq!(failed.errors.len(), 1);
        // Unconfirmed PID must remain tracked!
        assert_eq!(reg.active_count(), 1);
    }
}
