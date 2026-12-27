#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use chrono::Utc;
use model_audit_core::{
    build_stage_digest, explain_finding, explain_violation, inspect_gguf_header,
    is_ignored_repo_path, list_models as core_list_models, load_policy, run_audit, sha256_file,
    to_sarif, write_sarif, AuditOptions, AuditReport, ExplainedFinding, ExplainedViolation,
    ModelInfo, PolicyConfig, ProgressEvent, SafetensorsReader, StageDigestItem,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter};
use walkdir::WalkDir;

const MAX_TEXT_PREVIEW_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReportSummary {
    name: String,
    path: String,
    model_name: String,
    model_path: String,
    base_path: Option<String>,
    timestamp: String,
    passed: bool,
    violations_count: usize,
    findings_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExplainedReport {
    digest: Vec<StageDigestItem>,
    violations: Vec<ExplainedViolation>,
    findings: BTreeMap<String, ExplainedFinding>,
    findings_by_index: Vec<ExplainedFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TerminalLineEvent {
    ts: String,
    stream: String,
    text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ScanCompleteEvent {
    ok: bool,
    report_name: Option<String>,
    report: Option<AuditReport>,
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ScanStarted {
    accepted: bool,
    model_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UserSettings {
    models_dir: String,
    reports_dir: String,
    policy_path: Option<String>,
    python_path: Option<String>,
    setup_completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EnvironmentStatus {
    rust_engine_ok: bool,
    python_path: Option<String>,
    python_ok: bool,
    python_version: Option<String>,
    hf_hub_ok: bool,
    hf_hub_version: Option<String>,
    torch_ok: bool,
    torch_version: Option<String>,
    transformers_ok: bool,
    transformers_version: Option<String>,
    cuda_available: bool,
}

fn find_repo_root_from(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join("demo_models").is_dir() || dir.join("policy.default.yaml").is_file() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

fn maybe_repo_root() -> Option<PathBuf> {
    if let Ok(env_root) = std::env::var("MODEL_AUDIT_ROOT") {
        let p = PathBuf::from(env_root);
        if p.is_dir() {
            return Some(p);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(found) = find_repo_root_from(&cwd) {
            return Some(found);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if let Some(found) = find_repo_root_from(parent) {
                return Some(found);
            }
        }
    }
    None
}

fn user_home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let trimmed = profile.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let trimmed = profile.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn weightdock_home() -> PathBuf {
    user_home_dir().join(".weightdock")
}

fn settings_file_path() -> PathBuf {
    weightdock_home().join("settings.json")
}

fn default_settings() -> UserSettings {
    let repo = maybe_repo_root();
    let models = repo
        .as_ref()
        .map(|r| r.join("demo_models"))
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| weightdock_home().join("models"));
    let reports = repo
        .as_ref()
        .map(|r| r.join("out").join("reports"))
        .unwrap_or_else(|| weightdock_home().join("reports"));
    let policy = repo
        .as_ref()
        .map(|r| r.join("policy.default.yaml"))
        .filter(|p| p.is_file())
        .map(|p| p.display().to_string());

    UserSettings {
        models_dir: models.display().to_string(),
        reports_dir: reports.display().to_string(),
        policy_path: policy,
        python_path: None,
        setup_completed: false,
    }
}

fn load_settings() -> UserSettings {
    let path = settings_file_path();
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(parsed) = serde_json::from_str::<UserSettings>(&raw) {
            return parsed;
        }
    }
    default_settings()
}

fn models_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("MODEL_AUDIT_MODELS_DIR") {
        let p = PathBuf::from(env_dir);
        let _ = fs::create_dir_all(&p);
        return p;
    }
    let settings = load_settings();
    let p = if settings.models_dir.trim().is_empty() {
        weightdock_home().join("models")
    } else {
        PathBuf::from(settings.models_dir.trim())
    };
    let _ = fs::create_dir_all(&p);
    p
}

fn ensure_within_models_dir(path: &Path) -> Result<PathBuf, String> {
    let canon_models_dir = fs::canonicalize(models_dir())
        .map_err(|e| format!("Failed to resolve models directory: {e}"))?;
    let canon_target =
        fs::canonicalize(path).map_err(|e| format!("Failed to resolve path: {e}"))?;
    if !canon_target.starts_with(&canon_models_dir) {
        return Err("Path is outside the allowed models directory".to_owned());
    }
    Ok(canon_target)
}

fn reports_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("MODEL_AUDIT_REPORTS_DIR") {
        let p = PathBuf::from(env_dir);
        let _ = fs::create_dir_all(&p);
        return p;
    }
    let settings = load_settings();
    let p = if settings.reports_dir.trim().is_empty() {
        weightdock_home().join("reports")
    } else {
        PathBuf::from(settings.reports_dir.trim())
    };
    let _ = fs::create_dir_all(&p);
    p
}

fn policy_path() -> Option<PathBuf> {
    let settings = load_settings();
    if let Some(ref p) = settings.policy_path {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn relative_posix(path: &Path, root: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn sanitize_slug(name: &str) -> String {
    let out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "model".to_owned()
    } else {
        out
    }
}

fn path_basename(p: &str) -> String {
    Path::new(p)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| p.to_owned())
}

fn emit_terminal(app: &AppHandle, stream: &str, text: impl Into<String>) {
    let _ = app.emit(
        "terminal-line",
        TerminalLineEvent {
            ts: Utc::now().format("%H:%M:%S").to_string(),
            stream: stream.to_owned(),
            text: text.into(),
        },
    );
}

#[tauri::command]
fn list_models() -> Vec<ModelInfo> {
    core_list_models(&models_dir())
}

#[tauri::command]
fn list_model_files(model_path: String) -> Result<Vec<String>, String> {
    let raw_root = PathBuf::from(&model_path);
    if !raw_root.exists() {
        return Err(format!("Model path does not exist: {model_path}"));
    }
    let root = ensure_within_models_dir(&raw_root)?;
    if root.is_file() {
        return Ok(vec![path_basename(&model_path)]);
    }
    let mut files = Vec::new();
    for entry in WalkDir::new(&root).max_depth(3).into_iter().filter_map(Result::ok) {
        if entry.file_type().is_file() && !is_ignored_repo_path(entry.path(), &root) {
            files.push(relative_posix(entry.path(), &root));
        }
    }
    files.sort();
    Ok(files)
}

#[tauri::command]
fn read_model_file(path: String) -> Result<String, String> {
    let raw_target = PathBuf::from(&path);
    if !raw_target.is_file() {
        return Err(format!("File not found: {path}"));
    }
    let target = ensure_within_models_dir(&raw_target)?;
    let ext = target
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    let meta = fs::metadata(&target).map_err(|e| format!("Failed to stat file: {e}"))?;
    let file_size = meta.len();

    if ext == "safetensors" {
        let reader =
            SafetensorsReader::open(&target).map_err(|e| format!("Invalid safetensors header: {e}"))?;
        let keys: Vec<&str> = reader.keys().collect();
        let tensor_count = keys.len();
        let mut preview = serde_json::Map::new();
        for key in keys.iter().take(64) {
            if let Some(info) = reader.tensor_info(key) {
                preview.insert(
                    (*key).to_owned(),
                    json!({
                        "dtype": info.dtype.as_str(),
                        "shape": info.shape,
                        "data_offsets": info.data_offsets,
                    }),
                );
            }
        }
        let doc = json!({
            "format": "safetensors",
            "file": target.display().to_string(),
            "size_bytes": file_size,
            "tensor_count": tensor_count,
            "metadata": reader.metadata(),
            "tensors_preview_count": preview.len(),
            "tensors_truncated": tensor_count > preview.len(),
            "tensors": Value::Object(preview),
        });
        return serde_json::to_string_pretty(&doc).map_err(|e| e.to_string());
    }

    if ext == "gguf" {
        let hdr = inspect_gguf_header(&target).map_err(|e| format!("Invalid GGUF header: {e}"))?;
        let doc = json!({
            "format": "gguf",
            "file": target.display().to_string(),
            "size_bytes": file_size,
            "magic": hdr.magic,
            "version": hdr.version,
            "tensor_count": hdr.tensor_count,
            "kv_count": hdr.kv_count,
        });
        return serde_json::to_string_pretty(&doc).map_err(|e| e.to_string());
    }

    if matches!(ext.as_str(), "bin" | "pt" | "pth" | "ckpt" | "pkl" | "pickle" | "onnx") {
        let digest = sha256_file(&target).unwrap_or_else(|_| "unavailable".to_owned());
        let doc = json!({
            "format": ext,
            "file": target.display().to_string(),
            "size_bytes": file_size,
            "sha256": digest,
            "note": "Binary checkpoint preview omitted. Use Stage 1 static scan to inspect pickle opcodes safely.",
        });
        return serde_json::to_string_pretty(&doc).map_err(|e| e.to_string());
    }

    let mut file = File::open(&target).map_err(|e| format!("Failed to open file: {e}"))?;
    let mut buf = vec![0u8; MAX_TEXT_PREVIEW_BYTES];
    let n = file.read(&mut buf).map_err(|e| format!("Failed to read file: {e}"))?;
    buf.truncate(n);

    let mut text = String::from_utf8_lossy(&buf).into_owned();
    let truncated = file_size > (n as u64);

    if ext == "json" && !truncated {
        if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
            if let Ok(pretty) = serde_json::to_string_pretty(&parsed) {
                text = pretty;
            }
        }
    }

    if truncated {
        text.push_str(&format!(
            "\n\n... [Preview capped at 64 KB; total file size is {file_size} bytes]"
        ));
    }
    Ok(text)
}

#[tauri::command]
fn get_policy() -> Result<PolicyConfig, String> {
    load_policy(policy_path().as_deref()).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_reports() -> Result<Vec<ReportSummary>, String> {
    let dir = reports_dir();
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let rd = fs::read_dir(&dir).map_err(|e| format!("Failed to list reports: {e}"))?;
    let mut summaries = Vec::new();

    for entry in rd.filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_file()
            || !path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(report) = serde_json::from_str::<AuditReport>(&raw) else {
            continue;
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (passed, violations_count) = match &report.verdict {
            Some(v) => (v.passed, v.violations.len()),
            None => (true, 0),
        };
        summaries.push(ReportSummary {
            name,
            path: path.display().to_string(),
            model_name: path_basename(&report.model_path),
            model_path: report.model_path,
            base_path: report.base_path,
            timestamp: report.timestamp,
            passed,
            violations_count,
            findings_count: report.findings.len(),
        });
    }

    summaries.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.name.cmp(&a.name)));
    Ok(summaries)
}

#[tauri::command]
fn get_report(name: String) -> Result<AuditReport, String> {
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err("Invalid report filename".to_owned());
    }
    let path = reports_dir().join(&name);
    if !path.is_file() {
        return Err(format!("Report not found: {name}"));
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("Failed to read report: {e}"))?;
    serde_json::from_str::<AuditReport>(&raw).map_err(|e| format!("Invalid report JSON: {e}"))
}

#[tauri::command]
fn explain_report(report: AuditReport) -> ExplainedReport {
    let digest = build_stage_digest(&report);
    let violations = report
        .verdict
        .as_ref()
        .map(|v| {
            v.violations
                .iter()
                .map(|raw| explain_violation(raw, Some(&report)))
                .collect()
        })
        .unwrap_or_default();
    let mut findings = BTreeMap::new();
    let mut findings_by_index = Vec::with_capacity(report.findings.len());
    for f in &report.findings {
        let explained = explain_finding(f);
        findings
            .entry(f.rule_id.clone())
            .or_insert_with(|| explained.clone());
        findings_by_index.push(explained);
    }
    ExplainedReport {
        digest,
        violations,
        findings,
        findings_by_index,
    }
}

#[tauri::command]
fn start_scan(
    app: AppHandle,
    model_path: String,
    base_path: Option<String>,
    run_stage3: bool,
    run_stage4: bool,
    device: Option<String>,
    max_new_tokens: Option<u32>,
) -> Result<ScanStarted, String> {
    let model = PathBuf::from(&model_path);
    if !model.exists() {
        return Err(format!("Model path does not exist: {model_path}"));
    }
    let base = base_path
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    if let Some(ref b) = base {
        if !b.exists() {
            return Err(format!("Base model path does not exist: {}", b.display()));
        }
    }

    let model_name = path_basename(&model_path);
    let dev = device
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "auto".to_owned());
    let max_tokens = max_new_tokens.unwrap_or(48);
    let pol_path = policy_path();
    let out_dir = reports_dir();
    let app_handle = app.clone();
    let model_name_bg = model_name.clone();

    thread::spawn(move || {
        let mut cmd_parts = vec![
            "model-audit-cli scan".to_owned(),
            format!("--model \"{}\"", model.display()),
        ];
        if let Some(ref b) = base {
            cmd_parts.push(format!("--base \"{}\"", b.display()));
        }
        if run_stage3 {
            cmd_parts.push("--stage3".to_owned());
        }
        if run_stage4 {
            cmd_parts.push("--stage4".to_owned());
        }
        if run_stage3 || run_stage4 {
            cmd_parts.push(format!("--device {dev}"));
            cmd_parts.push(format!("--max-new-tokens {max_tokens}"));
        }
        emit_terminal(&app_handle, "cmd", cmd_parts.join(" "));
        let policy_label = pol_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "built-in default policy".to_owned());
        emit_terminal(
            &app_handle,
            "info",
            format!("Target: {model_name_bg} | Policy: {policy_label}"),
        );

        let opts = AuditOptions {
            model_path: model,
            base_path: base,
            policy_path: pol_path,
            run_stage3,
            run_stage4,
            device: dev,
            max_new_tokens: max_tokens,
            profile: "local".to_owned(),
        };

        let result = run_audit(&opts, |ev: ProgressEvent| {
            let stream = match ev.status.as_str() {
                "failed" => "error",
                "done" => "ok",
                _ => "stage",
            };
            emit_terminal(
                &app_handle,
                stream,
                format!("[Stage {}] {} — {}", ev.stage, ev.status, ev.message),
            );
            let _ = app_handle.emit("scan-progress", &ev);
        });

        match result {
            Ok(report) => {
                let ts_slug = Utc::now().format("%Y%m%d-%H%M%S");
                let safe_name = sanitize_slug(&model_name_bg);
                let json_name = format!("{ts_slug}_{safe_name}.json");
                let sarif_name = format!("{ts_slug}_{safe_name}.sarif");

                if let Err(e) = fs::create_dir_all(&out_dir) {
                    emit_terminal(
                        &app_handle,
                        "warn",
                        format!("Could not create reports directory: {e}"),
                    );
                }

                let json_path = out_dir.join(&json_name);
                let sarif_path = out_dir.join(&sarif_name);
                let saved_name = match serde_json::to_string_pretty(&report) {
                    Ok(pretty) => match fs::write(&json_path, pretty) {
                        Ok(()) => {
                            emit_terminal(
                                &app_handle,
                                "ok",
                                format!("Saved JSON report: out/reports/{json_name}"),
                            );
                            Some(json_name)
                        }
                        Err(e) => {
                            emit_terminal(
                                &app_handle,
                                "warn",
                                format!("Failed saving JSON report: {e}"),
                            );
                            None
                        }
                    },
                    Err(e) => {
                        emit_terminal(
                            &app_handle,
                            "warn",
                            format!("Failed serializing JSON report: {e}"),
                        );
                        None
                    }
                };

                match write_sarif(&report, &sarif_path) {
                    Ok(()) => emit_terminal(
                        &app_handle,
                        "ok",
                        format!("Saved SARIF report: out/reports/{sarif_name}"),
                    ),
                    Err(e) => emit_terminal(
                        &app_handle,
                        "warn",
                        format!("Failed saving SARIF report: {e}"),
                    ),
                }

                let verdict_text = match &report.verdict {
                    Some(v) if v.passed => "PASS — zero policy violations".to_owned(),
                    Some(v) => format!("FAIL — {} policy violation(s)", v.violations.len()),
                    None => "DONE — report generated".to_owned(),
                };
                emit_terminal(
                    &app_handle,
                    if report.verdict.as_ref().is_some_and(|v| v.passed) {
                        "ok"
                    } else {
                        "error"
                    },
                    format!("Verdict: {verdict_text}"),
                );

                let _ = app_handle.emit(
                    "scan-complete",
                    ScanCompleteEvent {
                        ok: true,
                        report_name: saved_name,
                        report: Some(report),
                        error: None,
                    },
                );
            }
            Err(err) => {
                let msg = err.to_string();
                emit_terminal(&app_handle, "error", format!("Scan failed: {msg}"));
                let _ = app_handle.emit(
                    "scan-progress",
                    ProgressEvent::now(0, "failed", msg.clone()),
                );
                let _ = app_handle.emit(
                    "scan-complete",
                    ScanCompleteEvent {
                        ok: false,
                        report_name: None,
                        report: None,
                        error: Some(msg),
                    },
                );
            }
        }
    });

    Ok(ScanStarted {
        accepted: true,
        model_name,
    })
}

#[derive(Debug, Clone, Serialize)]
struct PullCompleteEvent {
    repo_id: String,
    path: Option<String>,
    ok: bool,
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct RunCompleteEvent {
    model_path: String,
    ok: bool,
    response: Option<String>,
    error: Option<String>,
}

fn apply_no_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}

/// Reads bytes from a pipe, splitting on `\r` or `\n` so `tqdm` progress bars
/// stream cleanly as individual lines to the terminal pane.
fn spawn_line_streamer<R: Read + Send + 'static>(
    reader: R,
    app: AppHandle,
    stream_name: &'static str,
    collected: Arc<Mutex<Vec<String>>>,
    emit_lines: bool,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buf_reader = BufReader::new(reader);
        let mut chunk = [0u8; 4096];
        let mut pending = Vec::<u8>::new();

        let flush_line = |line_bytes: &[u8]| {
            let line = String::from_utf8_lossy(line_bytes).trim().to_owned();
            if line.is_empty() {
                return;
            }
            if emit_lines {
                emit_terminal(&app, stream_name, line.clone());
            }
            if let Ok(mut guard) = collected.lock() {
                if guard.len() >= 200 {
                    guard.remove(0);
                }
                guard.push(line);
            }
        };

        loop {
            match buf_reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    for &b in &chunk[..n] {
                        if b == b'\r' || b == b'\n' {
                            if !pending.is_empty() {
                                flush_line(&pending);
                                pending.clear();
                            }
                        } else {
                            pending.push(b);
                        }
                    }
                }
                Err(_) => break,
            }
        }
        if !pending.is_empty() {
            flush_line(&pending);
        }
    })
}

fn find_python_bin() -> PathBuf {
    let settings = load_settings();
    if let Some(ref custom) = settings.python_path {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Some(root) = maybe_repo_root() {
        for rel in [r".venv\Scripts\python.exe", ".venv/bin/python"] {
            let p = root.join(rel);
            if p.is_file() {
                return p;
            }
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        let names: &[&str] = if cfg!(windows) {
            &["python.exe", "python3.exe", "python"]
        } else {
            &["python3", "python"]
        };
        for dir in std::env::split_paths(&path_var) {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    PathBuf::from(if cfg!(windows) { "python" } else { "python3" })
}

#[tauri::command]
fn get_settings() -> UserSettings {
    load_settings()
}

#[tauri::command]
fn save_settings(settings: UserSettings) -> Result<UserSettings, String> {
    let models_trimmed = settings.models_dir.trim();
    let reports_trimmed = settings.reports_dir.trim();
    let models = if models_trimmed.is_empty() {
        weightdock_home().join("models")
    } else {
        PathBuf::from(models_trimmed)
    };
    let reports = if reports_trimmed.is_empty() {
        weightdock_home().join("reports")
    } else {
        PathBuf::from(reports_trimmed)
    };
    fs::create_dir_all(&models)
        .map_err(|e| format!("Could not create models directory ({}): {e}", models.display()))?;
    fs::create_dir_all(&reports)
        .map_err(|e| format!("Could not create reports directory ({}): {e}", reports.display()))?;

    let policy_clean = settings
        .policy_path
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if let Some(ref p) = policy_clean {
        if !Path::new(p).is_file() {
            return Err(format!("Policy file not found: {p}"));
        }
    }
    let python_clean = settings
        .python_path
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let saved = UserSettings {
        models_dir: models.display().to_string(),
        reports_dir: reports.display().to_string(),
        policy_path: policy_clean,
        python_path: python_clean,
        setup_completed: settings.setup_completed,
    };

    let cfg_dir = weightdock_home();
    fs::create_dir_all(&cfg_dir)
        .map_err(|e| format!("Could not create settings directory: {e}"))?;
    let json_text = serde_json::to_string_pretty(&saved)
        .map_err(|e| format!("Failed to serialize settings: {e}"))?;
    fs::write(settings_file_path(), json_text)
        .map_err(|e| format!("Failed to write settings file: {e}"))?;
    Ok(saved)
}

#[tauri::command]
fn check_environment() -> EnvironmentStatus {
    let py = find_python_bin();
    let py_display = py.display().to_string();
    let probe = r#"
import json, platform
out = {
    "python_version": platform.python_version(),
    "hf_hub_ok": False, "hf_hub_version": None,
    "torch_ok": False, "torch_version": None,
    "transformers_ok": False, "transformers_version": None,
    "cuda_available": False,
}
try:
    import huggingface_hub
    out["hf_hub_ok"] = True
    out["hf_hub_version"] = getattr(huggingface_hub, "__version__", None)
except Exception:
    pass
try:
    import torch
    out["torch_ok"] = True
    out["torch_version"] = getattr(torch, "__version__", None)
    out["cuda_available"] = bool(torch.cuda.is_available())
except Exception:
    pass
try:
    import transformers
    out["transformers_ok"] = True
    out["transformers_version"] = getattr(transformers, "__version__", None)
except Exception:
    pass
print(json.dumps(out))
"#;
    let mut cmd = Command::new(&py);
    cmd.args(["-c", probe]);
    apply_no_window(&mut cmd);

    match cmd.output() {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Ok(val) = serde_json::from_str::<Value>(stdout.trim()) {
                return EnvironmentStatus {
                    rust_engine_ok: true,
                    python_path: Some(py_display),
                    python_ok: true,
                    python_version: val
                        .get("python_version")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    hf_hub_ok: val.get("hf_hub_ok").and_then(|v| v.as_bool()).unwrap_or(false),
                    hf_hub_version: val
                        .get("hf_hub_version")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    torch_ok: val.get("torch_ok").and_then(|v| v.as_bool()).unwrap_or(false),
                    torch_version: val
                        .get("torch_version")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    transformers_ok: val
                        .get("transformers_ok")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    transformers_version: val
                        .get("transformers_version")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    cuda_available: val
                        .get("cuda_available")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                };
            }
            EnvironmentStatus {
                rust_engine_ok: true,
                python_path: Some(py_display),
                python_ok: false,
                python_version: None,
                hf_hub_ok: false,
                hf_hub_version: None,
                torch_ok: false,
                torch_version: None,
                transformers_ok: false,
                transformers_version: None,
                cuda_available: false,
            }
        }
        _ => EnvironmentStatus {
            rust_engine_ok: true,
            python_path: Some(py_display),
            python_ok: false,
            python_version: None,
            hf_hub_ok: false,
            hf_hub_version: None,
            torch_ok: false,
            torch_version: None,
            transformers_ok: false,
            transformers_version: None,
            cuda_available: false,
        },
    }
}

#[tauri::command]
fn get_report_sarif(name: String) -> Result<String, String> {
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err("Invalid report filename".to_owned());
    }
    let dir = reports_dir();
    let sarif_name = if let Some(stem) = name.strip_suffix(".json") {
        format!("{stem}.sarif")
    } else if name.ends_with(".sarif") {
        name.clone()
    } else {
        format!("{name}.sarif")
    };
    let sarif_path = dir.join(&sarif_name);
    if sarif_path.is_file() {
        return fs::read_to_string(&sarif_path)
            .map_err(|e| format!("Failed to read SARIF report: {e}"));
    }

    let json_path = dir.join(&name);
    if !json_path.is_file() {
        return Err(format!("Report not found: {name}"));
    }
    let raw = fs::read_to_string(&json_path).map_err(|e| format!("Failed to read report: {e}"))?;
    let report: AuditReport =
        serde_json::from_str(&raw).map_err(|e| format!("Invalid report JSON: {e}"))?;
    let sarif = to_sarif(&report);
    serde_json::to_string_pretty(&sarif).map_err(|e| format!("Failed to serialize SARIF: {e}"))
}

#[tauri::command]
fn pull_model(
    app: AppHandle,
    repo_id: String,
    dest_name: Option<String>,
) -> Result<String, String> {
    let trimmed = repo_id.trim();
    if trimmed.is_empty() || !trimmed.contains('/') {
        return Err("Enter a valid Hugging Face repo ID like owner/model-name".to_owned());
    }
    let valid_chars = |s: &str| {
        !s.is_empty()
            && !s.contains("..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    let mut parts = trimmed.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err("Repo ID must be in the format owner/model-name".to_owned());
    };
    if !valid_chars(owner) || !valid_chars(name) {
        return Err("Repo ID contains invalid characters".to_owned());
    }

    let folder_name = dest_name
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && valid_chars(s))
        .unwrap_or_else(|| name.to_owned());
    let dest_dir = models_dir().join(&folder_name);
    let dest_str = dest_dir.display().to_string();
    let repo_owned = trimmed.to_owned();
    let app_handle = app.clone();

    thread::spawn(move || {
        emit_terminal(
            &app_handle,
            "cmd",
            format!("huggingface snapshot_download {repo_owned} -> {dest_str}"),
        );
        emit_terminal(
            &app_handle,
            "stage",
            format!("Downloading {repo_owned} into local models folder..."),
        );

        let py = find_python_bin();
        let script = "import sys; from huggingface_hub import snapshot_download; print(snapshot_download(repo_id=sys.argv[1], local_dir=sys.argv[2], ignore_patterns=['onnx/*', '*.onnx']))";
        let mut cmd = Command::new(&py);
        cmd.args(["-c", script, &repo_owned, &dest_str])
            .env("PYTHONUNBUFFERED", "1")
            .env("HF_HUB_DISABLE_XET", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        apply_no_window(&mut cmd);

        match cmd.spawn() {
            Ok(mut child) => {
                let stdout_lines = Arc::new(Mutex::new(Vec::new()));
                let stderr_lines = Arc::new(Mutex::new(Vec::new()));

                let out_handle = child.stdout.take().map(|out| {
                    spawn_line_streamer(out, app_handle.clone(), "stage", stdout_lines.clone(), true)
                });
                let err_handle = child.stderr.take().map(|err| {
                    spawn_line_streamer(err, app_handle.clone(), "stage", stderr_lines.clone(), true)
                });

                let status = child.wait();
                if let Some(h) = out_handle {
                    let _ = h.join();
                }
                if let Some(h) = err_handle {
                    let _ = h.join();
                }

                match status {
                    Ok(st) if st.success() => {
                        emit_terminal(
                            &app_handle,
                            "ok",
                            format!("Downloaded {repo_owned} to {dest_str}"),
                        );
                        let _ = app_handle.emit(
                            "pull-complete",
                            PullCompleteEvent {
                                repo_id: repo_owned,
                                path: Some(dest_str),
                                ok: true,
                                error: None,
                            },
                        );
                    }
                    Ok(st) => {
                        let err_text = stderr_lines
                            .lock()
                            .ok()
                            .map(|v| v.join("\n"))
                            .unwrap_or_default();
                        let out_text = stdout_lines
                            .lock()
                            .ok()
                            .map(|v| v.join("\n"))
                            .unwrap_or_default();
                        let combined = if !err_text.trim().is_empty() {
                            err_text.trim().to_owned()
                        } else if !out_text.trim().is_empty() {
                            out_text.trim().to_owned()
                        } else {
                            format!("Download exited with status {st}")
                        };
                        emit_terminal(&app_handle, "error", format!("Pull failed: {combined}"));
                        let _ = app_handle.emit(
                            "pull-complete",
                            PullCompleteEvent {
                                repo_id: repo_owned,
                                path: None,
                                ok: false,
                                error: Some(combined),
                            },
                        );
                    }
                    Err(e) => {
                        let msg = format!("Failed waiting for download process: {e}");
                        emit_terminal(&app_handle, "error", msg.clone());
                        let _ = app_handle.emit(
                            "pull-complete",
                            PullCompleteEvent {
                                repo_id: repo_owned,
                                path: None,
                                ok: false,
                                error: Some(msg),
                            },
                        );
                    }
                }
            }
            Err(e) => {
                let msg = format!("Could not run Python ({}): {e}", py.display());
                emit_terminal(&app_handle, "error", msg.clone());
                let _ = app_handle.emit(
                    "pull-complete",
                    PullCompleteEvent {
                        repo_id: repo_owned,
                        path: None,
                        ok: false,
                        error: Some(msg),
                    },
                );
            }
        }
    });

    Ok(dest_dir.display().to_string())
}

const RUN_MODEL_MARKER: &str = "__WEIGHTDOCK_RESPONSE_JSON__:";

#[tauri::command]
fn run_model_prompt(
    app: AppHandle,
    model_path: String,
    prompt: String,
    max_new_tokens: Option<u32>,
    device: Option<String>,
) -> Result<String, String> {
    let raw_model = PathBuf::from(&model_path);
    if !raw_model.exists() {
        return Err(format!("Model path does not exist: {model_path}"));
    }
    let canon_model = ensure_within_models_dir(&raw_model)?;
    let trimmed_prompt = prompt.trim().to_owned();
    if trimmed_prompt.is_empty() {
        return Err("Enter a prompt before running the model".to_owned());
    }

    let model_str = canon_model.display().to_string();
    let model_name = path_basename(&model_str);
    let max_tokens = max_new_tokens.unwrap_or(128).clamp(1, 1024);
    let dev = device
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "auto".to_owned());
    let app_handle = app.clone();
    let model_path_ev = model_path.clone();

    thread::spawn(move || {
        emit_terminal(
            &app_handle,
            "cmd",
            format!("run-model \"{model_name}\" --device {dev} --max-new-tokens {max_tokens}"),
        );
        emit_terminal(
            &app_handle,
            "stage",
            format!("Loading {model_name} with transformers..."),
        );

        let py = find_python_bin();
        let script = r#"
import json, sys, warnings
warnings.filterwarnings("ignore")
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

model_path = sys.argv[1]
prompt = sys.argv[2]
max_new_tokens = int(sys.argv[3])
req_device = sys.argv[4].lower()

if req_device == "cuda" and torch.cuda.is_available():
    device = "cuda"
elif req_device == "auto" and torch.cuda.is_available():
    device = "cuda"
else:
    device = "cpu"

print(f"Using device: {device}", file=sys.stderr, flush=True)
tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True)
if tokenizer.pad_token_id is None and tokenizer.eos_token_id is not None:
    tokenizer.pad_token = tokenizer.eos_token

dtype = torch.float16 if device == "cuda" else torch.float32
model = AutoModelForCausalLM.from_pretrained(
    model_path,
    local_files_only=True,
    torch_dtype=dtype,
).to(device)
model.eval()

if getattr(tokenizer, "chat_template", None):
    try:
        text = tokenizer.apply_chat_template(
            [{"role": "user", "content": prompt}],
            tokenize=False,
            add_generation_prompt=True,
        )
    except Exception:
        text = prompt
else:
    text = prompt

inputs = tokenizer(text, return_tensors="pt").to(device)
input_len = inputs["input_ids"].shape[1]
print(f"Generating up to {max_new_tokens} tokens...", file=sys.stderr, flush=True)
with torch.no_grad():
    out = model.generate(
        **inputs,
        max_new_tokens=max_new_tokens,
        do_sample=False,
        pad_token_id=tokenizer.pad_token_id,
    )
gen_ids = out[0][input_len:]
reply = tokenizer.decode(gen_ids, skip_special_tokens=True).strip()
print("__WEIGHTDOCK_RESPONSE_JSON__:" + json.dumps({"response": reply}), flush=True)
"#;

        let mut cmd = Command::new(&py);
        cmd.args([
            "-c",
            script,
            &model_str,
            &trimmed_prompt,
            &max_tokens.to_string(),
            &dev,
        ])
        .env("PYTHONUNBUFFERED", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        apply_no_window(&mut cmd);

        match cmd.spawn() {
            Ok(mut child) => {
                let stdout_lines = Arc::new(Mutex::new(Vec::new()));
                let stderr_lines = Arc::new(Mutex::new(Vec::new()));

                let out_handle = child.stdout.take().map(|out| {
                    spawn_line_streamer(out, app_handle.clone(), "info", stdout_lines.clone(), false)
                });
                let err_handle = child.stderr.take().map(|err| {
                    spawn_line_streamer(err, app_handle.clone(), "stage", stderr_lines.clone(), true)
                });

                let status = child.wait();
                if let Some(h) = out_handle {
                    let _ = h.join();
                }
                if let Some(h) = err_handle {
                    let _ = h.join();
                }

                match status {
                    Ok(st) if st.success() => {
                        let out_all = stdout_lines
                            .lock()
                            .ok()
                            .map(|v| v.clone())
                            .unwrap_or_default();
                        let reply = out_all
                            .iter()
                            .rev()
                            .find_map(|line| line.strip_prefix(RUN_MODEL_MARKER))
                            .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                            .and_then(|val| val.get("response").and_then(|v| v.as_str()).map(str::to_owned))
                            .unwrap_or_else(|| out_all.join("\n"));

                        emit_terminal(
                            &app_handle,
                            "ok",
                            format!("Generated response from {model_name}"),
                        );
                        let _ = app_handle.emit(
                            "run-complete",
                            RunCompleteEvent {
                                model_path: model_path_ev,
                                ok: true,
                                response: Some(reply),
                                error: None,
                            },
                        );
                    }
                    Ok(st) => {
                        let err_text = stderr_lines
                            .lock()
                            .ok()
                            .map(|v| v.join("\n"))
                            .unwrap_or_default();
                        let short_err = if err_text.trim().is_empty() {
                            format!("Inference exited with status {st}")
                        } else {
                            err_text.trim().to_owned()
                        };
                        emit_terminal(
                            &app_handle,
                            "error",
                            format!("Run model failed: {short_err}"),
                        );
                        let _ = app_handle.emit(
                            "run-complete",
                            RunCompleteEvent {
                                model_path: model_path_ev,
                                ok: false,
                                response: None,
                                error: Some(short_err),
                            },
                        );
                    }
                    Err(e) => {
                        let msg = format!("Failed waiting for inference process: {e}");
                        emit_terminal(&app_handle, "error", msg.clone());
                        let _ = app_handle.emit(
                            "run-complete",
                            RunCompleteEvent {
                                model_path: model_path_ev,
                                ok: false,
                                response: None,
                                error: Some(msg),
                            },
                        );
                    }
                }
            }
            Err(e) => {
                let msg = format!("Could not run Python ({}): {e}", py.display());
                emit_terminal(&app_handle, "error", msg.clone());
                let _ = app_handle.emit(
                    "run-complete",
                    RunCompleteEvent {
                        model_path: model_path_ev,
                        ok: false,
                        response: None,
                        error: Some(msg),
                    },
                );
            }
        }
    });

    Ok("started".to_owned())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            list_models,
            list_model_files,
            read_model_file,
            get_policy,
            list_reports,
            get_report,
            get_report_sarif,
            explain_report,
            start_scan,
            pull_model,
            run_model_prompt,
            get_settings,
            save_settings,
            check_environment
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
