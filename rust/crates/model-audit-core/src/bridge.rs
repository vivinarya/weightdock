//! Subprocess bridge to the Python `model-audit` CLI for GPU/transformers Stages 3 and 4.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::AuditError;
use crate::models::AuditReport;
use crate::policy::{evaluate_policy, PolicyConfig};

/// Options passed to the Python `model-audit scan` bridge subprocess.
#[derive(Debug, Clone)]
pub struct BridgeOptions {
    /// Candidate model directory.
    pub model_path: PathBuf,
    /// Optional pinned base model directory.
    pub base_path: Option<PathBuf>,
    /// Run Stage 3 mechanistic activation probes.
    pub run_stage3: bool,
    /// Run Stage 4 behavioral red-teaming.
    pub run_stage4: bool,
    /// Device selection (`"auto"`, `"cpu"`, or `"cuda"`).
    pub device: String,
    /// Maximum generated tokens per prompt in Stage 4.
    pub max_new_tokens: u32,
    /// Optional path to policy YAML/JSON.
    pub policy_path: Option<PathBuf>,
    /// Optional explicit override path to the `model-audit` executable.
    pub executable: Option<PathBuf>,
}

/// Locates the `model-audit` CLI binary in `.venv` folders near `search_roots` or on `PATH`.
#[must_use]
pub fn find_model_audit_bin(search_roots: &[&Path]) -> Option<PathBuf> {
    let rel_candidates: &[&str] = if cfg!(windows) {
        &[r".venv\Scripts\model-audit.exe", r".venv\Scripts\model-audit"]
    } else {
        &[".venv/bin/model-audit"]
    };

    for root in search_roots {
        for ancestor in root.ancestors().take(5) {
            for rel in rel_candidates {
                let candidate = ancestor.join(rel);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    let path_var = std::env::var_os("PATH")?;
    let bin_names: &[&str] = if cfg!(windows) {
        &["model-audit.exe", "model-audit.cmd", "model-audit"]
    } else {
        &["model-audit"]
    };
    for dir in std::env::split_paths(&path_var) {
        for name in bin_names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Executes the Python `model-audit` CLI for Stage 3/4, merges results into `report`,
/// and re-evaluates policy.
///
/// # Errors
///
/// Returns [`AuditError::Bridge`] if the executable cannot be found, spawned, or fails to
/// produce a valid JSON report; or [`AuditError::Io`]/[`AuditError::Json`] on parse errors.
pub fn run_python_bridge(
    report: &mut AuditReport,
    opts: &BridgeOptions,
    policy: &PolicyConfig,
) -> Result<(), AuditError> {
    if !opts.run_stage3 && !opts.run_stage4 {
        return Ok(());
    }

    let bin = if let Some(explicit) = &opts.executable {
        explicit.clone()
    } else {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        find_model_audit_bin(&[opts.model_path.as_path(), cwd.as_path()]).ok_or_else(|| {
            AuditError::Bridge(
                "could not locate model-audit executable in .venv or PATH for Stage 3/4".to_owned(),
            )
        })?
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_json = std::env::temp_dir().join(format!(
        "model_audit_bridge_{}_{nanos}.json",
        std::process::id()
    ));

    let mut cmd = Command::new(&bin);
    cmd.arg("scan").arg(&opts.model_path);
    if let Some(base) = &opts.base_path {
        cmd.arg("--base").arg(base);
    }
    if let Some(policy_path) = &opts.policy_path {
        cmd.arg("--policy").arg(policy_path);
    }
    if opts.run_stage3 {
        cmd.arg("--run-stage3");
    }
    if opts.run_stage4 {
        cmd.arg("--run-stage4");
    }
    cmd.arg("--device")
        .arg(&opts.device)
        .arg("--max-new-tokens")
        .arg(opts.max_new_tokens.to_string())
        .arg("--json-out")
        .arg(&tmp_json);

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }

    let output = cmd.output().map_err(|e| {
        AuditError::Bridge(format!("failed to spawn {}: {e}", bin.display()))
    })?;

    if !tmp_json.exists() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(AuditError::Bridge(format!(
            "python bridge exited with status {:?} without writing JSON report.\nstderr: {}\nstdout: {}",
            output.status.code(),
            stderr.trim(),
            stdout.trim()
        )));
    }

    let raw_text = fs::read_to_string(&tmp_json).map_err(|e| AuditError::io(&tmp_json, e));
    let _ = fs::remove_file(&tmp_json);
    let raw_text = raw_text?;
    let py_report: AuditReport = serde_json::from_str(&raw_text)?;

    // Merge Stage 3/4 summaries and replace any existing Stage 3/4 findings.
    if opts.run_stage3 {
        report.stage3 = py_report.stage3;
        report.findings.retain(|f| f.stage != 3);
        report
            .findings
            .extend(py_report.findings.iter().filter(|f| f.stage == 3).cloned());
    }
    if opts.run_stage4 {
        report.stage4 = py_report.stage4;
        report.findings.retain(|f| f.stage != 4);
        report
            .findings
            .extend(py_report.findings.iter().filter(|f| f.stage == 4).cloned());
    }

    report.verdict = Some(evaluate_policy(report, policy));
    Ok(())
}
