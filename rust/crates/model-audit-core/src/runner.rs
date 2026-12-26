//! End-to-end audit runner and local model directory discovery.

use std::fs;
use std::path::{Path, PathBuf};

use crate::bridge::{run_python_bridge, BridgeOptions};
use crate::error::AuditError;
use crate::models::{AuditReport, ModelInfo, ProgressEvent};
use crate::policy::{evaluate_policy, load_policy};
use crate::safetensors_io::is_ignored_repo_path;
use crate::stage1::run_stage1;
use crate::stage2::run_stage2;
use walkdir::WalkDir;

/// Options controlling a single [`run_audit`] execution.
#[derive(Debug, Clone)]
pub struct AuditOptions {
    /// Candidate model directory or single file.
    pub model_path: PathBuf,
    /// Optional pinned base model directory for template and weight diffing.
    pub base_path: Option<PathBuf>,
    /// Optional path to a YAML or JSON policy file (defaults to `DEFAULT_POLICY`).
    pub policy_path: Option<PathBuf>,
    /// Run Stage 3 mechanistic activation probes via the Python bridge.
    pub run_stage3: bool,
    /// Run Stage 4 behavioral red-teaming via the Python bridge.
    pub run_stage4: bool,
    /// Device for Stage 3/4 execution (`"auto"`, `"cpu"`, or `"cuda"`).
    pub device: String,
    /// Maximum tokens generated per prompt in Stage 4.
    pub max_new_tokens: u32,
    /// Report profile (`"local"` or `"ci"`).
    pub profile: String,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            model_path: PathBuf::new(),
            base_path: None,
            policy_path: None,
            run_stage3: false,
            run_stage4: false,
            device: "auto".to_owned(),
            max_new_tokens: 48,
            profile: "local".to_owned(),
        }
    }
}

fn dir_size_mb(path: &Path) -> f64 {
    let mut total: u64 = 0;
    for entry in WalkDir::new(path).into_iter().filter_map(Result::ok) {
        if entry.file_type().is_file() && !is_ignored_repo_path(entry.path(), path) {
            if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    let mb = (total as f64) / (1024.0 * 1024.0);
    (mb * 100.0).round() / 100.0
}

fn resolve_display_path(path: &Path) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string()
}

/// Discovers candidate local model directories inside `models_dir`.
///
/// Matches the Python server heuristic: a subdirectory containing `config.json` or any
/// top-level `.safetensors` file.
#[must_use]
pub fn list_models(models_dir: &Path) -> Vec<ModelInfo> {
    if !models_dir.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(models_dir) else {
        return Vec::new();
    };

    let mut items = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let has_config = path.join("config.json").is_file();
        let has_safetensors = fs::read_dir(&path).ok().is_some_and(|rd| {
            rd.filter_map(Result::ok).any(|e| {
                let p = e.path();
                p.is_file()
                    && !is_ignored_repo_path(&p, &path)
                    && p.extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("safetensors"))
            })
        });
        if !has_config && !has_safetensors {
            continue;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        items.push(ModelInfo {
            name,
            path: resolve_display_path(&path),
            size_mb: dir_size_mb(&path),
            has_tokenizer_config: path.join("tokenizer_config.json").is_file(),
        });
    }
    items.sort_by(|a, b| a.name.cmp(&b.name));
    items
}

/// Runs Stages 1–4 according to `opts`, emitting lifecycle updates via `progress_cb`.
///
/// # Errors
///
/// Returns [`AuditError`] if the candidate/base path does not exist, policy loading fails,
/// static or forensic scanning encounters an unrecoverable error, or the Python bridge fails.
pub fn run_audit<F>(opts: &AuditOptions, mut progress_cb: F) -> Result<AuditReport, AuditError>
where
    F: FnMut(ProgressEvent),
{
    if !opts.model_path.exists() {
        return Err(AuditError::InvalidPath(format!(
            "model path does not exist: {}",
            opts.model_path.display()
        )));
    }
    if let Some(base) = &opts.base_path {
        if !base.exists() {
            return Err(AuditError::InvalidPath(format!(
                "base path does not exist: {}",
                base.display()
            )));
        }
    }

    let policy = load_policy(opts.policy_path.as_deref())?;

    progress_cb(ProgressEvent::now(
        1,
        "started",
        "Scanning static artifacts, code, and chat template",
    ));
    let (s1, f1) = run_stage1(&opts.model_path, opts.base_path.as_deref())?;
    let files_scanned = s1.files_scanned;
    let mut report = AuditReport::new(
        resolve_display_path(&opts.model_path),
        opts.base_path.as_deref().map(resolve_display_path),
        opts.profile.clone(),
        s1,
    );
    report.findings.extend(f1);
    progress_cb(ProgressEvent::now(
        1,
        "done",
        format!("Scanned {files_scanned} files"),
    ));

    if let Some(base) = &opts.base_path {
        progress_cb(ProgressEvent::now(
            2,
            "started",
            "Streaming safetensors weight forensics against base",
        ));
        let (s2, f2) = run_stage2(&opts.model_path, base, Some(&policy))?;
        let tensors_compared = s2.tensors_compared;
        report.stage2 = Some(s2);
        report.findings.extend(f2);
        progress_cb(ProgressEvent::now(
            2,
            "done",
            format!("Compared {tensors_compared} tensors"),
        ));
    }

    report.verdict = Some(evaluate_policy(&report, &policy));

    if opts.run_stage3 || opts.run_stage4 {
        let stage = if opts.run_stage3 { 3 } else { 4 };
        progress_cb(ProgressEvent::now(
            stage,
            "started",
            format!(
                "Running Python Stage {} audit on {}",
                if opts.run_stage3 && opts.run_stage4 {
                    "3/4"
                } else if opts.run_stage3 {
                    "3"
                } else {
                    "4"
                },
                opts.device
            ),
        ));
        let bridge_opts = BridgeOptions {
            model_path: opts.model_path.clone(),
            base_path: opts.base_path.clone(),
            run_stage3: opts.run_stage3,
            run_stage4: opts.run_stage4,
            device: opts.device.clone(),
            max_new_tokens: opts.max_new_tokens,
            policy_path: opts.policy_path.clone(),
            executable: None,
        };
        run_python_bridge(&mut report, &bridge_opts, &policy)?;
        if opts.run_stage3 {
            let layers = report.stage3.as_ref().map_or(0, |s| s.layers_probed);
            progress_cb(ProgressEvent::now(3, "done", format!("Probed {layers} layers")));
        }
        if opts.run_stage4 {
            progress_cb(ProgressEvent::now(
                4,
                "done",
                "Finished behavioral red-team checks",
            ));
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safetensors_io::tests::{temp_dir, write_safetensors_f32};

    #[test]
    fn lists_models_and_runs_stage1_stage2_audit() {
        let root = temp_dir("runner_test");
        let base_dir = root.join("base");
        let cand_dir = root.join("cand");
        fs::create_dir_all(&base_dir).expect("mkdir base");
        fs::create_dir_all(&cand_dir).expect("mkdir cand");
        fs::write(base_dir.join("config.json"), "{}").expect("cfg");
        fs::write(cand_dir.join("config.json"), "{}").expect("cfg");
        fs::write(cand_dir.join("tokenizer_config.json"), r#"{"chat_template": "hi"}"#).expect("tok");
        fs::write(base_dir.join("tokenizer_config.json"), r#"{"chat_template": "hi"}"#).expect("tok");

        let w = vec![0.1f32; 16];
        write_safetensors_f32(&base_dir.join("model.safetensors"), &[("w", &[4, 4], &w)]);
        write_safetensors_f32(&cand_dir.join("model.safetensors"), &[("w", &[4, 4], &w)]);

        let models = list_models(&root);
        assert_eq!(models.len(), 2);
        assert!(models.iter().any(|m| m.name == "cand" && m.has_tokenizer_config));

        let mut events = Vec::new();
        let report = run_audit(
            &AuditOptions {
                model_path: cand_dir.clone(),
                base_path: Some(base_dir.clone()),
                ..AuditOptions::default()
            },
            |ev| events.push(ev),
        )
        .expect("run_audit");

        assert!(report.verdict.as_ref().expect("verdict").passed);
        assert_eq!(report.stage2.as_ref().expect("stage2").tensors_compared, 1);
        assert_eq!(events.len(), 4);

        let _ = fs::remove_dir_all(&root);
    }
}
