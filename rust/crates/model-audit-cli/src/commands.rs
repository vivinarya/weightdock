//! Subcommand implementations for `model-audit-cli`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use model_audit_core::{
    generate_keypair, list_models, run_audit, sign_attestation, verify_attestation, write_sarif,
    AuditOptions, AuditReport,
};
use serde_json::Value;

use crate::cli::{Cli, Commands, DeviceArg};
use crate::render::{
    clean_display_path, print_error, print_step_ok, render_models, render_progress_event,
    render_report, render_verification,
};

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
    }
    Ok(())
}

fn read_json_file(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))
}

/// Dispatches the parsed CLI command and returns the appropriate process exit code.
pub fn execute(cli: Cli) -> ExitCode {
    match cli.command {
        None | Some(Commands::Menu) => crate::menu::run_menu(),
        Some(Commands::Scan {
            model_path,
            base,
            policy,
            stage3,
            stage4,
            device,
            max_new_tokens,
            json_out,
            sarif_out,
            sign_key,
            attest_out,
        }) => cmd_scan(ScanArgs {
            model_path,
            base,
            policy,
            stage3,
            stage4,
            device,
            max_new_tokens,
            json_out,
            sarif_out,
            sign_key,
            attest_out,
        }),
        Some(Commands::Info { report_json }) => cmd_info(&report_json),
        Some(Commands::Models { dir }) => {
            let models = list_models(&dir);
            render_models(&dir, &models);
            ExitCode::SUCCESS
        }
        Some(Commands::Keygen {
            priv_path,
            pub_path,
        }) => cmd_keygen(&priv_path, &pub_path),
        Some(Commands::Verify {
            attestation_json,
            pub_path,
        }) => cmd_verify(&attestation_json, &pub_path),
        Some(Commands::Pull {
            repo_id,
            dir,
            name,
            scan,
        }) => cmd_pull(&repo_id, &dir, name.as_deref(), scan, None),
    }
}

fn find_python_bin() -> PathBuf {
    for candidate in [
        r".venv\Scripts\python.exe",
        r"..\.venv\Scripts\python.exe",
        ".venv/bin/python",
        "../.venv/bin/python",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from("python")
}

pub(crate) fn cmd_pull(
    repo_id: &str,
    dir: &Path,
    name: Option<&str>,
    run_scan_after: bool,
    default_policy: Option<&Path>,
) -> ExitCode {
    let trimmed = repo_id.trim();
    let valid_part = |s: &str| {
        !s.is_empty()
            && !s.contains("..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    let mut parts = trimmed.split('/');
    let (Some(owner), Some(repo_leaf), None) = (parts.next(), parts.next(), parts.next()) else {
        print_error("repo ID must be in the format owner/model-name");
        return ExitCode::from(2);
    };
    if !valid_part(owner) || !valid_part(repo_leaf) {
        print_error("repo ID contains invalid characters");
        return ExitCode::from(2);
    }

    let folder = name
        .map(str::trim)
        .filter(|s| !s.is_empty() && valid_part(s))
        .unwrap_or(repo_leaf);
    let dest = dir.join(folder);
    let dest_str = dest.display().to_string();
    let py = find_python_bin();

    println!();
    let t0 = Instant::now();
    let script = "import sys; from huggingface_hub import snapshot_download; print(snapshot_download(repo_id=sys.argv[1], local_dir=sys.argv[2], ignore_patterns=['onnx/*', '*.onnx']))";
    let output = match std::process::Command::new(&py)
        .args(["-c", script, trimmed, &dest_str])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            print_error(&format!("could not run Python ({}): {e}", py.display()));
            return ExitCode::FAILURE;
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let msg = if !stderr.is_empty() { stderr } else { stdout };
        print_error(&format!("pull failed: {msg}"));
        return ExitCode::FAILURE;
    }

    print_step_ok(&format!(
        "Downloaded {trimmed} → {} ({:.1}s)",
        clean_display_path(&dest_str),
        t0.elapsed().as_secs_f64()
    ));

    if run_scan_after {
        return cmd_scan(ScanArgs {
            model_path: dest,
            base: None,
            policy: default_policy.map(Path::to_path_buf),
            stage3: false,
            stage4: false,
            device: DeviceArg::Auto,
            max_new_tokens: 48,
            json_out: None,
            sarif_out: None,
            sign_key: None,
            attest_out: None,
        });
    }

    println!();
    ExitCode::SUCCESS
}

pub(crate) struct ScanArgs {
    pub(crate) model_path: PathBuf,
    pub(crate) base: Option<PathBuf>,
    pub(crate) policy: Option<PathBuf>,
    pub(crate) stage3: bool,
    pub(crate) stage4: bool,
    pub(crate) device: DeviceArg,
    pub(crate) max_new_tokens: u32,
    pub(crate) json_out: Option<PathBuf>,
    pub(crate) sarif_out: Option<PathBuf>,
    pub(crate) sign_key: Option<PathBuf>,
    pub(crate) attest_out: Option<PathBuf>,
}

pub(crate) fn cmd_scan(args: ScanArgs) -> ExitCode {
    // Explicit guard in addition to clap's `requires` constraint.
    if args.sign_key.is_some() != args.attest_out.is_some() {
        print_error("both --sign-key and --attest-out must be provided together");
        return ExitCode::from(2);
    }

    let total_stages = 1
        + usize::from(args.base.is_some())
        + usize::from(args.stage3)
        + usize::from(args.stage4);

    let opts = AuditOptions {
        model_path: args.model_path,
        base_path: args.base,
        policy_path: args.policy,
        run_stage3: args.stage3,
        run_stage4: args.stage4,
        device: args.device.as_str().to_owned(),
        max_new_tokens: args.max_new_tokens,
        profile: "local".to_owned(),
    };

    println!();
    let audit_start = Instant::now();
    let mut stage_starts: HashMap<u8, Instant> = HashMap::new();
    let mut completed_stages = 0usize;

    let report = match run_audit(&opts, |event| {
        if event.status == "started" {
            stage_starts.insert(event.stage, Instant::now());
        } else if event.status == "done" {
            completed_stages = completed_stages.saturating_add(1);
        }
        let elapsed = stage_starts
            .get(&event.stage)
            .map_or_else(|| audit_start.elapsed(), Instant::elapsed);
        render_progress_event(&event, elapsed, completed_stages, total_stages);
    }) {
        Ok(r) => r,
        Err(e) => {
            print_error(&format!("audit failed: {e}"));
            return ExitCode::FAILURE;
        }
    };

    if let Some(json_path) = &args.json_out {
        if let Err(e) = write_json_report(&report, json_path) {
            print_error(&e);
            return ExitCode::FAILURE;
        }
        print_step_ok(&format!(
            "Wrote JSON report → {}",
            clean_display_path(&json_path.display().to_string())
        ));
    }

    if let Some(sarif_path) = &args.sarif_out {
        if let Err(e) = ensure_parent_dir(sarif_path) {
            print_error(&e);
            return ExitCode::FAILURE;
        }
        if let Err(e) = write_sarif(&report, sarif_path) {
            print_error(&format!("failed to write SARIF report: {e}"));
            return ExitCode::FAILURE;
        }
        print_step_ok(&format!(
            "Wrote SARIF report → {}",
            clean_display_path(&sarif_path.display().to_string())
        ));
    }

    if let (Some(sign_key), Some(attest_out)) = (&args.sign_key, &args.attest_out) {
        if let Err(e) = write_attestation(&report, sign_key, attest_out) {
            print_error(&e);
            return ExitCode::FAILURE;
        }
        print_step_ok(&format!(
            "Wrote signed attestation → {}",
            clean_display_path(&attest_out.display().to_string())
        ));
    }

    render_report(&report);

    let passed = report.verdict.as_ref().is_some_and(|v| v.passed);
    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn write_json_report(report: &AuditReport, path: &Path) -> Result<(), String> {
    ensure_parent_dir(path)?;
    let text = serde_json::to_string_pretty(report)
        .map_err(|e| format!("failed to serialize report JSON: {e}"))?;
    fs::write(path, text).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn write_attestation(report: &AuditReport, sign_key: &Path, out_path: &Path) -> Result<(), String> {
    let attestation =
        sign_attestation(report, sign_key).map_err(|e| format!("failed to sign attestation: {e}"))?;
    ensure_parent_dir(out_path)?;
    let text = serde_json::to_string_pretty(&attestation)
        .map_err(|e| format!("failed to serialize attestation JSON: {e}"))?;
    fs::write(out_path, text).map_err(|e| format!("failed to write {}: {e}", out_path.display()))
}

pub(crate) fn cmd_info(report_path: &Path) -> ExitCode {
    let text = match read_json_file(report_path) {
        Ok(t) => t,
        Err(e) => {
            print_error(&e);
            return ExitCode::FAILURE;
        }
    };
    let report: AuditReport = match serde_json::from_str(&text) {
        Ok(r) => r,
        Err(e) => {
            print_error(&format!("invalid AuditReport JSON in {}: {e}", report_path.display()));
            return ExitCode::FAILURE;
        }
    };
    render_report(&report);
    ExitCode::SUCCESS
}

pub(crate) fn cmd_keygen(priv_path: &Path, pub_path: &Path) -> ExitCode {
    if let Err(e) = generate_keypair(priv_path, pub_path) {
        print_error(&format!("failed to generate Ed25519 keypair: {e}"));
        return ExitCode::FAILURE;
    }
    println!();
    print_step_ok(&format!(
        "Generated private key → {}",
        clean_display_path(&priv_path.display().to_string())
    ));
    print_step_ok(&format!(
        "Generated public key  → {}",
        clean_display_path(&pub_path.display().to_string())
    ));
    println!();
    ExitCode::SUCCESS
}

pub(crate) fn cmd_verify(attestation_path: &Path, pub_path: &Path) -> ExitCode {
    let text = match read_json_file(attestation_path) {
        Ok(t) => t,
        Err(e) => {
            print_error(&e);
            return ExitCode::FAILURE;
        }
    };
    let attestation: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            print_error(&format!(
                "invalid attestation JSON in {}: {e}",
                attestation_path.display()
            ));
            return ExitCode::FAILURE;
        }
    };
    let valid = match verify_attestation(&attestation, pub_path) {
        Ok(v) => v,
        Err(e) => {
            print_error(&format!("verification failed: {e}"));
            return ExitCode::FAILURE;
        }
    };

    render_verification(attestation_path, &attestation, valid);
    if valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
