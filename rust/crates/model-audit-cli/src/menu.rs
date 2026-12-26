//! Interactive guided menu for `model-audit-cli`, matching the Daytona CLI aesthetic.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use colored::Colorize;
use model_audit_core::{list_models, load_policy, DEFAULT_POLICY_YAML};

use crate::cli::DeviceArg;
use crate::commands::{cmd_info, cmd_keygen, cmd_pull, cmd_scan, cmd_verify, ScanArgs};
use crate::render::{
    clean_display_path, print_box_bottom, print_box_kv, print_box_top, print_error,
    print_pill_header, print_step_ok, render_models,
};

fn detect_default_models_dir() -> PathBuf {
    for candidate in ["demo_models", r"..\demo_models"] {
        let p = PathBuf::from(candidate);
        if p.is_dir() {
            return p;
        }
    }
    PathBuf::from("demo_models")
}

fn detect_default_policy_path() -> Option<PathBuf> {
    for candidate in ["policy.default.yaml", r"..\policy.default.yaml"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn discover_reports() -> Vec<PathBuf> {
    let mut found = Vec::new();
    for dir in ["out/reports", r"..\out\reports", "out", r"..\out"] {
        let p = Path::new(dir);
        if !p.is_dir() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(p) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && path.extension().and_then(|e| e.to_str()) == Some("json")
                    && !found.iter().any(|existing: &PathBuf| {
                        existing.file_name() == path.file_name()
                            && existing.parent() == path.parent()
                    })
                {
                    found.push(path);
                }
            }
        }
    }
    found.sort_by(|a, b| {
        let ta = a.metadata().and_then(|m| m.modified()).ok();
        let tb = b.metadata().and_then(|m| m.modified()).ok();
        tb.cmp(&ta)
    });
    found
}

fn prompt_line(label: &str, default: Option<&str>) -> Option<String> {
    match default {
        Some(d) => print!("  {} {} ", label.bold(), format!("[{d}]").dimmed()),
        None => print!("  {} ", label.bold()),
    }
    print!("{} ", "›".cyan());
    let _ = io::stdout().flush();

    let mut line = String::new();
    let stdin = io::stdin();
    if stdin.lock().read_line(&mut line).ok()? == 0 {
        return None;
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Some(default.unwrap_or("").to_owned())
    } else {
        Some(trimmed.to_owned())
    }
}

fn prompt_yes_no(label: &str, default_yes: bool) -> Option<bool> {
    let hint = if default_yes { "Y/n" } else { "y/N" };
    let default = if default_yes { "y" } else { "n" };
    let ans = prompt_line(&format!("{label} ({hint})"), Some(default))?;
    Some(matches!(ans.to_ascii_lowercase().as_str(), "y" | "yes"))
}

fn print_menu_header(models_dir: &Path, models_count: usize, policy: Option<&Path>) {
    let dir_plain = clean_display_path(&models_dir.display().to_string());
    let dir_summary = format!("{dir_plain}  ({models_count} found)");
    let policy_plain = policy
        .map(|p| clean_display_path(&p.display().to_string()))
        .unwrap_or_else(|| "built-in default".to_owned());

    println!();
    print_box_top("weightdock");
    print_box_kv("Mode", "Interactive CLI", "Interactive CLI".bright_green().bold());
    print_box_kv("Models dir", &dir_summary, dir_summary.normal());
    print_box_kv("Policy", &policy_plain, policy_plain.cyan());
    print_box_bottom();

    print_pill_header("Menu");
    let items = [
        ("1", "Scan a model", "Run Stages 1–4 and check policy rules"),
        ("2", "View a saved report", "Open a report JSON with plain-English notes"),
        ("3", "List local models", "Show checkpoints inside a models folder"),
        ("4", "Generate signing keys", "Create an Ed25519 keypair for attestations"),
        ("5", "Verify an attestation", "Check a signed report against a public key"),
        ("6", "Show CLI commands", "Print copy-paste commands for every option"),
        ("7", "Set models directory", "Change the default folder for scanning models"),
        ("8", "Set / edit policy", "Choose or edit the active policy YAML file"),
        ("9", "Pull from Hugging Face", "Download a model checkpoint and optionally scan"),
        ("0", "Exit", "Quit the interactive menu"),
    ];
    for (num, title, desc) in items {
        println!(
            "  {}  {:<23}  {}",
            format!("{num}.").cyan().bold(),
            title.bold(),
            desc.dimmed()
        );
    }
    println!();
}

fn build_cli_preview(args: &ScanArgs) -> String {
    let mut parts = vec![
        "model-audit-cli scan".to_owned(),
        quote_if_spaces(&args.model_path.display().to_string()),
    ];
    if let Some(b) = &args.base {
        parts.push(format!("--base {}", quote_if_spaces(&b.display().to_string())));
    }
    if let Some(p) = &args.policy {
        parts.push(format!("--policy {}", quote_if_spaces(&p.display().to_string())));
    }
    if args.stage3 {
        parts.push("--stage3".to_owned());
    }
    if args.stage4 {
        parts.push("--stage4".to_owned());
    }
    if args.stage3 || args.stage4 {
        if args.device != DeviceArg::Auto {
            parts.push(format!("--device {}", args.device.as_str()));
        }
        if args.stage4 && args.max_new_tokens != 48 {
            parts.push(format!("--max-new-tokens {}", args.max_new_tokens));
        }
    }
    if let Some(j) = &args.json_out {
        parts.push(format!("--json-out {}", quote_if_spaces(&j.display().to_string())));
    }
    if let Some(s) = &args.sarif_out {
        parts.push(format!("--sarif-out {}", quote_if_spaces(&s.display().to_string())));
    }
    if let (Some(k), Some(a)) = (&args.sign_key, &args.attest_out) {
        parts.push(format!("--sign-key {}", quote_if_spaces(&k.display().to_string())));
        parts.push(format!("--attest-out {}", quote_if_spaces(&a.display().to_string())));
    }
    parts.join(" ")
}

fn quote_if_spaces(s: &str) -> String {
    if s.contains(' ') {
        format!("\"{s}\"")
    } else {
        s.to_owned()
    }
}

fn guide_scan(models_dir: &Path, default_policy: Option<&Path>) {
    print_pill_header("Scan wizard");
    let models = list_models(models_dir);

    let model_path = if !models.is_empty() {
        println!(
            "  {}",
            "Pick a candidate model by number, or enter a custom path:"
                .dimmed()
        );
        for (idx, m) in models.iter().enumerate() {
            println!(
                "    {}  {:<28}  {}",
                format!("{}.", idx + 1).cyan().bold(),
                m.name.bold(),
                format!("{:.1} MB", m.size_mb).dimmed()
            );
        }
        println!();
        let default_choice = models
            .iter()
            .position(|m| m.name.to_ascii_lowercase().contains("instruct"))
            .map(|i| (i + 1).to_string())
            .unwrap_or_else(|| "1".to_owned());
        let Some(input) = prompt_line("Candidate model", Some(&default_choice)) else {
            return;
        };
        if let Ok(num) = input.parse::<usize>() {
            if (1..=models.len()).contains(&num) {
                PathBuf::from(&models[num - 1].path)
            } else {
                print_error("invalid model selection");
                return;
            }
        } else {
            PathBuf::from(input)
        }
    } else {
        let Some(input) = prompt_line("Candidate model path", None) else {
            return;
        };
        if input.is_empty() {
            print_error("model path is required");
            return;
        }
        PathBuf::from(input)
    };

    let base = if !models.is_empty() {
        println!();
        println!(
            "  {}",
            "Optional pinned base model (enables Stage 2 weight diffing):"
                .dimmed()
        );
        println!("    {}  {}", "0.".cyan().bold(), "None (Stage 1 only)".dimmed());
        for (idx, m) in models.iter().enumerate() {
            println!("    {}  {}", format!("{}.", idx + 1).cyan().bold(), m.name);
        }
        println!();
        let default_base = models
            .iter()
            .position(|m| {
                let p = PathBuf::from(&m.path);
                p != model_path && !m.name.to_ascii_lowercase().contains("instruct")
            })
            .map(|i| (i + 1).to_string())
            .unwrap_or_else(|| "0".to_owned());
        let Some(input) = prompt_line("Base model", Some(&default_base)) else {
            return;
        };
        if input == "0" || input.eq_ignore_ascii_case("none") {
            None
        } else if let Ok(num) = input.parse::<usize>() {
            if (1..=models.len()).contains(&num) {
                Some(PathBuf::from(&models[num - 1].path))
            } else {
                print_error("invalid base model selection");
                return;
            }
        } else {
            Some(PathBuf::from(input))
        }
    } else {
        let Some(input) = prompt_line("Base model path (blank to skip)", Some("")) else {
            return;
        };
        if input.is_empty() {
            None
        } else {
            Some(PathBuf::from(input))
        }
    };

    let policy_default_str = default_policy.map(|p| p.display().to_string());
    let Some(policy_ans) = prompt_line(
        "Policy file (blank for built-in default)",
        policy_default_str.as_deref(),
    ) else {
        return;
    };
    let policy = if policy_ans.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(policy_ans))
    };

    println!();
    println!(
        "  {}",
        "Stages 1 & 2 run natively in Rust (~2s). Stages 3 & 4 bridge to Python/PyTorch (~1m)."
            .dimmed()
    );
    let Some(stage3) = prompt_yes_no("Run Stage 3 mechanistic probes?", false) else {
        return;
    };
    let Some(stage4) = prompt_yes_no("Run Stage 4 behavioral red-teaming?", false) else {
        return;
    };

    let device = if stage3 || stage4 {
        let Some(d) = prompt_line("Device (auto / cpu / cuda)", Some("auto")) else {
            return;
        };
        match d.to_ascii_lowercase().as_str() {
            "cpu" => DeviceArg::Cpu,
            "cuda" => DeviceArg::Cuda,
            _ => DeviceArg::Auto,
        }
    } else {
        DeviceArg::Auto
    };

    let max_new_tokens = if stage4 {
        let Some(tok_str) = prompt_line("Max new tokens per prompt", Some("48")) else {
            return;
        };
        tok_str.parse::<u32>().unwrap_or(48)
    } else {
        48
    };

    let Some(save_out) = prompt_yes_no("Save JSON and SARIF reports?", false) else {
        return;
    };
    let (json_out, sarif_out) = if save_out {
        let Some(j) = prompt_line("JSON output path", Some("out/report.json")) else {
            return;
        };
        let Some(s) = prompt_line("SARIF output path", Some("out/report.sarif")) else {
            return;
        };
        (
            if j.is_empty() { None } else { Some(PathBuf::from(j)) },
            if s.is_empty() { None } else { Some(PathBuf::from(s)) },
        )
    } else {
        (None, None)
    };

    let Some(sign) = prompt_yes_no("Sign attestation with an Ed25519 key?", false) else {
        return;
    };
    let (sign_key, attest_out) = if sign {
        let Some(k) = prompt_line("Private key PEM path", Some("out/keys/audit.key")) else {
            return;
        };
        let Some(a) = prompt_line("Attestation output path", Some("out/attestation.json")) else {
            return;
        };
        (Some(PathBuf::from(k)), Some(PathBuf::from(a)))
    } else {
        (None, None)
    };

    let args = ScanArgs {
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
    };

    println!();
    println!("  {} {}", "Equivalent command".dimmed(), build_cli_preview(&args).cyan());
    let _ = cmd_scan(args);
}

fn guide_info() {
    print_pill_header("View saved report");
    let reports = discover_reports();
    let path = if !reports.is_empty() {
        println!(
            "  {}",
            "Pick a saved report by number, or enter a custom path:".dimmed()
        );
        for (idx, p) in reports.iter().take(12).enumerate() {
            println!(
                "    {}  {}",
                format!("{}.", idx + 1).cyan().bold(),
                clean_display_path(&p.display().to_string())
            );
        }
        println!();
        let Some(ans) = prompt_line("Report JSON", Some("1")) else {
            return;
        };
        if let Ok(num) = ans.parse::<usize>() {
            if (1..=reports.len().min(12)).contains(&num) {
                reports[num - 1].clone()
            } else {
                print_error("invalid report selection");
                return;
            }
        } else {
            PathBuf::from(ans)
        }
    } else {
        let Some(ans) = prompt_line("Report JSON path", None) else {
            return;
        };
        if ans.is_empty() {
            print_error("report path is required");
            return;
        }
        PathBuf::from(ans)
    };

    let _ = cmd_info(&path);
}

fn guide_models(default_dir: &Path) {
    let default_str = default_dir.display().to_string();
    let Some(dir) = prompt_line("Models directory", Some(&default_str)) else {
        return;
    };
    let path = PathBuf::from(dir);
    let models = list_models(&path);
    render_models(&path, &models);
}

fn guide_keygen() {
    print_pill_header("Generate Ed25519 keys");
    let Some(priv_p) = prompt_line("Private key output path", Some("out/keys/audit.key")) else {
        return;
    };
    let Some(pub_p) = prompt_line("Public key output path", Some("out/keys/audit.pub")) else {
        return;
    };
    let _ = cmd_keygen(Path::new(&priv_p), Path::new(&pub_p));
}

fn guide_verify() {
    print_pill_header("Verify attestation");
    let Some(att_p) = prompt_line("Attestation JSON path", Some("out/attestation.json")) else {
        return;
    };
    let Some(pub_p) = prompt_line("Public key PEM path", Some("out/keys/audit.pub")) else {
        return;
    };
    let _ = cmd_verify(Path::new(&att_p), Path::new(&pub_p));
}

fn show_cli_reference() {
    print_pill_header("CLI commands");
    let rows = [
        ("menu", "model-audit-cli (or model-audit-cli menu)"),
        ("scan (fast)", "model-audit-cli scan <model> --base <base> --policy policy.default.yaml"),
        ("scan (full)", "model-audit-cli scan <model> --base <base> --stage3 --stage4 --device auto"),
        ("export", "... --json-out out/report.json --sarif-out out/report.sarif"),
        ("sign", "... --sign-key out/keys/audit.key --attest-out out/attestation.json"),
        ("info", "model-audit-cli info out/report.json"),
        ("models", "model-audit-cli models --dir demo_models"),
        ("keygen", "model-audit-cli keygen --priv out/keys/audit.key --pub out/keys/audit.pub"),
        ("verify", "weightdock verify out/attestation.json --pub out/keys/audit.pub"),
        ("pull", "weightdock pull HuggingFaceTB/SmolLM2-135M-Instruct --dir demo_models --scan"),
    ];
    for (label, cmd) in rows {
        println!("  {:<14} {}", label.dimmed(), cmd.cyan());
    }
    println!();
}

fn guide_set_models_dir(models_dir: &mut PathBuf) {
    print_pill_header("Set models directory");
    let current = models_dir.display().to_string();
    let Some(input) = prompt_line("Models directory path", Some(&current)) else {
        return;
    };
    if input.trim().is_empty() {
        return;
    }
    let next = PathBuf::from(input.trim());
    if !next.is_dir() {
        print_error(&format!(
            "directory does not exist: {}",
            clean_display_path(&next.display().to_string())
        ));
        return;
    }
    let count = list_models(&next).len();
    *models_dir = next;
    print_step_ok(&format!(
        "Models directory set to {} ({count} found)",
        clean_display_path(&models_dir.display().to_string())
    ));
}

fn guide_edit_policy(default_policy: &mut Option<PathBuf>) {
    print_pill_header("Set / edit policy");
    let current_label = default_policy
        .as_ref()
        .map(|p| clean_display_path(&p.display().to_string()))
        .unwrap_or_else(|| "built-in default".to_owned());
    println!("  {} {}", "Active policy".dimmed(), current_label.cyan());
    println!();
    println!("    {}  {}", "1.".cyan().bold(), "Use a different policy file path");
    println!("    {}  {}", "2.".cyan().bold(), "Reset to built-in default policy");
    println!("    {}  {}", "3.".cyan().bold(), "Edit rules and save to a policy YAML file");
    println!();

    let Some(choice) = prompt_line("Action", Some("3")) else {
        return;
    };
    match choice.as_str() {
        "1" => {
            let def = default_policy
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "policy.default.yaml".to_owned());
            let Some(path_str) = prompt_line("Policy file path", Some(&def)) else {
                return;
            };
            let p = PathBuf::from(path_str.trim());
            match load_policy(Some(&p)) {
                Ok(_) => {
                    *default_policy = Some(p.clone());
                    print_step_ok(&format!(
                        "Active policy set to {}",
                        clean_display_path(&p.display().to_string())
                    ));
                }
                Err(e) => print_error(&format!("could not load policy: {e}")),
            }
        }
        "2" => {
            *default_policy = detect_default_policy_path();
            print_step_ok("Reset to default policy");
        }
        "3" => {
            let source_text = default_policy
                .as_ref()
                .and_then(|p| fs::read_to_string(p).ok())
                .unwrap_or_else(|| DEFAULT_POLICY_YAML.to_owned());
            let mut lines: Vec<String> = source_text.lines().map(str::to_owned).collect();
            let editable: Vec<(usize, String, String)> = lines
                .iter()
                .enumerate()
                .filter_map(|(idx, line)| {
                    let trimmed = line.trim();
                    if trimmed.is_empty()
                        || trimmed.starts_with('#')
                        || trimmed == "fail_on:"
                        || trimmed.starts_with("policy_version:")
                    {
                        return None;
                    }
                    let (k, v) = trimmed.split_once(':')?;
                    Some((idx, k.trim().to_owned(), v.trim().to_owned()))
                })
                .collect();

            if editable.is_empty() {
                print_error("no editable rules found in policy");
                return;
            }

            println!();
            for (n, (_, k, v)) in editable.iter().enumerate() {
                println!(
                    "    {}  {:<40} {}",
                    format!("{:>2}.", n + 1).cyan().bold(),
                    k,
                    v.bright_green()
                );
            }
            println!();
            println!(
                "  {}",
                "Enter rule number to edit (blank to finish and save):".dimmed()
            );

            let mut changed = false;
            loop {
                let Some(sel) = prompt_line("Rule #", Some("")) else {
                    return;
                };
                if sel.trim().is_empty() {
                    break;
                }
                let Ok(num) = sel.trim().parse::<usize>() else {
                    print_error("enter a valid rule number");
                    continue;
                };
                if num == 0 || num > editable.len() {
                    print_error("rule number out of range");
                    continue;
                }
                let (line_idx, key, current_val) = &editable[num - 1];
                let Some(new_val) = prompt_line(key, Some(current_val)) else {
                    return;
                };
                let indent: String = lines[*line_idx]
                    .chars()
                    .take_while(|c| c.is_whitespace())
                    .collect();
                lines[*line_idx] = format!("{indent}{key}: {}", new_val.trim());
                changed = true;
                print_step_ok(&format!("Updated {key} → {}", new_val.trim()));
            }

            if !changed {
                return;
            }

            let default_save = default_policy
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "policy.custom.yaml".to_owned());
            let Some(save_str) = prompt_line("Save policy to", Some(&default_save)) else {
                return;
            };
            let save_path = PathBuf::from(save_str.trim());
            if let Some(parent) = save_path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            let content = format!("{}\n", lines.join("\n"));
            if let Err(e) = fs::write(&save_path, content) {
                print_error(&format!("failed to write policy: {e}"));
                return;
            }
            match load_policy(Some(&save_path)) {
                Ok(_) => {
                    *default_policy = Some(save_path.clone());
                    print_step_ok(&format!(
                        "Saved and activated {}",
                        clean_display_path(&save_path.display().to_string())
                    ));
                }
                Err(e) => print_error(&format!("saved file has invalid policy YAML: {e}")),
            }
        }
        _ => print_error(&format!("unknown action '{choice}'")),
    }
}

fn guide_pull(models_dir: &Path, default_policy: Option<&Path>) {
    print_pill_header("Pull from Hugging Face");
    let Some(repo_id) = prompt_line(
        "Hugging Face repo ID",
        Some("HuggingFaceTB/SmolLM2-135M-Instruct"),
    ) else {
        return;
    };
    let Some(scan_after) = prompt_yes_no("Scan this model right after download?", true) else {
        return;
    };
    let _ = cmd_pull(&repo_id, models_dir, None, scan_after, default_policy);
}

/// Runs the interactive guided CLI loop until the user exits.
pub fn run_menu() -> ExitCode {
    let mut models_dir = detect_default_models_dir();
    let mut default_policy = detect_default_policy_path();

    loop {
        let models_count = list_models(&models_dir).len();
        print_menu_header(&models_dir, models_count, default_policy.as_deref());

        let Some(choice) = prompt_line("Choose an option", Some("1")) else {
            println!();
            return ExitCode::SUCCESS;
        };

        match choice.to_ascii_lowercase().as_str() {
            "1" | "scan" => guide_scan(&models_dir, default_policy.as_deref()),
            "2" | "info" | "report" => guide_info(),
            "3" | "models" => guide_models(&models_dir),
            "4" | "keygen" => guide_keygen(),
            "5" | "verify" => guide_verify(),
            "6" | "help" | "commands" => show_cli_reference(),
            "7" | "dir" | "models-dir" => guide_set_models_dir(&mut models_dir),
            "8" | "policy" => guide_edit_policy(&mut default_policy),
            "9" | "pull" => guide_pull(&models_dir, default_policy.as_deref()),
            "0" | "q" | "quit" | "exit" => {
                println!();
                return ExitCode::SUCCESS;
            }
            _ => {
                print_error(&format!("unknown option '{choice}' — enter 0–9 or q"));
                continue;
            }
        }

        if prompt_line("Press Enter to return to menu (or q to quit)", None)
            .is_none_or(|s| matches!(s.to_ascii_lowercase().as_str(), "q" | "quit" | "exit"))
        {
            println!();
            return ExitCode::SUCCESS;
        }
    }
}
