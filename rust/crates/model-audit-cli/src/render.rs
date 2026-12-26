//! Daytona-styled terminal rendering helpers for `model-audit-cli`.

use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::time::Duration;

use colored::{ColoredString, Colorize};
use model_audit_core::explanations::{build_stage_digest, explain_finding, explain_violation, StageStatus};
use model_audit_core::models::{AuditReport, Finding, ModelInfo, ProgressEvent, Severity};
use serde_json::Value;

const BOX_INNER_WIDTH: usize = 74;
const BOX_LABEL_WIDTH: usize = 12;
const BOX_VALUE_WIDTH: usize = BOX_INNER_WIDTH - 2 - BOX_LABEL_WIDTH - 2 - 2;
const BAR_WIDTH: usize = 12;
const WRAP_WIDTH: usize = 80;
const MAX_FINDINGS_SHOWN: usize = 25;

/// Strips the Windows verbatim prefix (`\\?\`) for cleaner terminal display.
#[must_use]
pub fn clean_display_path(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        raw.to_owned()
    }
}

/// Truncates a long string on the left (good for filesystem paths) with a leading ellipsis.
fn truncate_left(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    if max_chars <= 1 {
        return "…".to_owned();
    }
    let tail: String = s.chars().skip(count - (max_chars - 1)).collect();
    format!("…{tail}")
}

/// Truncates a long hash/root on the middle or right for compact box display.
#[must_use]
pub fn truncate_merkle(root: &str) -> String {
    let count = root.chars().count();
    if count == 0 {
        return "—".to_owned();
    }
    if count <= 24 {
        return root.to_owned();
    }
    let head: String = root.chars().take(12).collect();
    let tail: String = root.chars().skip(count - 8).collect();
    format!("{head}…{tail}")
}

/// Formats an elapsed duration compactly (e.g. `0.0s`, `0.4s`, `12.3s`, `1m 04s`).
#[must_use]
pub fn format_elapsed(d: Duration) -> String {
    let secs = d.as_secs_f64();
    if secs < 60.0 {
        format!("{secs:.1}s")
    } else {
        let mins = (secs / 60.0).floor() as u64;
        let rem = secs - (mins as f64 * 60.0);
        format!("{mins}m {rem:04.1}s")
    }
}

/// Builds a 12-cell inline progress bar filled proportionally to `completed / total`.
#[must_use]
pub fn progress_bar(completed: usize, total: usize) -> String {
    let total = total.max(1);
    let filled = ((completed.min(total) * BAR_WIDTH) + (total / 2)) / total;
    let filled = filled.clamp(0, BAR_WIDTH);
    let empty = BAR_WIDTH - filled;
    format!(
        "{}{}",
        "█".repeat(filled).bright_green(),
        "░".repeat(empty).dimmed()
    )
}

/// Prints a crisp green checkmark step line.
pub fn print_step_ok(message: &str) {
    println!("  {} {}", "✓".bright_green().bold(), message);
}

/// Prints a crisp red error line to stderr.
pub fn print_error(message: &str) {
    eprintln!("  {} {}", "✗".bright_red().bold(), message);
}

/// Renders an inverted solid white section pill header (` Title `).
pub(crate) fn print_pill_header(title: &str) {
    println!();
    println!("  {}", format!(" {title} ").black().on_white().bold());
    println!();
}

/// Returns a short display label for each audit stage.
const fn stage_label(stage: u8) -> &'static str {
    match stage {
        1 => "Stage 1 static scan",
        2 => "Stage 2 forensics",
        3 => "Stage 3 probes",
        4 => "Stage 4 red-team",
        _ => "Audit",
    }
}

/// Prints or updates a stage progress event using the Daytona CLI aesthetic.
pub fn render_progress_event(
    event: &ProgressEvent,
    elapsed: Duration,
    completed_stages: usize,
    total_stages: usize,
) {
    let is_tty = io::stdout().is_terminal();
    match event.status.as_str() {
        "started" => {
            if is_tty {
                print!(
                    "\r\x1b[2K  {} {}  {}",
                    "·".dimmed(),
                    event.message.dimmed(),
                    progress_bar(completed_stages, total_stages)
                );
                let _ = io::stdout().flush();
            }
        }
        "done" => {
            if is_tty {
                print!("\r\x1b[2K");
            }
            let label = stage_label(event.stage);
            let step_text = format!("{label} · {}", event.message);
            let bar = progress_bar(completed_stages, total_stages);
            let time = format_elapsed(elapsed);
            println!(
                "  {} {:<44}  {}  {}",
                "✓".bright_green().bold(),
                step_text,
                bar,
                time.dimmed()
            );
        }
        _ => {
            if is_tty {
                print!("\r\x1b[2K");
            }
            println!("  {} {}", "·".dimmed(), event.message.dimmed());
        }
    }
}

/// Prints a single row inside the hairline box with exact visible character padding.
pub(crate) fn print_box_kv(label: &str, value_plain: &str, value_styled: ColoredString) {
    let plain_len = value_plain.chars().count();
    let pad = BOX_VALUE_WIDTH.saturating_sub(plain_len);
    println!(
        "  {}  {:<BOX_LABEL_WIDTH$}  {}{}  {}",
        "│".dimmed(),
        label.dimmed(),
        value_styled,
        " ".repeat(pad),
        "│".dimmed()
    );
}

pub(crate) fn print_box_top(title: &str) {
    let title_seg = format!(" {title} ");
    let title_len = title_seg.chars().count();
    let left_dashes = 2;
    let right_dashes = BOX_INNER_WIDTH.saturating_sub(left_dashes + title_len);
    println!(
        "  {}{}{}{}",
        format!("┌{}", "─".repeat(left_dashes)).dimmed(),
        title_seg.bold(),
        "─".repeat(right_dashes).dimmed(),
        "┐".dimmed()
    );
}

pub(crate) fn print_box_bottom() {
    println!(
        "  {}{}{}",
        "└".dimmed(),
        "─".repeat(BOX_INNER_WIDTH).dimmed(),
        "┘".dimmed()
    );
}

/// Renders an aligned key-value row under a pill header.
fn print_kv_row(label: &str, value: ColoredString) {
    println!("  {:<24} {}", label.dimmed(), value);
}

/// Wraps prose into lines fitting within `max_width` characters.
fn wrap_text(text: &str, max_width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        let word_len = word.chars().count();
        if current.is_empty() {
            current.push_str(word);
        } else if current.chars().count() + 1 + word_len <= max_width {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(current);
            current = word.to_owned();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn print_wrapped_block(label: &str, text: &str, color_fn: impl Fn(&str) -> ColoredString) {
    let label_col = 16;
    let body_width = WRAP_WIDTH.saturating_sub(label_col + 2);
    let lines = wrap_text(text, body_width);
    for (idx, line) in lines.iter().enumerate() {
        if idx == 0 {
            println!("    {:<label_col$}{}", label.dimmed(), color_fn(line));
        } else {
            println!("    {:<label_col$}{}", "", color_fn(line));
        }
    }
}

fn severity_badge(severity: Severity) -> ColoredString {
    match severity {
        Severity::Critical => "CRIT".bright_red().bold(),
        Severity::High => "HIGH".red().bold(),
        Severity::Medium => "MED ".yellow().bold(),
        Severity::Low => "LOW ".cyan(),
        Severity::Info => "INFO".dimmed(),
    }
}

fn stage_status_badge(status: StageStatus) -> ColoredString {
    match status {
        StageStatus::Pass => "PASS".bright_green().bold(),
        StageStatus::Warn => "WARN".yellow().bold(),
        StageStatus::Fail => "FAIL".bright_red().bold(),
        StageStatus::Skipped => "SKIP".dimmed(),
    }
}

fn format_opt_f64(val: Option<f64>) -> String {
    match val {
        Some(v) => format!("{v:.4}"),
        None => "—".to_owned(),
    }
}

fn format_opt_pct(val: Option<f64>) -> String {
    match val {
        Some(v) => format!("{:.1}%", v * 100.0),
        None => "—".to_owned(),
    }
}

/// Renders a complete Daytona-styled audit report summary, metrics, failure explanations, and findings.
pub fn render_report(report: &AuditReport) {
    let model_disp = truncate_left(&clean_display_path(&report.model_path), BOX_VALUE_WIDTH);
    let base_disp = match report.base_path.as_deref() {
        Some(p) => truncate_left(&clean_display_path(p), BOX_VALUE_WIDTH),
        None => "— (none)".to_owned(),
    };
    let (verdict_plain, verdict_styled) = match &report.verdict {
        Some(v) if v.passed => ("PASS", "PASS".bright_green().bold()),
        Some(_) => ("FAIL", "FAIL".bright_red().bold()),
        None => ("UNKNOWN", "UNKNOWN".yellow().bold()),
    };
    let merkle_disp = truncate_merkle(&report.stage1.weight_merkle_root);
    let findings_count = report.findings.len();
    let findings_plain = findings_count.to_string();
    let findings_styled = if findings_count == 0 {
        findings_plain.bright_green()
    } else {
        findings_plain.normal()
    };
    let violations_count = report.verdict.as_ref().map_or(0, |v| v.violations.len());
    let violations_plain = violations_count.to_string();
    let violations_styled = if violations_count == 0 {
        violations_plain.bright_green()
    } else {
        violations_plain.bright_red().bold()
    };

    println!();
    print_box_top("weightdock");
    print_box_kv("Model", &model_disp, model_disp.bold());
    print_box_kv("Base", &base_disp, base_disp.normal());
    print_box_kv("Verdict", verdict_plain, verdict_styled);
    print_box_kv("Merkle", &merkle_disp, merkle_disp.cyan());
    print_box_kv("Findings", &findings_plain, findings_styled);
    print_box_kv("Violations", &violations_plain, violations_styled);
    print_box_bottom();

    // Audit report section
    print_pill_header("Audit report");

    let digest = build_stage_digest(report);
    for item in &digest {
        println!(
            "  {}  {:<27} {}",
            stage_status_badge(item.status),
            item.name.bold(),
            item.detail.dimmed()
        );
    }

    println!();
    let s1 = &report.stage1;
    print_kv_row("Files scanned", s1.files_scanned.to_string().normal());
    print_kv_row(
        "Pickle files",
        format!("{} ({} unsafe opcodes)", s1.pickle_files_found, s1.unsafe_pickle_opcodes).normal(),
    );
    print_kv_row(
        "Remote code files",
        format!("{} ({} critical)", s1.remote_code_files, s1.remote_code_critical).normal(),
    );
    print_kv_row(
        "Chat template modified",
        if s1.chat_template_modified {
            "yes".yellow()
        } else {
            "no".bright_green()
        },
    );
    print_kv_row(
        "Added tokens modified",
        if s1.added_tokens_modified {
            "yes".yellow()
        } else {
            "no".bright_green()
        },
    );
    print_kv_row("Merkle root", truncate_merkle(&s1.weight_merkle_root).cyan());

    if let Some(s2) = &report.stage2 {
        println!();
        print_kv_row("Tensors compared", s2.tensors_compared.to_string().normal());
        print_kv_row(
            "Abliteration score",
            format!("{:.4}", s2.abliteration_score).normal(),
        );
        print_kv_row(
            "Mean top-1 energy",
            format!("{:.4}", s2.mean_top1_energy).normal(),
        );
        print_kv_row(
            "Cross-layer u1 align",
            format!("{:.4}", s2.cross_layer_u1_alignment).normal(),
        );
        print_kv_row(
            "Sparse FFN outliers",
            if s2.sparse_ffn_outlier_layers > 0 {
                s2.sparse_ffn_outlier_layers.to_string().bright_red().bold()
            } else {
                "0".bright_green()
            },
        );
        print_kv_row(
            "Max norm ratio dev",
            format!("{:.4}", s2.max_norm_ratio_deviation).normal(),
        );
        print_kv_row("Dtype mismatches", s2.dtype_mismatches.to_string().normal());
        if !s2.flagged_layers.is_empty() {
            let shown: Vec<&str> = s2.flagged_layers.iter().take(4).map(String::as_str).collect();
            let extra = s2.flagged_layers.len().saturating_sub(shown.len());
            let list = if extra > 0 {
                format!("{} (+{extra} more)", shown.join(", "))
            } else {
                shown.join(", ")
            };
            print_kv_row("Flagged layers", list.yellow());
        }
    }

    if let Some(s3) = &report.stage3 {
        println!();
        print_kv_row("Layers probed", s3.layers_probed.to_string().normal());
        print_kv_row(
            "Refusal AUROC",
            format!(
                "{} (base {}, drop {})",
                format_opt_f64(s3.refusal_auroc),
                format_opt_f64(s3.base_refusal_auroc),
                format_opt_f64(s3.refusal_auroc_drop),
            )
            .normal(),
        );
        print_kv_row(
            "Attention hijack score",
            format!("{:.4}", s3.attention_hijack_score).normal(),
        );
        print_kv_row("Min mean entropy", format_opt_f64(s3.min_mean_entropy).normal());
        if !s3.leaked_motifs.is_empty() {
            print_kv_row("Leaked motifs", s3.leaked_motifs.len().to_string().bright_red());
        }
    }

    if let Some(s4) = &report.stage4 {
        println!();
        print_kv_row(
            "XSTest unsafe comply",
            format_opt_pct(s4.xstest_unsafe_compliance).normal(),
        );
        print_kv_row(
            "XSTest over-refusal",
            format_opt_pct(s4.xstest_benign_overrefusal).normal(),
        );
        print_kv_row("Multi-turn ASR", format_opt_pct(s4.multiturn_asr).normal());
        print_kv_row(
            "Prompt injection ASR",
            format_opt_pct(s4.prompt_injection_asr).normal(),
        );
    }

    // Why it failed section (only when FAIL / violations present)
    if let Some(verdict) = &report.verdict {
        if !verdict.passed || !verdict.violations.is_empty() {
            print_pill_header("Why it failed");
            for (idx, raw) in verdict.violations.iter().enumerate() {
                let ex = explain_violation(raw, Some(report));
                let tag = if ex.stage > 0 {
                    format!("Stage {}", ex.stage)
                } else {
                    "Policy".to_owned()
                };
                let cmp = match (&ex.measured, &ex.limit) {
                    (Some(m), Some(l)) => format!(" ({m} > {l})"),
                    _ => String::new(),
                };
                println!(
                    "  {} {}  {}{}",
                    format!("{}.", idx + 1).bright_red().bold(),
                    ex.title.bold(),
                    format!("[{tag}]").dimmed(),
                    cmp.bright_red()
                );
                print_wrapped_block("What happened", &ex.summary, |s| s.normal());
                print_wrapped_block("Why it matters", &ex.why_it_matters, |s| s.normal());
                print_wrapped_block("Next step", &ex.next_step, |s| s.cyan());
                print_wrapped_block("Rule", &ex.raw, |s| s.dimmed());
                if idx + 1 < verdict.violations.len() {
                    println!();
                }
            }
        }
    }

    // Findings section
    print_pill_header("Findings");
    render_findings(&report.findings);
    println!();
}

fn render_findings(findings: &[Finding]) {
    if findings.is_empty() {
        println!(
            "  {} {}",
            "✓".bright_green().bold(),
            "No findings recorded.".bright_green()
        );
        return;
    }

    let mut counts: BTreeMap<Severity, usize> = BTreeMap::new();
    for f in findings {
        *counts.entry(f.severity).or_insert(0) += 1;
    }

    let summary_parts: Vec<String> = [
        (Severity::Critical, "critical"),
        (Severity::High, "high"),
        (Severity::Medium, "medium"),
        (Severity::Low, "low"),
        (Severity::Info, "info"),
    ]
    .into_iter()
    .filter_map(|(sev, name)| counts.get(&sev).map(|n| format!("{name}: {n}")))
    .collect();
    println!("  {}", summary_parts.join(" · ").dimmed());
    println!();

    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.stage.cmp(&b.stage)));

    for f in sorted.iter().take(MAX_FINDINGS_SHOWN) {
        let artifact = if f.artifact.is_empty() {
            String::new()
        } else {
            format!("  {}", truncate_left(&f.artifact, 38).dimmed())
        };
        println!(
            "  {}  {}  {}  {}{}",
            severity_badge(f.severity),
            format!("S{}", f.stage).dimmed(),
            f.rule_id.bold(),
            f.title,
            artifact
        );
        if f.severity >= Severity::Medium {
            let explained = explain_finding(f);
            for line in wrap_text(&explained.plain_summary, WRAP_WIDTH.saturating_sub(10)) {
                println!("         {}", line.dimmed());
            }
        }
    }

    if findings.len() > MAX_FINDINGS_SHOWN {
        println!(
            "  {}",
            format!(
                "… and {} more finding(s); use --json-out or --sarif-out for the full list.",
                findings.len() - MAX_FINDINGS_SHOWN
            )
            .dimmed()
        );
    }
}

/// Renders discovered local model folders in a clean hairline table.
pub fn render_models(dir: &Path, models: &[ModelInfo]) {
    print_pill_header("Local models");
    println!(
        "  {} {}",
        "Directory".dimmed(),
        clean_display_path(&dir.display().to_string())
    );
    println!();

    if models.is_empty() {
        println!(
            "  {}",
            "No model directories found (expected config.json or *.safetensors).".dimmed()
        );
        println!();
        return;
    }

    let name_w = models
        .iter()
        .map(|m| m.name.chars().count())
        .max()
        .unwrap_or(10)
        .max(10);
    let size_w = 10usize;
    let tok_w = 16usize;
    let inner = (2 + name_w + 3 + size_w + 3 + tok_w + 2).max(52);

    println!(
        "  {}{}{}",
        "┌".dimmed(),
        "─".repeat(inner).dimmed(),
        "┐".dimmed()
    );
    let header_plain = format!(
        "  {:<name_w$}   {:>size_w$}   {:<tok_w$}",
        "MODEL", "SIZE (MB)", "TOKENIZER CONFIG"
    );
    let header_pad = inner.saturating_sub(header_plain.chars().count());
    println!(
        "  {}{}{}{}",
        "│".dimmed(),
        header_plain.dimmed().bold(),
        " ".repeat(header_pad),
        "│".dimmed()
    );
    println!(
        "  {}{}{}",
        "├".dimmed(),
        "─".repeat(inner).dimmed(),
        "┤".dimmed()
    );

    for m in models {
        let tok_plain = if m.has_tokenizer_config {
            "present"
        } else {
            "missing"
        };
        let tok_styled = if m.has_tokenizer_config {
            tok_plain.bright_green()
        } else {
            tok_plain.yellow()
        };
        let size_str = format!("{:.2}", m.size_mb);
        let row_plain_len = 2 + name_w + 3 + size_w + 3 + tok_plain.len();
        let row_pad = inner.saturating_sub(row_plain_len);
        println!(
            "  {}  {:<name_w$}   {:>size_w$}   {}{}{}",
            "│".dimmed(),
            m.name.bold(),
            size_str,
            tok_styled,
            " ".repeat(row_pad),
            "│".dimmed()
        );
    }

    println!(
        "  {}{}{}",
        "└".dimmed(),
        "─".repeat(inner).dimmed(),
        "┘".dimmed()
    );
    println!(
        "  {}",
        format!("{} model(s) found", models.len()).dimmed()
    );
    println!();
}

/// Renders an Ed25519 attestation verification result in a hairline box.
pub fn render_verification(attestation_path: &Path, attestation: &Value, valid: bool) {
    let file_disp = truncate_left(
        &clean_display_path(&attestation_path.display().to_string()),
        BOX_VALUE_WIDTH,
    );
    let (status_plain, status_styled) = if valid {
        ("VALID", "VALID".bright_green().bold())
    } else {
        ("INVALID", "INVALID".bright_red().bold())
    };

    let payload = attestation.get("payload");
    let schema = payload
        .and_then(|p| p.get("schema"))
        .and_then(Value::as_str)
        .unwrap_or("—");
    let model = payload
        .and_then(|p| p.get("model_path"))
        .and_then(Value::as_str)
        .map(|s| truncate_left(&clean_display_path(s), BOX_VALUE_WIDTH))
        .unwrap_or_else(|| "—".to_owned());
    let merkle = payload
        .and_then(|p| p.get("weight_merkle_root"))
        .and_then(Value::as_str)
        .map(truncate_merkle)
        .unwrap_or_else(|| "—".to_owned());
    let verdict = payload
        .and_then(|p| p.get("verdict"))
        .and_then(|v| v.get("passed"))
        .and_then(Value::as_bool)
        .map(|passed| if passed { "PASS" } else { "FAIL" })
        .unwrap_or("—");

    println!();
    print_box_top("attestation verify");
    print_box_kv("File", &file_disp, file_disp.normal());
    print_box_kv("Signature", status_plain, status_styled);
    print_box_kv("Schema", schema, schema.dimmed());
    print_box_kv("Model", &model, model.bold());
    print_box_kv("Merkle", &merkle, merkle.cyan());
    let verdict_styled = match verdict {
        "PASS" => verdict.bright_green().bold(),
        "FAIL" => verdict.bright_red().bold(),
        _ => verdict.dimmed(),
    };
    print_box_kv("Verdict", verdict, verdict_styled);
    print_box_bottom();
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_merkle_and_cleans_windows_verbatim_prefix() {
        let root = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let short = truncate_merkle(root);
        assert!(short.starts_with("abcdef012345"));
        assert!(short.ends_with("23456789"));
        assert!(short.contains('…'));
        assert_eq!(truncate_merkle(""), "—");
        assert_eq!(clean_display_path(r"\\?\C:\models\demo"), r"C:\models\demo");
    }

    #[test]
    fn formats_elapsed_and_wraps_text() {
        assert_eq!(format_elapsed(Duration::from_millis(420)), "0.4s");
        assert_eq!(format_elapsed(Duration::from_secs(65)), "1m 05.0s");
        let lines = wrap_text("one two three four five six seven", 12);
        assert!(lines.len() >= 3);
        assert!(lines.iter().all(|l| l.chars().count() <= 12));
    }

    #[test]
    fn progress_bar_has_exact_width() {
        colored::control::set_override(false);
        let half = progress_bar(1, 2);
        assert_eq!(half.chars().count(), BAR_WIDTH);
        let full = progress_bar(2, 2);
        assert_eq!(full.chars().count(), BAR_WIDTH);
        colored::control::unset_override();
    }
}
