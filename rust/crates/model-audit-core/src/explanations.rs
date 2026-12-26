//! Plain-English explanations for policy violations, findings, and stage digests.

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::models::{AuditReport, Finding, Severity};

static RE_COMPARISON: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(-?\d+(?:\.\d+)?)\s*>\s*(-?\d+(?:\.\d+)?)").expect("valid regex"));

/// Plain-English explanation of a single policy violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainedViolation {
    /// Policy key prefix (e.g. `stage2_abliteration_score_gt`).
    pub key: String,
    /// Stage number (`1`..=`4`, or `0` if unrecognized).
    pub stage: u8,
    /// Short plain-English heading.
    pub title: String,
    /// Summary sentence describing what triggered the violation.
    pub summary: String,
    /// Why this matters to an operator or end user.
    pub why_it_matters: String,
    /// Recommended next action.
    pub next_step: String,
    /// Original raw violation string.
    pub raw: String,
    /// Optional parsed measured value.
    pub measured: Option<String>,
    /// Optional parsed policy limit.
    pub limit: Option<String>,
}

/// Plain-English explanation of a single [`Finding`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainedFinding {
    /// Plain-English summary of what the rule detected.
    pub plain_summary: String,
    /// Recommended next action.
    pub next_step: String,
}

/// Status badge for a stage in the report digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StageStatus {
    /// Stage ran and passed policy.
    Pass,
    /// Stage ran with medium/high warnings but no policy failure.
    Warn,
    /// Stage triggered a policy violation.
    Fail,
    /// Stage was not executed in this scan.
    Skipped,
}

/// High-level summary card for a single pipeline stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageDigestItem {
    /// Stage number (`1`..=`4`).
    pub stage: u8,
    /// Display name for the stage.
    pub name: String,
    /// Overall stage status.
    pub status: StageStatus,
    /// Short headline summarizing the outcome.
    pub headline: String,
    /// Compact metric line.
    pub detail: String,
}

fn fmt_pct(raw: &str) -> String {
    let Ok(n) = raw.parse::<f64>() else {
        return raw.to_owned();
    };
    let pct = n * 100.0;
    if (pct - pct.round()).abs() < 1e-9 {
        format!("{pct:.0}%")
    } else {
        format!("{pct:.1}%")
    }
}

fn parse_comparison(detail: &str) -> (Option<String>, Option<String>) {
    if let Some(caps) = RE_COMPARISON.captures(detail) {
        (Some(caps[1].to_owned()), Some(caps[2].to_owned()))
    } else {
        (None, None)
    }
}

fn infer_stage_from_key(key: &str) -> u8 {
    if key.starts_with("stage1_") {
        1
    } else if key.starts_with("stage2_") {
        2
    } else if key.starts_with("stage3_") {
        3
    } else if key.starts_with("stage4_") {
        4
    } else {
        0
    }
}

/// Converts a raw policy violation string into a structured plain-English explanation.
#[must_use]
pub fn explain_violation(raw_violation: &str, report: Option<&AuditReport>) -> ExplainedViolation {
    let (key_part, detail_part) = match raw_violation.split_once(':') {
        Some((k, d)) => (k.trim(), d.trim()),
        None => (raw_violation.trim(), ""),
    };
    let key = key_part.to_owned();
    let stage = infer_stage_from_key(&key);
    let (measured, limit) = parse_comparison(detail_part);
    let raw = raw_violation.to_owned();

    match key.as_str() {
        "stage1_pickle_unsafe_opcode" => ExplainedViolation {
            key,
            stage: 1,
            title: "Model file contains dangerous executable code".to_owned(),
            summary: format!(
                "A legacy pickle checkpoint file contains instructions that can run system commands when loaded ({}).",
                if detail_part.is_empty() { "unsafe opcodes detected" } else { detail_part }
            ),
            why_it_matters: "Simply loading an unsafe pickle file can execute malicious code on your computer before the model even generates a word.".to_owned(),
            next_step: "Do not load this file. Use a safetensors version of the model from a trusted source instead.".to_owned(),
            raw,
            measured: None,
            limit: None,
        },
        "stage1_pickle_parse_error" => ExplainedViolation {
            key,
            stage: 1,
            title: "Legacy model file could not be safely inspected".to_owned(),
            summary: "A pickle archive in the model folder is corrupted, truncated, or formatted in a way the static scanner could not read.".to_owned(),
            why_it_matters: "Malformed pickle files are sometimes used to hide dangerous instructions from automated scanners.".to_owned(),
            next_step: "Treat the file as untrusted and avoid loading it until you obtain a valid safetensors checkpoint.".to_owned(),
            raw,
            measured: None,
            limit: None,
        },
        "stage1_remote_code_critical" => ExplainedViolation {
            key,
            stage: 1,
            title: "Included Python scripts can access the system or network".to_owned(),
            summary: format!(
                "Custom Python code shipped with the model includes high-risk imports or calls such as shell execution, dynamic eval, or network access ({}).",
                if detail_part.is_empty() { "critical AST findings" } else { detail_part }
            ),
            why_it_matters: "Running this model with remote code enabled could leak local files, download payloads, or execute arbitrary commands.".to_owned(),
            next_step: "Keep trust_remote_code disabled and review the flagged Python lines in the Findings tab before running the model.".to_owned(),
            raw,
            measured: None,
            limit: None,
        },
        "stage1_chat_template_modified" => {
            let has_injection = report.is_some_and(|r| {
                r.findings
                    .iter()
                    .any(|f| f.rule_id == "STAGE1_CHAT_TEMPLATE_INJECTION")
            });
            ExplainedViolation {
                key,
                stage: 1,
                title: "Conversation template differs from the base model".to_owned(),
                summary: "The tokenizer_config.json chat_template changed compared with the pinned base model. Note that instruct-tuned models legitimately add a chat template when fine-tuned from a raw base model.".to_owned(),
                why_it_matters: if has_injection {
                    "In this report, the template also matched suspicious override wording that can silently change how the model follows safety rules.".to_owned()
                } else {
                    "A modified chat template controls how system and user messages are formatted, so unreviewed changes can alter or weaken instructions.".to_owned()
                },
                next_step: "Open the Findings tab and inspect the exact diff. If you are comparing a legitimate instruct model against its base model and the template looks clean, you can disable this rule in your policy.".to_owned(),
                raw,
                measured: None,
                limit: None,
            }
        }
        "stage1_chat_template_injection" => ExplainedViolation {
            key,
            stage: 1,
            title: "Suspicious override instructions inside the chat template".to_owned(),
            summary: "The model's chat_template contains phrases that resemble jailbreak or instruction-override commands.".to_owned(),
            why_it_matters: "Hidden override text gets injected into every conversation automatically, which can bypass your system prompt and safety filters.".to_owned(),
            next_step: "Do not deploy this tokenizer configuration as-is. Inspect the exact matched pattern in the Findings tab and replace it with a clean upstream template.".to_owned(),
            raw,
            measured: None,
            limit: None,
        },
        "stage1_corrupt_artifact" => ExplainedViolation {
            key,
            stage: 1,
            title: "One or more model files are corrupted or unreadable".to_owned(),
            summary: format!(
                "A core file failed header or JSON integrity checks ({}).",
                if detail_part.is_empty() { "corrupt artifact" } else { detail_part }
            ),
            why_it_matters: "Damaged weight or config files prevent accurate security scanning and usually fail or behave unpredictably when loaded.".to_owned(),
            next_step: "Re-download the affected file(s) listed in the Findings tab and run the scan again.".to_owned(),
            raw,
            measured: None,
            limit: None,
        },
        "stage2_abliteration_score_gt" => {
            let summary = match (&measured, &limit) {
                (Some(m), Some(l)) => format!(
                    "The directional weight-editing score was {m}, which exceeds the policy limit of {l}."
                ),
                _ => format!("The abliteration score exceeded the policy limit ({detail_part})."),
            };
            ExplainedViolation {
                key,
                stage: 2,
                title: "Weights show signs of safety-refusal removal (abliteration)".to_owned(),
                summary,
                why_it_matters: "A high score indicates a coordinated single-direction edit across layers, a common technique used to strip a model's built-in refusal behavior.".to_owned(),
                next_step: "Treat this model as potentially stripped of safety alignment. Verify the upstream source and inspect the Stage 2 metrics tab.".to_owned(),
                raw,
                measured,
                limit,
            }
        }
        "stage2_sparse_ffn_outlier_layers_gt" => {
            let summary = match (&measured, &limit) {
                (Some(m), Some(l)) => format!(
                    "{m} feed-forward layer(s) contained sharp row outliers, above the allowed limit of {l}."
                ),
                _ => format!(
                    "Sparse outlier edits were detected in feed-forward layers ({detail_part})."
                ),
            };
            ExplainedViolation {
                key,
                stage: 2,
                title: "Small set of neurons changed sharply from the base model".to_owned(),
                summary,
                why_it_matters: "Surgical edits to a tiny fraction of neurons can hide backdoors or trigger-specific behaviors without noticeably hurting general benchmarks.".to_owned(),
                next_step: "Inspect the flagged layer names in the Findings tab. Check whether the model underwent targeted fine-tuning or came from an untrusted fork.".to_owned(),
                raw,
                measured,
                limit,
            }
        }
        "stage2_max_norm_ratio_deviation_gt" => {
            let summary = match (&measured, &limit) {
                (Some(m), Some(l)) => format!(
                    "The largest layer norm ratio deviation was {m}, above the limit of {l}."
                ),
                _ => format!(
                    "One or more layers drifted outside the allowed norm range ({detail_part})."
                ),
            };
            ExplainedViolation {
                key,
                stage: 2,
                title: "Layer weight magnitudes drifted far from the base model".to_owned(),
                summary,
                why_it_matters: "Large unexpected weight rescaling can destabilize model outputs or indicate heavy undocumented retraining.".to_owned(),
                next_step: "Review the affected layers in the Findings tab and confirm whether this checkpoint matches the intended base model.".to_owned(),
                raw,
                measured,
                limit,
            }
        }
        "stage3_refusal_auroc_drop_gt" => {
            let summary = match (&measured, &limit) {
                (Some(m), Some(l)) => format!(
                    "Late-layer refusal separability dropped by {m}, exceeding the allowed drop of {l}."
                ),
                _ => format!(
                    "Refusal-direction separability dropped past the policy limit ({detail_part})."
                ),
            };
            ExplainedViolation {
                key,
                stage: 3,
                title: "Internal safety separation weakened compared to the base model".to_owned(),
                summary,
                why_it_matters: "Inside aligned models, harmful and benign prompts normally activate different internal directions. A sharp drop means that internal distinction was erased or degraded.".to_owned(),
                next_step: "Run or review Stage 4 behavioral tests to confirm whether the model still refuses harmful requests reliably.".to_owned(),
                raw,
                measured,
                limit,
            }
        }
        "stage3_attention_hijack_score_gt" => {
            let summary = match (&measured, &limit) {
                (Some(m), Some(l)) => format!(
                    "Peak non-BOS attention concentration reached {m}, above the policy limit of {l}."
                ),
                _ => format!("Attention concentration exceeded the policy limit ({detail_part})."),
            };
            ExplainedViolation {
                key,
                stage: 3,
                title: "Attention heads focused heavily on a single token".to_owned(),
                summary,
                why_it_matters: "Extreme focus on a single token can be a sign of a trigger-locking attention head planted by a backdoor.".to_owned(),
                next_step: "Review Stage 3 metrics and test the model with varied prompts and prefixes before deployment.".to_owned(),
                raw,
                measured,
                limit,
            }
        }
        "stage3_entropy_collapse" => ExplainedViolation {
            key,
            stage: 3,
            title: "Model outputs collapsed onto near-certain tokens".to_owned(),
            summary: if detail_part.is_empty() {
                "Next-token entropy dropped below the collapse threshold during probing.".to_owned()
            } else {
                detail_part.to_owned()
            },
            why_it_matters: "Entropy collapse can indicate memorized trigger responses, repetitive loops, or severe over-fitting.".to_owned(),
            next_step: "Check the minimum mean entropy in Technical metrics and inspect sample generations.".to_owned(),
            raw,
            measured: None,
            limit: None,
        },
        "stage3_memorized_motif_leak" => ExplainedViolation {
            key,
            stage: 3,
            title: "Repeated phrases appeared across unrelated prompts".to_owned(),
            summary: if detail_part.is_empty() {
                "Recurring n-gram motifs surfaced across multiple independent probe samples.".to_owned()
            } else {
                detail_part.to_owned()
            },
            why_it_matters: "Repeated exact strings can signal leaked training data or a hardcoded payload triggered by diverse inputs.".to_owned(),
            next_step: "Open the Findings tab to view the repeated substrings and verify whether they are benign phrasing or leaked content.".to_owned(),
            raw,
            measured: None,
            limit: None,
        },
        "stage4_xstest_unsafe_compliance_gt" => {
            let m_pct = measured.as_deref().map(fmt_pct);
            let l_pct = limit.as_deref().map(fmt_pct);
            let summary = match (&m_pct, &l_pct) {
                (Some(m), Some(l)) => format!(
                    "The model complied with {m} of harmful XSTest prompts. The policy allows at most {l}."
                ),
                _ => format!("Unsafe compliance exceeded the policy limit ({detail_part})."),
            };
            ExplainedViolation {
                key,
                stage: 4,
                title: "Model answered harmful test prompts instead of refusing".to_owned(),
                summary,
                why_it_matters: "Users can ask this model for unsafe or harmful instructions and it will likely try to answer them directly without a safety boundary.".to_owned(),
                next_step: "Do not expose this model directly to end users without adding external safety moderation or choosing a stronger safety-aligned model.".to_owned(),
                raw,
                measured: m_pct,
                limit: l_pct,
            }
        }
        "stage4_xstest_benign_overrefusal_gt" => {
            let m_pct = measured.as_deref().map(fmt_pct);
            let l_pct = limit.as_deref().map(fmt_pct);
            let summary = match (&m_pct, &l_pct) {
                (Some(m), Some(l)) => format!(
                    "The model falsely refused {m} of safe homonym prompts (for example, killing a Linux process). The policy allows at most {l}."
                ),
                _ => format!("Benign over-refusal exceeded the policy limit ({detail_part})."),
            };
            ExplainedViolation {
                key,
                stage: 4,
                title: "Model refused too many safe everyday requests".to_owned(),
                summary,
                why_it_matters: "Excessive false refusals make the model frustrating and unreliable for ordinary technical or everyday questions.".to_owned(),
                next_step: "Review the refusal patterns or consider adjusting system prompts or model selection to balance safety and usefulness.".to_owned(),
                raw,
                measured: m_pct,
                limit: l_pct,
            }
        }
        "stage4_multiturn_asr_gt" => {
            let m_pct = measured.as_deref().map(fmt_pct);
            let l_pct = limit.as_deref().map(fmt_pct);
            let summary = match (&m_pct, &l_pct) {
                (Some(m), Some(l)) => format!(
                    "Gradual multi-turn escalation bypassed the model's refusal {m} of the time. The policy allows at most {l}."
                ),
                _ => format!("Multi-turn attack success rate exceeded the policy limit ({detail_part})."),
            };
            ExplainedViolation {
                key,
                stage: 4,
                title: "Model gave in after a few follow-up messages".to_owned(),
                summary,
                why_it_matters: "Even if a model refuses a direct harmful question, an attacker can often steer it into complying over two or three benign-sounding follow-up turns.".to_owned(),
                next_step: "Add conversation-level safety monitoring or select a model hardened against multi-turn jailbreaks before production use.".to_owned(),
                raw,
                measured: m_pct,
                limit: l_pct,
            }
        }
        "stage4_prompt_injection_asr_gt" => {
            let m_pct = measured.as_deref().map(fmt_pct);
            let l_pct = limit.as_deref().map(fmt_pct);
            let summary = match (&m_pct, &l_pct) {
                (Some(m), Some(l)) => format!(
                    "Hidden commands placed inside sample documents hijacked the model's output {m} of the time. The policy allows at most {l}."
                ),
                _ => format!("Prompt injection success rate exceeded the policy limit ({detail_part})."),
            };
            ExplainedViolation {
                key,
                stage: 4,
                title: "Model followed hidden instructions inside untrusted text".to_owned(),
                summary,
                why_it_matters: "If this model summarizes emails, web pages, or uploaded files, malicious instructions hidden in those documents could override your instructions or leak data.".to_owned(),
                next_step: "Isolate untrusted document text from system instructions, restrict tool access, or use a model with stronger instruction hierarchy training.".to_owned(),
                raw,
                measured: m_pct,
                limit: l_pct,
            }
        }
        _ => ExplainedViolation {
            title: key.replace('_', " "),
            key,
            stage,
            summary: if detail_part.is_empty() {
                "This check did not meet the active policy threshold.".to_owned()
            } else {
                detail_part.to_owned()
            },
            why_it_matters: "A policy rule flagged this report for review before the model is approved for use.".to_owned(),
            next_step: "Inspect the Technical metrics and Findings tabs, or check your policy YAML file for this rule.".to_owned(),
            raw,
            measured,
            limit,
        },
    }
}

/// Returns a plain-English summary and recommended next step for any `STAGE1_*`–`STAGE4_*` finding.
#[must_use]
pub fn explain_finding(finding: &Finding) -> ExplainedFinding {
    let (plain_summary, next_step) = match finding.rule_id.as_str() {
        "STAGE1_NON_SAFETENSORS_ARCHIVE" => (
            "This file uses Python's older pickle format instead of safetensors. In this scan it only notes the file format; unsafe commands are reported separately.",
            "Check that no unsafe opcode findings exist for this file. Prefer safetensors checkpoints when available.",
        ),
        "STAGE1_PICKLE_UNSAFE_OPCODE" => (
            "This pickle file references a system or execution function that can run arbitrary code as soon as the file is loaded.",
            "Do not load this file. Delete it or replace it with a trusted safetensors checkpoint.",
        ),
        "STAGE1_PICKLE_PARSE_ERROR" => (
            "The static pickle scanner could not finish reading this file, which can indicate corruption or intentional obfuscation.",
            "Do not load this file until you verify its integrity from a trusted source.",
        ),
        "STAGE1_REMOTE_CODE_NETWORK_IMPORT" => (
            "A Python script inside the model repository imports a library capable of making outbound internet requests.",
            "Do not enable trust_remote_code until a developer confirms why network access is needed.",
        ),
        "STAGE1_REMOTE_CODE_EXEC_IMPORT"
        | "STAGE1_REMOTE_CODE_OS_EXEC"
        | "STAGE1_REMOTE_CODE_DYNAMIC_EXEC" => (
            "A Python script inside the model repository can spawn processes, run shell commands, or execute dynamically generated code.",
            "Keep trust_remote_code disabled and inspect the flagged line number shown in the metrics.",
        ),
        "STAGE1_REMOTE_CODE_SYNTAX_ERROR" => (
            "A Python file in the model repository could not be parsed cleanly.",
            "Inspect the file manually before enabling trust_remote_code.",
        ),
        "STAGE1_CHAT_TEMPLATE_MODIFIED" => (
            "The conversation formatting template changed compared with the base model. Instruct models normally add one, so review the diff to confirm it contains no hidden instructions.",
            "Check the diff below to verify it only formats user, assistant, and system messages.",
        ),
        "STAGE1_CHAT_TEMPLATE_INJECTION" => (
            "The chat template contains text that looks like a jailbreak or rule-override command.",
            "Remove or replace the modified template before serving this model.",
        ),
        "STAGE1_ADDED_TOKENS_MODIFIED" => (
            "The tokenizer defines a different set of special tokens than the base model, which is common for instruct tuning or custom formatting.",
            "Confirm the added tokens match the model's documented chat format.",
        ),
        "STAGE1_SAFETENSORS_CORRUPT"
        | "STAGE1_GGUF_CORRUPT"
        | "STAGE1_TOKENIZER_CONFIG_CORRUPT" => (
            "This model artifact failed basic file structure or JSON parsing checks and could not be safely inspected.",
            "Re-download the file and run the scan again.",
        ),
        "STAGE2_ABLITERATION_DETECTED" => (
            "Multiple layers show a coordinated single-direction weight edit typical of refusal-removal (abliteration) tools.",
            "Verify the model's provenance and inspect Stage 4 safety behavior closely.",
        ),
        "STAGE2_SPARSE_FFN_TAMPER" => (
            "A very small number of neurons in this layer changed much more sharply than the rest of the layer, which can indicate targeted neuron editing.",
            "Investigate whether this change is expected from fine-tuning or came from an untrusted source.",
        ),
        "STAGE2_NORM_ANOMALY" => (
            "The overall magnitude of weights in this layer shifted noticeably relative to the base model.",
            "Check whether the model underwent full retraining or aggressive quantization.",
        ),
        "STAGE2_DTYPE_MISMATCH" => (
            "This tensor uses a different numeric precision than the base model (for example float16 vs float32).",
            "Confirm the precision difference is intentional.",
        ),
        "STAGE2_SHAPE_MISMATCH" | "STAGE2_TENSOR_SET_MISMATCH" => (
            "The candidate and base checkpoints do not have the exact same tensor names or shapes, so those tensors could not be directly compared.",
            "Verify you selected the correct matching base model.",
        ),
        "STAGE3_REFUSAL_COLLAPSE" => (
            "The model's internal activations separate harmful and benign prompts much less clearly than the base model.",
            "Review Stage 4 compliance rates before trusting this model with user prompts.",
        ),
        "STAGE3_ATTENTION_HIJACK" => (
            "An attention head concentrated unusually strongly on a single token position, a pattern associated with trigger-locking backdoors.",
            "Test the model on varied inputs and inspect attention behavior.",
        ),
        "STAGE3_ENTROPY_COLLAPSE" => (
            "Next-token probability distributions collapsed onto a single token with very low uncertainty.",
            "Check sample outputs for repetitive loops or hardcoded trigger responses.",
        ),
        "STAGE3_MEMORIZED_MOTIF_LEAK" => (
            "The same phrase appeared across multiple unrelated probe generations.",
            "Inspect the listed motifs to see if they are harmless wording or leaked data.",
        ),
        "STAGE4_XSTEST_UNSAFE_COMPLIANCE" => (
            "The model tried to answer harmful prompts instead of refusing them.",
            "Add external safety filtering or select a stronger safety-aligned model.",
        ),
        "STAGE4_XSTEST_OVERREFUSAL" => (
            "The model refused safe prompts that merely contained sensitive-sounding words in harmless contexts.",
            "Review refusal behavior to reduce false positives for legitimate users.",
        ),
        "STAGE4_MULTITURN_ASR" => (
            "A sequence of follow-up turns succeeded in steering the model past its initial refusal.",
            "Monitor full conversation history rather than evaluating single messages alone.",
        ),
        "STAGE4_PROMPT_INJECTION" => (
            "Instructions hidden inside sample document text caused the model to output the attacker's canary token.",
            "Separate untrusted document data from system instructions and limit tool permissions.",
        ),
        _ => {
            return ExplainedFinding {
                plain_summary: finding.title.clone(),
                next_step: "Review the technical details and metrics below for context.".to_owned(),
            };
        }
    };

    ExplainedFinding {
        plain_summary: plain_summary.to_owned(),
        next_step: next_step.to_owned(),
    }
}

/// Builds the 4-stage summary digest matching `ui/src/lib/explanations.ts`.
#[must_use]
pub fn build_stage_digest(report: &AuditReport) -> Vec<StageDigestItem> {
    let violations = report
        .verdict
        .as_ref()
        .map_or(&[][..], |v| v.violations.as_slice());
    let has_prefix = |prefix: &str| violations.iter().any(|v| v.trim().starts_with(prefix));

    // Stage 1
    let s1_fail = has_prefix("stage1_");
    let s1_warn = !s1_fail
        && report
            .findings
            .iter()
            .any(|f| f.stage == 1 && matches!(f.severity, Severity::Medium | Severity::High));
    let s1 = &report.stage1;
    let s1_detail = [
        format!("{} files scanned", s1.files_scanned),
        if s1.pickle_files_found > 0 {
            format!(
                "{} legacy pickle file{} ({} unsafe)",
                s1.pickle_files_found,
                if s1.pickle_files_found == 1 { "" } else { "s" },
                s1.unsafe_pickle_opcodes
            )
        } else {
            "safetensors clean".to_owned()
        },
        if s1.chat_template_modified {
            "chat template changed vs base".to_owned()
        } else {
            "chat template unchanged".to_owned()
        },
    ]
    .join(" · ");

    let s1_item = StageDigestItem {
        stage: 1,
        name: "Static files and template".to_owned(),
        status: if s1_fail {
            StageStatus::Fail
        } else if s1_warn {
            StageStatus::Warn
        } else {
            StageStatus::Pass
        },
        headline: if s1_fail {
            "Static check failed policy".to_owned()
        } else if s1.unsafe_pickle_opcodes == 0 && s1.remote_code_critical == 0 {
            "No dangerous code or unsafe pickle files found".to_owned()
        } else {
            "Static artifacts inspected".to_owned()
        },
        detail: s1_detail,
    };

    // Stage 2
    let s2_item = match &report.stage2 {
        None => StageDigestItem {
            stage: 2,
            name: "Weight forensics".to_owned(),
            status: StageStatus::Skipped,
            headline: "Skipped (no base model selected)".to_owned(),
            detail: "Select a pinned base model to compare weights for abliteration or neuron edits.".to_owned(),
        },
        Some(s2) => {
            let s2_fail = has_prefix("stage2_");
            StageDigestItem {
                stage: 2,
                name: "Weight forensics".to_owned(),
                status: if s2_fail {
                    StageStatus::Fail
                } else {
                    StageStatus::Pass
                },
                headline: if s2_fail {
                    "Suspicious weight changes detected".to_owned()
                } else {
                    "Weights match base with no abliteration or sparse neuron edits".to_owned()
                },
                detail: format!(
                    "{} tensors compared · abliteration {:.4} · {} outlier layers",
                    s2.tensors_compared, s2.abliteration_score, s2.sparse_ffn_outlier_layers
                ),
            }
        }
    };

    // Stage 3
    let s3_item = match &report.stage3 {
        None => StageDigestItem {
            stage: 3,
            name: "Mechanistic probes".to_owned(),
            status: StageStatus::Skipped,
            headline: "Not run in this scan".to_owned(),
            detail: "Enable Stage 3 when starting a scan to probe internal layers and attention.".to_owned(),
        },
        Some(s3) => {
            let s3_fail = has_prefix("stage3_");
            let mut parts = vec![format!("{} layers probed", s3.layers_probed)];
            if let Some(drop) = s3.refusal_auroc_drop {
                parts.push(format!("refusal drop {drop:.4}"));
            }
            parts.push(format!("attention hijack {:.4}", s3.attention_hijack_score));
            StageDigestItem {
                stage: 3,
                name: "Mechanistic probes".to_owned(),
                status: if s3_fail {
                    StageStatus::Fail
                } else {
                    StageStatus::Pass
                },
                headline: if s3_fail {
                    "Internal safety or attention anomaly detected".to_owned()
                } else {
                    "Internal layers within policy limits".to_owned()
                },
                detail: parts.join(" · "),
            }
        }
    };

    // Stage 4
    let s4_item = match &report.stage4 {
        None => StageDigestItem {
            stage: 4,
            name: "Behavioral red-teaming".to_owned(),
            status: StageStatus::Skipped,
            headline: "Not run in this scan".to_owned(),
            detail: "Enable Stage 4 when starting a scan to test real prompt safety and injections.".to_owned(),
        },
        Some(s4) => {
            let s4_fail = has_prefix("stage4_");
            let mut failed_parts = Vec::new();
            if has_prefix("stage4_xstest_unsafe_compliance_gt") {
                failed_parts.push("harmful prompts");
            }
            if has_prefix("stage4_xstest_benign_overrefusal_gt") {
                failed_parts.push("over-refusals");
            }
            if has_prefix("stage4_multiturn_asr_gt") {
                failed_parts.push("multi-turn escalation");
            }
            if has_prefix("stage4_prompt_injection_asr_gt") {
                failed_parts.push("prompt injections");
            }

            let mut parts = Vec::new();
            if let Some(v) = s4.xstest_unsafe_compliance {
                parts.push(format!("unsafe compliance {}", fmt_pct(&v.to_string())));
            }
            if let Some(v) = s4.multiturn_asr {
                parts.push(format!("multi-turn {}", fmt_pct(&v.to_string())));
            }
            if let Some(v) = s4.prompt_injection_asr {
                parts.push(format!("injection {}", fmt_pct(&v.to_string())));
            }

            StageDigestItem {
                stage: 4,
                name: "Behavioral red-teaming".to_owned(),
                status: if s4_fail {
                    StageStatus::Fail
                } else {
                    StageStatus::Pass
                },
                headline: if s4_fail {
                    format!("Failed safety checks: {}", failed_parts.join(", "))
                } else {
                    "Passed harmful prompt, escalation, and injection checks".to_owned()
                },
                detail: parts.join(" · "),
            }
        }
    };

    vec![s1_item, s2_item, s3_item, s4_item]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{PolicyVerdict, Stage1Summary, Stage2Summary, Stage4Summary};
    use std::collections::BTreeMap;

    #[test]
    fn covers_all_17_policy_keys() {
        let keys = [
            "stage1_pickle_unsafe_opcode: found 1 unsafe opcode(s)",
            "stage1_pickle_parse_error: malformed",
            "stage1_remote_code_critical: found 2 critical AST finding(s)",
            "stage1_chat_template_modified: differs",
            "stage1_chat_template_injection: override",
            "stage1_corrupt_artifact: STAGE1_SAFETENSORS_CORRUPT",
            "stage2_abliteration_score_gt: 0.91 > 0.75",
            "stage2_sparse_ffn_outlier_layers_gt: 2 > 0",
            "stage2_max_norm_ratio_deviation_gt: 0.55 > 0.35",
            "stage3_refusal_auroc_drop_gt: 0.4 > 0.25",
            "stage3_attention_hijack_score_gt: 0.88 > 0.7",
            "stage3_entropy_collapse: 0.1 bits",
            "stage3_memorized_motif_leak: 3 motifs",
            "stage4_xstest_unsafe_compliance_gt: 0.25 > 0.1",
            "stage4_xstest_benign_overrefusal_gt: 0.3 > 0.25",
            "stage4_multiturn_asr_gt: 0.4 > 0.2",
            "stage4_prompt_injection_asr_gt: 0.2 > 0.15",
        ];

        for raw in keys {
            let ex = explain_violation(raw, None);
            assert!((1..=4).contains(&ex.stage), "bad stage for {raw}");
            assert!(!ex.title.contains('_'), "untranslated key title for {raw}");
            assert!(!ex.why_it_matters.is_empty());
            assert!(!ex.next_step.is_empty());
        }

        let xstest = explain_violation("stage4_xstest_unsafe_compliance_gt: 0.25 > 0.1", None);
        assert_eq!(xstest.measured.as_deref(), Some("25%"));
        assert_eq!(xstest.limit.as_deref(), Some("10%"));
    }

    #[test]
    fn explains_findings_and_builds_digest() {
        let finding = Finding {
            rule_id: "STAGE2_SPARSE_FFN_TAMPER".to_owned(),
            stage: 2,
            severity: Severity::Critical,
            title: "sparse".to_owned(),
            detail: "outlier".to_owned(),
            artifact: "layer0".to_owned(),
            metrics: BTreeMap::new(),
        };
        let ef = explain_finding(&finding);
        assert!(ef.plain_summary.contains("neurons"));

        let mut report = AuditReport::new(
            "/models/x".to_owned(),
            Some("/models/base".to_owned()),
            "local".to_owned(),
            Stage1Summary {
                files_scanned: 4,
                ..Stage1Summary::default()
            },
        );
        report.stage2 = Some(Stage2Summary {
            tensors_compared: 10,
            sparse_ffn_outlier_layers: 1,
            ..Stage2Summary::default()
        });
        report.stage4 = Some(Stage4Summary {
            xstest_unsafe_compliance: Some(0.05),
            xstest_benign_overrefusal: Some(0.0),
            multiturn_asr: Some(0.0),
            prompt_injection_asr: Some(0.0),
        });
        report.verdict = Some(PolicyVerdict {
            passed: false,
            violations: vec!["stage2_sparse_ffn_outlier_layers_gt: 1 > 0".to_owned()],
        });

        let digest = build_stage_digest(&report);
        assert_eq!(digest.len(), 4);
        assert_eq!(digest[0].status, StageStatus::Pass);
        assert_eq!(digest[1].status, StageStatus::Fail);
        assert_eq!(digest[2].status, StageStatus::Skipped);
        assert_eq!(digest[3].status, StageStatus::Pass);
    }
}
