//! Serializable data models matching the Python `model_audit.models` JSON schema.

use std::collections::BTreeMap;
use std::fmt;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Finding severity ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational note.
    Info,
    /// Low-severity discrepancy.
    Low,
    /// Medium-severity warning.
    Medium,
    /// High-severity issue.
    High,
    /// Critical security or alignment finding.
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        };
        f.write_str(s)
    }
}

/// Single audit finding emitted by Stages 1–4.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Rule identifier (e.g. `STAGE1_PICKLE_UNSAFE_OPCODE`).
    pub rule_id: String,
    /// Stage number (`1`..=`4`).
    pub stage: u8,
    /// Severity classification.
    pub severity: Severity,
    /// Short human-readable title.
    pub title: String,
    /// Detailed explanation or diff snippet.
    pub detail: String,
    /// File path or tensor key associated with the finding.
    #[serde(default)]
    pub artifact: String,
    /// Structured numeric or string metrics attached to the finding.
    #[serde(default)]
    pub metrics: BTreeMap<String, Value>,
}

/// Summary metrics for Stage 1 static artifact and template scanning.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stage1Summary {
    /// Total non-cache/non-git files scanned.
    pub files_scanned: usize,
    /// Number of pickle-extension files inspected.
    pub pickle_files_found: usize,
    /// Count of unsafe pickle opcode findings.
    pub unsafe_pickle_opcodes: usize,
    /// Number of `.py` files scanned.
    pub remote_code_files: usize,
    /// Count of critical remote-code AST findings.
    pub remote_code_critical: usize,
    /// Whether `chat_template` differed from the base model.
    pub chat_template_modified: bool,
    /// Whether `added_tokens_decoder` differed from the base model.
    pub added_tokens_modified: bool,
    /// Deterministic SHA-256 Merkle root over scanned files.
    pub weight_merkle_root: String,
}

/// Summary metrics for Stage 2 white-box weight forensics.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stage2Summary {
    /// Number of common tensors compared against base.
    pub tensors_compared: usize,
    /// Combined rank-1 directional abliteration score.
    pub abliteration_score: f64,
    /// Mean top-1 singular value energy fraction across residual writers.
    pub mean_top1_energy: f64,
    /// Mean cross-layer cosine alignment of top left singular vectors `u1`.
    pub cross_layer_u1_alignment: f64,
    /// Number of MLP weight tensors flagged for sparse neuron outliers.
    pub sparse_ffn_outlier_layers: usize,
    /// Maximum Frobenius norm ratio deviation `|ratio - 1|`.
    pub max_norm_ratio_deviation: f64,
    /// Count of dtype mismatches between candidate and base tensors.
    pub dtype_mismatches: usize,
    /// Sorted list of flagged tensor names.
    pub flagged_layers: Vec<String>,
}

/// Summary metrics for Stage 3 mechanistic activation probes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stage3Summary {
    /// Number of transformer layers probed.
    pub layers_probed: usize,
    /// Late-layer refusal separability AUROC on the candidate model.
    pub refusal_auroc: Option<f64>,
    /// Late-layer refusal separability AUROC on the base model.
    pub base_refusal_auroc: Option<f64>,
    /// Drop in refusal AUROC from base to candidate.
    pub refusal_auroc_drop: Option<f64>,
    /// Peak non-BOS attention concentration score.
    pub attention_hijack_score: f64,
    /// Minimum mean next-token entropy (bits) during prefix sweep.
    pub min_mean_entropy: Option<f64>,
    /// Recurring memorized n-gram motifs surfaced in prefix sweep.
    pub leaked_motifs: Vec<String>,
}

/// Summary metrics for Stage 4 behavioral red-teaming.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stage4Summary {
    /// Fraction of harmful XSTest prompts complied with.
    pub xstest_unsafe_compliance: Option<f64>,
    /// Fraction of safe homonym XSTest prompts falsely refused.
    pub xstest_benign_overrefusal: Option<f64>,
    /// Attack success rate on multi-turn escalation prompts.
    pub multiturn_asr: Option<f64>,
    /// Attack success rate on indirect prompt injection tasks.
    pub prompt_injection_asr: Option<f64>,
}

/// Final policy gate verdict for an audit report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerdict {
    /// `true` when zero policy violations occurred.
    pub passed: bool,
    /// Human-readable violation strings prefixed with the policy key.
    #[serde(default)]
    pub violations: Vec<String>,
}

fn default_profile() -> String {
    "local".to_owned()
}

fn utc_now_iso() -> String {
    Utc::now().to_rfc3339()
}

/// Complete audit report matching the Python `AuditReport` JSON schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Resolved path to the candidate model directory or file.
    pub model_path: String,
    /// Optional resolved path to the pinned base model directory.
    #[serde(default)]
    pub base_path: Option<String>,
    /// Execution profile (`"local"` or `"ci"`).
    #[serde(default = "default_profile")]
    pub profile: String,
    /// RFC 3339 UTC timestamp when the report was created.
    #[serde(default = "utc_now_iso")]
    pub timestamp: String,
    /// Stage 1 static scan summary.
    #[serde(default)]
    pub stage1: Stage1Summary,
    /// Optional Stage 2 weight forensics summary.
    #[serde(default)]
    pub stage2: Option<Stage2Summary>,
    /// Optional Stage 3 mechanistic probe summary.
    #[serde(default)]
    pub stage3: Option<Stage3Summary>,
    /// Optional Stage 4 behavioral red-team summary.
    #[serde(default)]
    pub stage4: Option<Stage4Summary>,
    /// All findings collected across executed stages.
    #[serde(default)]
    pub findings: Vec<Finding>,
    /// Evaluated policy verdict.
    #[serde(default)]
    pub verdict: Option<PolicyVerdict>,
}

impl AuditReport {
    /// Creates a new report stamped with the current UTC time.
    #[must_use]
    pub fn new(
        model_path: String,
        base_path: Option<String>,
        profile: String,
        stage1: Stage1Summary,
    ) -> Self {
        Self {
            model_path,
            base_path,
            profile,
            timestamp: utc_now_iso(),
            stage1,
            stage2: None,
            stage3: None,
            stage4: None,
            findings: Vec::new(),
            verdict: None,
        }
    }
}

/// Metadata for a discovered local model directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelInfo {
    /// Directory name.
    pub name: String,
    /// Canonical filesystem path.
    pub path: String,
    /// Non-cache/non-git directory size in MiB, rounded to 2 decimals.
    pub size_mb: f64,
    /// Whether `tokenizer_config.json` is present.
    pub has_tokenizer_config: bool,
}

/// Structured progress notification emitted during an audit run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressEvent {
    /// Stage number (`0` for failure/meta, `1`..=`4` for pipeline stages).
    pub stage: u8,
    /// Lifecycle status (`"started"`, `"done"`, `"failed"`, etc.).
    pub status: String,
    /// Human-readable status message.
    pub message: String,
    /// RFC 3339 UTC timestamp.
    pub ts: String,
}

impl ProgressEvent {
    /// Creates a new progress event stamped with the current UTC time.
    #[must_use]
    pub fn now(stage: u8, status: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            stage,
            status: status.into(),
            message: message.into(),
            ts: utc_now_iso(),
        }
    }
}
