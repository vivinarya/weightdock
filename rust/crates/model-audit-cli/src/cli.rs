//! Command-line argument definitions for `model-audit-cli`.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

/// Native terminal CLI for `model-audit` model security and alignment auditing.
#[derive(Debug, Parser)]
#[command(
    name = "weightdock",
    version,
    about = "Weightdock — Model weights, under inspection. Scan, audit, and verify ML model checkpoints."
)]
pub struct Cli {
    /// Subcommand to execute (omit to open the interactive guided menu).
    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Device selector for Stage 3/4 Python bridge execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum DeviceArg {
    /// Automatically select CUDA if available, otherwise CPU.
    #[default]
    Auto,
    /// Force CPU execution.
    Cpu,
    /// Force CUDA execution.
    Cuda,
}

impl DeviceArg {
    /// Returns the lowercase string expected by `model_audit_core::AuditOptions`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Cpu => "cpu",
            Self::Cuda => "cuda",
        }
    }
}

/// Available CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run a model audit (Stages 1–4) and evaluate policy compliance.
    Scan {
        /// Path to the candidate model directory or single checkpoint file.
        model_path: PathBuf,

        /// Optional pinned base model directory for template and weight diffing.
        #[arg(long)]
        base: Option<PathBuf>,

        /// Optional path to a YAML or JSON policy file.
        #[arg(long)]
        policy: Option<PathBuf>,

        /// Run Stage 3 mechanistic activation probes via the Python bridge.
        #[arg(long)]
        stage3: bool,

        /// Run Stage 4 behavioral red-teaming via the Python bridge.
        #[arg(long)]
        stage4: bool,

        /// Execution device for Stage 3/4.
        #[arg(long, value_enum, default_value_t = DeviceArg::Auto)]
        device: DeviceArg,

        /// Maximum new tokens generated per prompt during Stage 4.
        #[arg(long, default_value_t = 48)]
        max_new_tokens: u32,

        /// Write the full JSON audit report to this path.
        #[arg(long)]
        json_out: Option<PathBuf>,

        /// Write a SARIF 2.1.0 report to this path.
        #[arg(long)]
        sarif_out: Option<PathBuf>,

        /// Path to Ed25519 PKCS8 private key PEM for signing an attestation (requires --attest-out).
        #[arg(long, requires = "attest_out")]
        sign_key: Option<PathBuf>,

        /// Write a signed Ed25519 attestation JSON to this path (requires --sign-key).
        #[arg(long, requires = "sign_key")]
        attest_out: Option<PathBuf>,
    },

    /// Display a saved AuditReport JSON with Daytona-styled summaries and explanations.
    Info {
        /// Path to a saved AuditReport JSON file.
        report_json: PathBuf,
    },

    /// List local candidate model directories with size and tokenizer config status.
    Models {
        /// Directory containing model subdirectories.
        #[arg(long, default_value = "demo_models")]
        dir: PathBuf,
    },

    /// Generate an Ed25519 keypair (PKCS8 private PEM and SPKI public PEM).
    Keygen {
        /// Output path for the private key PEM.
        #[arg(long = "priv")]
        priv_path: PathBuf,

        /// Output path for the public key PEM.
        #[arg(long = "pub")]
        pub_path: PathBuf,
    },

    /// Verify a signed Ed25519 attestation JSON against a public key PEM.
    Verify {
        /// Path to the signed attestation JSON file.
        attestation_json: PathBuf,

        /// Path to the Ed25519 SPKI public key PEM.
        #[arg(long = "pub")]
        pub_path: PathBuf,
    },

    /// Open the interactive guided menu (also launched when no subcommand is given).
    Menu,

    /// Pull a model checkpoint from Hugging Face and optionally run an audit.
    Pull {
        /// Hugging Face repository ID (e.g. HuggingFaceTB/SmolLM2-135M-Instruct).
        repo_id: String,

        /// Destination parent directory for downloaded models.
        #[arg(long, default_value = "demo_models")]
        dir: PathBuf,

        /// Optional custom local folder name.
        #[arg(long)]
        name: Option<String>,

        /// Immediately run a Stage 1 scan after downloading.
        #[arg(long)]
        scan: bool,
    },
}
