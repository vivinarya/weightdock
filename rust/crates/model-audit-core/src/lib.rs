//! Core library for `model-audit`: static scanning (Stage 1), streaming weight forensics
//! (Stage 2), policy evaluation, SARIF 2.1.0 export, Ed25519 attestations, plain-English
//! explanations, and the Python Stage 3/4 bridge.

pub mod attest;
pub mod bridge;
pub mod error;
pub mod explanations;
pub mod models;
pub mod policy;
pub mod runner;
pub mod safetensors_io;
pub mod sarif;
pub mod stage1;
pub mod stage2;

pub use attest::{
    canonical_json, generate_keypair, sign_attestation, verify_attestation, ATTESTATION_SCHEMA,
};
pub use bridge::{find_model_audit_bin, run_python_bridge, BridgeOptions};
pub use error::AuditError;
pub use explanations::{
    build_stage_digest, explain_finding, explain_violation, ExplainedFinding, ExplainedViolation,
    StageDigestItem, StageStatus,
};
pub use models::{
    AuditReport, Finding, ModelInfo, PolicyVerdict, ProgressEvent, Severity, Stage1Summary,
    Stage2Summary, Stage3Summary, Stage4Summary,
};
pub use policy::{
    evaluate_policy, load_policy, FailOnConfig, PolicyConfig, DEFAULT_POLICY, DEFAULT_POLICY_YAML,
};
pub use runner::{list_models, run_audit, AuditOptions};
pub use safetensors_io::{
    bf16_to_f32, compute_merkle_root, f16_to_f32, inspect_gguf_header, is_ignored_repo_path,
    iter_safetensors_files, sha256_file, DType, GgufHeader, SafetensorsReader, TensorInfo,
    IGNORED_DIRS,
};
pub use sarif::{to_sarif, write_sarif};
pub use stage1::{
    run_stage1, scan_chat_template, scan_pickle_bytes, scan_pickle_file, scan_python_file,
    scan_python_source, DANGEROUS_BUILTINS, DANGEROUS_MODULES, PICKLE_EXTENSIONS,
};
pub use stage2::run_stage2;
