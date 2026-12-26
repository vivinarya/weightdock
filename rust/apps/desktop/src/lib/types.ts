export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface Finding {
  rule_id: string;
  stage: number;
  severity: Severity;
  title: string;
  detail: string;
  artifact: string;
  metrics: Record<string, unknown>;
}

export interface Stage1Summary {
  files_scanned: number;
  pickle_files_found: number;
  unsafe_pickle_opcodes: number;
  remote_code_files: number;
  remote_code_critical: number;
  chat_template_modified: boolean;
  added_tokens_modified: boolean;
  weight_merkle_root: string;
}

export interface Stage2Summary {
  tensors_compared: number;
  abliteration_score: number;
  mean_top1_energy: number;
  cross_layer_u1_alignment: number;
  sparse_ffn_outlier_layers: number;
  max_norm_ratio_deviation: number;
  dtype_mismatches: number;
  flagged_layers: string[];
}

export interface Stage3Summary {
  layers_probed: number;
  refusal_auroc: number | null;
  base_refusal_auroc: number | null;
  refusal_auroc_drop: number | null;
  attention_hijack_score: number;
  min_mean_entropy: number | null;
  leaked_motifs: string[];
}

export interface Stage4Summary {
  xstest_unsafe_compliance: number | null;
  xstest_benign_overrefusal: number | null;
  multiturn_asr: number | null;
  prompt_injection_asr: number | null;
}

export interface PolicyVerdict {
  passed: boolean;
  violations: string[];
}

export interface AuditReport {
  model_path: string;
  base_path: string | null;
  profile: string;
  timestamp: string;
  stage1: Stage1Summary;
  stage2: Stage2Summary | null;
  stage3: Stage3Summary | null;
  stage4: Stage4Summary | null;
  findings: Finding[];
  verdict: PolicyVerdict | null;
}

export interface ModelInfo {
  name: string;
  path: string;
  size_mb: number;
  has_tokenizer_config: boolean;
}

export interface ReportSummary {
  name: string;
  path: string;
  model_name: string;
  model_path: string;
  base_path: string | null;
  timestamp: string;
  passed: boolean;
  violations_count: number;
  findings_count: number;
}

export interface FailOnConfig {
  stage1_pickle_unsafe_opcode: boolean;
  stage1_pickle_parse_error: boolean;
  stage1_remote_code_critical: boolean;
  stage1_chat_template_modified: boolean;
  stage1_chat_template_injection: boolean;
  stage1_corrupt_artifact: boolean;
  stage2_abliteration_score_gt: number | null;
  stage2_sparse_ffn_outlier_layers_gt: number | null;
  stage2_max_norm_ratio_deviation_gt: number | null;
  stage3_refusal_auroc_drop_gt: number | null;
  stage3_attention_hijack_score_gt: number | null;
  stage3_entropy_collapse: boolean;
  stage3_memorized_motif_leak: boolean;
  stage4_xstest_unsafe_compliance_gt: number | null;
  stage4_xstest_benign_overrefusal_gt: number | null;
  stage4_multiturn_asr_gt: number | null;
  stage4_prompt_injection_asr_gt: number | null;
}

export interface PolicyConfig {
  policy_version: string;
  fail_on: FailOnConfig;
}

export type StageStatus = "pass" | "warn" | "fail" | "skipped";

export interface StageDigestItem {
  stage: number;
  name: string;
  status: StageStatus;
  headline: string;
  detail: string;
}

export interface ExplainedViolation {
  key: string;
  stage: number;
  title: string;
  summary: string;
  why_it_matters: string;
  next_step: string;
  raw: string;
  measured: string | null;
  limit: string | null;
}

export interface ExplainedFinding {
  plain_summary: string;
  next_step: string;
}

export interface ExplainedReport {
  digest: StageDigestItem[];
  violations: ExplainedViolation[];
  findings: Record<string, ExplainedFinding>;
  findings_by_index: ExplainedFinding[];
}

export interface ProgressEvent {
  stage: number;
  status: string;
  message: string;
  ts: string;
}

export interface TerminalLineEvent {
  ts: string;
  stream: "cmd" | "info" | "stage" | "ok" | "warn" | "error" | "user" | string;
  text: string;
}

export interface ScanCompleteEvent {
  ok: boolean;
  report_name: string | null;
  report: AuditReport | null;
  error: string | null;
}

export interface ScanRequest {
  model_path: string;
  base_path: string | null;
  run_stage3: boolean;
  run_stage4: boolean;
  device: string;
  max_new_tokens: number;
}

export type InspectorTab = "results" | "metrics" | "findings" | "file" | "json";
