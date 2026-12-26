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

export interface PolicyConfig {
  policy_version?: string;
  fail_on: Record<string, boolean | number>;
}

export interface ReportSummary {
  name: string;
  timestamp: string;
  model_path: string;
  base_path: string | null;
  passed: boolean;
  violations_count: number;
  findings_count: number;
  stages: number[];
}

export interface ScanRequest {
  model_path: string;
  base_path: string | null;
  run_stage3: boolean;
  run_stage4: boolean;
  device: "auto" | "cpu" | "cuda";
  max_new_tokens: number;
}

export interface ScanEvent {
  stage?: number;
  status?: string;
  message?: string;
  ts?: string;
  type?: string;
  report_name?: string | null;
  error?: string | null;
}

export interface ScanJob {
  id: string;
  status: "queued" | "running" | "done" | "failed";
  params: ScanRequest;
  events: ScanEvent[];
  report_name: string | null;
  error: string | null;
  started_at: string;
  finished_at: string | null;
}

export interface HealthInfo {
  status: string;
  models_dir: string;
  reports_dir: string;
  active_job_id: string | null;
}
