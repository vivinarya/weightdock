import type {
  AuditReport,
  ExplainedReport,
  ModelInfo,
  PolicyConfig,
  ProgressEvent,
  ReportSummary,
  ScanCompleteEvent,
  ScanRequest,
  TerminalLineEvent,
} from "./types";
import { DEFAULT_POLICY_FALLBACK, explainReportLocal } from "./explanations";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    throw new Error(`${res.status} ${res.statusText}`);
  }
  return (await res.json()) as T;
}

export type BackendMode = "tauri" | "web-api" | "preview";

export async function listModels(): Promise<{ items: ModelInfo[]; mode: BackendMode }> {
  if (isTauriRuntime()) {
    const items = await tauriInvoke<ModelInfo[]>("list_models");
    return { items, mode: "tauri" };
  }
  try {
    const data = await fetchJson<ModelInfo[] | { models?: ModelInfo[] }>("/api/models");
    const items = Array.isArray(data) ? data : (data.models ?? []);
    return { items, mode: "web-api" };
  } catch {
    return { items: [], mode: "preview" };
  }
}

export async function listModelFiles(modelPath: string): Promise<string[]> {
  if (isTauriRuntime()) {
    return tauriInvoke<string[]>("list_model_files", { modelPath });
  }
  return [];
}

export async function readModelFile(path: string): Promise<string> {
  if (isTauriRuntime()) {
    return tauriInvoke<string>("read_model_file", { path });
  }
  return JSON.stringify(
    {
      note: "File inspection requires the Tauri desktop backend.",
      path,
    },
    null,
    2,
  );
}

export async function getPolicy(): Promise<PolicyConfig> {
  if (isTauriRuntime()) {
    return tauriInvoke<PolicyConfig>("get_policy");
  }
  try {
    return await fetchJson<PolicyConfig>("/api/policy");
  } catch {
    return DEFAULT_POLICY_FALLBACK;
  }
}

export async function listReports(): Promise<ReportSummary[]> {
  if (isTauriRuntime()) {
    return tauriInvoke<ReportSummary[]>("list_reports");
  }
  try {
    const data = await fetchJson<ReportSummary[] | { reports?: ReportSummary[] }>("/api/reports");
    return Array.isArray(data) ? data : (data.reports ?? []);
  } catch {
    return [];
  }
}

export async function getReport(name: string): Promise<AuditReport> {
  if (isTauriRuntime()) {
    return tauriInvoke<AuditReport>("get_report", { name });
  }
  return fetchJson<AuditReport>(`/api/reports/${encodeURIComponent(name)}`);
}

export async function explainReport(report: AuditReport): Promise<ExplainedReport> {
  if (isTauriRuntime()) {
    return tauriInvoke<ExplainedReport>("explain_report", { report });
  }
  return explainReportLocal(report);
}

export async function startScan(req: ScanRequest): Promise<{ accepted: boolean; model_name: string }> {
  if (isTauriRuntime()) {
    return tauriInvoke<{ accepted: boolean; model_name: string }>("start_scan", {
      modelPath: req.model_path,
      basePath: req.base_path,
      runStage3: req.run_stage3,
      runStage4: req.run_stage4,
      device: req.device,
      maxNewTokens: req.max_new_tokens,
    });
  }
  throw new Error(
    "Live scanning requires the Tauri desktop runtime. Use the CLI command or launch the desktop app.",
  );
}

export interface PullCompleteEvent {
  repo_id: string;
  path: string | null;
  ok: boolean;
  error: string | null;
}

export interface RunCompleteEvent {
  model_path: string;
  ok: boolean;
  response: string | null;
  error: string | null;
}

export async function pullModel(repoId: string, destName?: string): Promise<string> {
  if (isTauriRuntime()) {
    return tauriInvoke<string>("pull_model", {
      repoId,
      destName: destName ?? null,
    });
  }
  throw new Error("Pulling models requires the Weightdock desktop runtime.");
}

export async function runModelPrompt(req: {
  model_path: string;
  prompt: string;
  max_new_tokens?: number;
  device?: string;
}): Promise<string> {
  if (isTauriRuntime()) {
    return tauriInvoke<string>("run_model_prompt", {
      modelPath: req.model_path,
      prompt: req.prompt,
      maxNewTokens: req.max_new_tokens ?? null,
      device: req.device ?? null,
    });
  }
  throw new Error("Running models requires the Weightdock desktop runtime.");
}

export async function subscribeScanEvents(handlers: {
  onProgress: (ev: ProgressEvent) => void;
  onTerminalLine: (ev: TerminalLineEvent) => void;
  onComplete: (ev: ScanCompleteEvent) => void;
  onPullComplete?: (ev: PullCompleteEvent) => void;
  onRunComplete?: (ev: RunCompleteEvent) => void;
}): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  const { listen } = await import("@tauri-apps/api/event");
  const un1 = await listen<ProgressEvent>("scan-progress", (e) => handlers.onProgress(e.payload));
  const un2 = await listen<TerminalLineEvent>("terminal-line", (e) =>
    handlers.onTerminalLine(e.payload),
  );
  const un3 = await listen<ScanCompleteEvent>("scan-complete", (e) => handlers.onComplete(e.payload));
  const un4 = handlers.onPullComplete
    ? await listen<PullCompleteEvent>("pull-complete", (e) => handlers.onPullComplete!(e.payload))
    : () => {};
  const un5 = handlers.onRunComplete
    ? await listen<RunCompleteEvent>("run-complete", (e) => handlers.onRunComplete!(e.payload))
    : () => {};
  return () => {
    un1();
    un2();
    un3();
    un4();
    un5();
  };
}
