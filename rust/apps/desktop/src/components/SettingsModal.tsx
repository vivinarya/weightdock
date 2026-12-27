import { useEffect, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  FolderOpen,
  Loader2,
  RefreshCw,
  Settings,
  X,
} from "lucide-react";
import { checkEnvironment, type EnvironmentStatus, type UserSettings } from "../lib/tauri";
import { cn } from "../lib/utils";
import { FlowButton } from "./ui/FlowButton";

interface SettingsModalProps {
  open: boolean;
  isFirstRun: boolean;
  initialSettings: UserSettings;
  onSave: (settings: UserSettings) => Promise<void>;
  onClose: () => void;
}

export function SettingsModal({
  open,
  isFirstRun,
  initialSettings,
  onSave,
  onClose,
}: SettingsModalProps) {
  const [modelsDir, setModelsDir] = useState(initialSettings.models_dir);
  const [reportsDir, setReportsDir] = useState(initialSettings.reports_dir);
  const [policyPath, setPolicyPath] = useState(initialSettings.policy_path ?? "");
  const [pythonPath, setPythonPath] = useState(initialSettings.python_path ?? "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [envStatus, setEnvStatus] = useState<EnvironmentStatus | null>(null);
  const [checkingEnv, setCheckingEnv] = useState(false);

  useEffect(() => {
    if (!open) return;
    setModelsDir(initialSettings.models_dir);
    setReportsDir(initialSettings.reports_dir);
    setPolicyPath(initialSettings.policy_path ?? "");
    setPythonPath(initialSettings.python_path ?? "");
    setError(null);
    void runEnvCheck();
  }, [open, initialSettings]);

  const runEnvCheck = async () => {
    setCheckingEnv(true);
    try {
      const status = await checkEnvironment();
      setEnvStatus(status);
    } catch {
      setEnvStatus(null);
    } finally {
      setCheckingEnv(false);
    }
  };

  if (!open) return null;

  const missingDeps: string[] = [];
  if (envStatus?.python_ok) {
    if (!envStatus.hf_hub_ok) missingDeps.push("huggingface_hub");
    if (!envStatus.torch_ok) missingDeps.push("torch");
    if (!envStatus.transformers_ok) missingDeps.push("transformers");
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await onSave({
        models_dir: modelsDir.trim(),
        reports_dir: reportsDir.trim(),
        policy_path: policyPath.trim() ? policyPath.trim() : null,
        python_path: pythonPath.trim() ? pythonPath.trim() : null,
        setup_completed: true,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="settings-modal-title"
    >
      <div className="flex max-h-[90vh] w-full max-w-[600px] flex-col overflow-hidden rounded-xl border hairline bg-pane shadow-2xl">
        <div className="flex items-center justify-between border-b hairline px-5 py-4">
          <div className="flex items-center gap-2.5">
            <Settings className="h-4 w-4 text-[#A5A6FF]" strokeWidth={1.75} />
            <div>
              <h2 id="settings-modal-title" className="text-[14px] font-medium text-ink-primary">
                {isFirstRun ? "Welcome to Weightdock — First-Time Setup" : "Workspace Settings"}
              </h2>
              <p className="text-[12px] text-ink-muted">
                {isFirstRun
                  ? "Confirm where local models and audit reports should be stored."
                  : "Stored in ~/.weightdock/settings.json"}
              </p>
            </div>
          </div>
          {!isFirstRun && (
            <button
              type="button"
              onClick={onClose}
              className="rounded-md p-1 text-ink-muted hover:bg-card hover:text-ink-primary cursor-pointer"
              aria-label="Close settings"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-1 flex-col gap-5 overflow-y-auto p-5">
          {/* Directories */}
          <div className="space-y-3">
            <div className="flex flex-col gap-1.5">
              <label htmlFor="settings-models-dir" className="flex items-center gap-1.5 text-[12px] text-ink-secondary">
                <FolderOpen className="h-3.5 w-3.5 text-ink-muted" />
                Models directory
              </label>
              <input
                id="settings-models-dir"
                type="text"
                value={modelsDir}
                onChange={(e) => setModelsDir(e.target.value)}
                required
                className="h-9 rounded-lg border hairline bg-canvas px-3 font-mono text-[12px] text-ink-primary focus:border-[#A5A6FF]/50 focus:outline-none"
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="settings-reports-dir" className="flex items-center gap-1.5 text-[12px] text-ink-secondary">
                <FolderOpen className="h-3.5 w-3.5 text-ink-muted" />
                Reports directory
              </label>
              <input
                id="settings-reports-dir"
                type="text"
                value={reportsDir}
                onChange={(e) => setReportsDir(e.target.value)}
                required
                className="h-9 rounded-lg border hairline bg-canvas px-3 font-mono text-[12px] text-ink-primary focus:border-[#A5A6FF]/50 focus:outline-none"
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="settings-policy-path" className="text-[12px] text-ink-secondary">
                Policy file <span className="text-ink-muted">(optional — leave blank for built-in defaults)</span>
              </label>
              <input
                id="settings-policy-path"
                type="text"
                value={policyPath}
                onChange={(e) => setPolicyPath(e.target.value)}
                placeholder="Built-in default policy"
                className="h-9 rounded-lg border hairline bg-canvas px-3 font-mono text-[12px] text-ink-primary placeholder:text-ink-muted focus:border-[#A5A6FF]/50 focus:outline-none"
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="settings-python-path" className="text-[12px] text-ink-secondary">
                Python executable <span className="text-ink-muted">(optional — auto-detected)</span>
              </label>
              <input
                id="settings-python-path"
                type="text"
                value={pythonPath}
                onChange={(e) => setPythonPath(e.target.value)}
                placeholder={envStatus?.python_path ?? "Auto-detect from .venv or PATH"}
                className="h-9 rounded-lg border hairline bg-canvas px-3 font-mono text-[12px] text-ink-primary placeholder:text-ink-muted focus:border-[#A5A6FF]/50 focus:outline-none"
              />
            </div>
          </div>

          {/* Environment Check */}
          <div className="rounded-lg border hairline bg-canvas p-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12px] font-medium text-ink-primary">Environment check</span>
              <button
                type="button"
                onClick={() => void runEnvCheck()}
                disabled={checkingEnv}
                className="inline-flex items-center gap-1 rounded-md border hairline bg-card px-2 py-1 text-[11px] text-ink-secondary hover:text-ink-primary cursor-pointer disabled:opacity-60"
              >
                <RefreshCw className={cn("h-3 w-3", checkingEnv && "animate-spin")} />
                Re-check
              </button>
            </div>

            <div className="mt-2.5 grid grid-cols-1 gap-1.5 text-[11.5px] sm:grid-cols-2">
              <EnvItem ok={true} label="Rust Engine (Stages 1–2)" detail="Ready" />
              {checkingEnv && !envStatus ? (
                <div className="flex items-center gap-1.5 text-ink-muted">
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-[#A5A6FF]" />
                  <span>Checking Python…</span>
                </div>
              ) : (
                <>
                  <EnvItem
                    ok={Boolean(envStatus?.python_ok)}
                    label="Python"
                    detail={
                      envStatus?.python_ok
                        ? `v${envStatus.python_version ?? "?"}`
                        : "Not found"
                    }
                  />
                  <EnvItem
                    ok={Boolean(envStatus?.hf_hub_ok)}
                    label="Hugging Face Pull"
                    detail={
                      envStatus?.hf_hub_ok
                        ? `v${envStatus.hf_hub_version ?? "?"}`
                        : "Missing"
                    }
                  />
                  <EnvItem
                    ok={Boolean(envStatus?.torch_ok && envStatus?.transformers_ok)}
                    label="PyTorch & Transformers"
                    detail={
                      envStatus?.torch_ok && envStatus?.transformers_ok
                        ? `${envStatus.cuda_available ? "CUDA" : "CPU"} ready`
                        : "Missing"
                    }
                  />
                </>
              )}
            </div>

            {envStatus && !envStatus.python_ok && (
              <p className="mt-2.5 rounded border border-warn/25 bg-warn/10 px-2.5 py-1.5 font-mono text-[11px] text-warn">
                Install Python 3.10+ to enable Hugging Face model pulls, Run Model, and Stages 3–4. Stages 1–2 work offline without Python.
              </p>
            )}

            {missingDeps.length > 0 && (
              <p className="mt-2.5 rounded border hairline bg-pane px-2.5 py-1.5 font-mono text-[11px] text-ink-secondary">
                Optional hint: <span className="text-ink-primary">pip install {missingDeps.join(" ")}</span>
              </p>
            )}
          </div>

          {error && (
            <div className="flex items-start gap-2 rounded-lg border border-fail/30 bg-fail/10 px-3 py-2 text-[12px] text-fail">
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            {!isFirstRun && (
              <button
                type="button"
                onClick={onClose}
                className="h-9 rounded-lg border hairline bg-card px-4 text-[12.5px] font-medium text-ink-secondary hover:text-ink-primary cursor-pointer"
              >
                Cancel
              </button>
            )}
            <FlowButton
              type="submit"
              disabled={saving}
              text={saving ? "Saving" : "Save settings"}
            />
          </div>
        </form>
      </div>
    </div>
  );
}

function EnvItem({ ok, label, detail }: { ok: boolean; label: string; detail: string }) {
  return (
    <div className="flex items-center justify-between gap-2 rounded border hairline bg-pane px-2.5 py-1.5">
      <div className="flex items-center gap-1.5 min-w-0">
        {ok ? (
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-pass" />
        ) : (
          <AlertCircle className="h-3.5 w-3.5 shrink-0 text-warn" />
        )}
        <span className="truncate text-ink-primary">{label}</span>
      </div>
      <span className={cn("shrink-0 font-mono text-[10.5px]", ok ? "text-pass" : "text-warn")}>
        {detail}
      </span>
    </div>
  );
}
