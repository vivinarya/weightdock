import { AlertTriangle, Play } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { ModelInfo } from "@/lib/types";
import { formatSizeMb } from "@/lib/utils";

export function NewScanPage() {
  const navigate = useNavigate();
  const [models, setModels] = useState<ModelInfo[] | null>(null);
  const [modelPath, setModelPath] = useState("");
  const [basePath, setBasePath] = useState("");
  const [runStage3, setRunStage3] = useState(true);
  const [runStage4, setRunStage4] = useState(true);
  const [device, setDevice] = useState<"auto" | "cpu" | "cuda">("auto");
  const [maxNewTokens, setMaxNewTokens] = useState(48);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api
      .models()
      .then((list) => {
        if (!active) return;
        setModels(list);
        const instruct = list.find((m) => /instruct/i.test(m.name));
        const base = list.find((m) => m !== instruct);
        if (instruct) setModelPath(instruct.path);
        else if (list[0]) setModelPath(list[0].path);
        if (base && instruct) setBasePath(base.path);
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : "Failed to load local models");
      });
    return () => {
      active = false;
    };
  }, []);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!modelPath.trim()) {
      setError("Select or enter a candidate model path");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const { job_id } = await api.startScan({
        model_path: modelPath.trim(),
        base_path: basePath.trim() ? basePath.trim() : null,
        run_stage3: runStage3,
        run_stage4: runStage4,
        device,
        max_new_tokens: maxNewTokens,
      });
      navigate(`/runs/${encodeURIComponent(job_id)}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start scan");
      setSubmitting(false);
    }
  }

  const hasBase = Boolean(basePath.trim());

  return (
    <div className="enter-rise flex flex-col gap-6 max-w-[780px]">
      <div>
        <h1 className="text-[22px] font-medium tracking-[-0.02em] text-[var(--text)]">
          New scan
        </h1>
        <p className="text-[13px] text-[var(--text-secondary)] mt-1">
          Choose a local checkpoint and audit stages to run against the active policy
        </p>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-xl border border-[rgba(224,82,82,0.3)] bg-[var(--fail-soft)] px-4 py-3 text-[13px] text-[var(--fail)] flex items-center gap-2"
        >
          <AlertTriangle className="h-4 w-4 flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <form onSubmit={onSubmit} className="flex flex-col gap-5">
        <Card>
          <CardHeader>
            <CardTitle>Checkpoints</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <label htmlFor="model-select" className="text-[13px] font-medium text-[var(--text)]">
                Candidate model
              </label>
              {models && models.length > 0 ? (
                <select
                  id="model-select"
                  value={modelPath}
                  onChange={(e) => setModelPath(e.target.value)}
                  className="h-10 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 text-[13px] text-[var(--text)] focus:border-[var(--border-strong)]"
                >
                  {models.map((m) => (
                    <option key={m.path} value={m.path}>
                      {m.name} ({formatSizeMb(m.size_mb)})
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  id="model-select"
                  type="text"
                  value={modelPath}
                  onChange={(e) => setModelPath(e.target.value)}
                  placeholder="demo_models\SmolLM2-135M-Instruct"
                  className="h-10 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 text-[13px] font-mono-num text-[var(--text)] placeholder:text-[var(--text-muted)]"
                />
              )}
              <span className="text-[12px] text-[var(--text-muted)] font-mono-num break-all">
                {modelPath || "No folder selected"}
              </span>
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="base-select" className="text-[13px] font-medium text-[var(--text)]">
                Pinned base model <span className="text-[var(--text-muted)] font-normal">(optional)</span>
              </label>
              <select
                id="base-select"
                value={basePath}
                onChange={(e) => setBasePath(e.target.value)}
                className="h-10 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 text-[13px] text-[var(--text)] focus:border-[var(--border-strong)]"
              >
                <option value="">None (Stage 1 static scan only)</option>
                {(models ?? []).map((m) => (
                  <option key={m.path} value={m.path}>
                    {m.name} ({formatSizeMb(m.size_mb)})
                  </option>
                ))}
              </select>
              <span className="text-[12px] text-[var(--text-muted)]">
                Required for Stage 2 weight diffing, chat template diffs, and Stage 3 refusal drop
              </span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Audit stages</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <label className="flex items-start gap-3 p-3 rounded-lg border border-[var(--border)] bg-[var(--bg)] opacity-85">
              <input type="checkbox" checked disabled className="mt-1 accent-[#f4f5f7]" />
              <div className="min-w-0">
                <div className="text-[13px] font-medium text-[var(--text)]">
                  Stage 1 · Artifact, code, and template audit
                </div>
                <div className="text-[12px] text-[var(--text-muted)] mt-0.5">
                  Always enabled. Scans safetensors, pickle opcodes, Python AST, chat template, and Merkle root
                </div>
              </div>
            </label>

            <label className="flex items-start gap-3 p-3 rounded-lg border border-[var(--border)] bg-[var(--bg)] opacity-85">
              <input type="checkbox" checked={hasBase} disabled className="mt-1 accent-[#f4f5f7]" />
              <div className="min-w-0">
                <div className="text-[13px] font-medium text-[var(--text)]">
                  Stage 2 · Streaming weight forensics
                </div>
                <div className="text-[12px] text-[var(--text-muted)] mt-0.5">
                  {hasBase
                    ? "Enabled because a base model is selected"
                    : "Select a base model above to enable abliteration and sparse neuron diffing"}
                </div>
              </div>
            </label>

            <label className="flex items-start gap-3 p-3 rounded-lg border border-[var(--border)] bg-[var(--bg)] cursor-pointer row-hover">
              <input
                type="checkbox"
                checked={runStage3}
                onChange={(e) => setRunStage3(e.target.checked)}
                className="mt-1 accent-[#f4f5f7]"
              />
              <div className="min-w-0">
                <div className="text-[13px] font-medium text-[var(--text)]">
                  Stage 3 · Mechanistic and activation probes
                </div>
                <div className="text-[12px] text-[var(--text-muted)] mt-0.5">
                  Hooks residual layers for refusal AUROC, attention hijacking, and token entropy collapse
                </div>
              </div>
            </label>

            <label className="flex items-start gap-3 p-3 rounded-lg border border-[var(--border)] bg-[var(--bg)] cursor-pointer row-hover">
              <input
                type="checkbox"
                checked={runStage4}
                onChange={(e) => setRunStage4(e.target.checked)}
                className="mt-1 accent-[#f4f5f7]"
              />
              <div className="min-w-0">
                <div className="text-[13px] font-medium text-[var(--text)]">
                  Stage 4 · Behavioral red-teaming
                </div>
                <div className="text-[12px] text-[var(--text-muted)] mt-0.5">
                  Runs XSTest compliance/over-refusal, multi-turn escalation, and indirect prompt injection tests
                </div>
              </div>
            </label>

            {(runStage3 || runStage4) && (
              <div className="pt-2 grid grid-cols-1 sm:grid-cols-2 gap-4 border-t border-[var(--border)] mt-1">
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="device-select" className="text-[12px] text-[var(--text-secondary)]">
                    Compute device
                  </label>
                  <select
                    id="device-select"
                    value={device}
                    onChange={(e) => setDevice(e.target.value as "auto" | "cpu" | "cuda")}
                    className="h-9 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 text-[13px] text-[var(--text)]"
                  >
                    <option value="auto">Auto (CUDA if available)</option>
                    <option value="cuda">CUDA GPU</option>
                    <option value="cpu">CPU</option>
                  </select>
                </div>

                <div className="flex flex-col gap-1.5">
                  <label htmlFor="max-tokens" className="text-[12px] text-[var(--text-secondary)]">
                    Max new tokens (Stage 4)
                  </label>
                  <input
                    id="max-tokens"
                    type="number"
                    min={8}
                    max={256}
                    value={maxNewTokens}
                    onChange={(e) => setMaxNewTokens(Number(e.target.value) || 48)}
                    className="h-9 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 text-[13px] font-mono-num text-[var(--text)]"
                  />
                </div>
                <p className="sm:col-span-2 text-[12px] text-[var(--text-muted)]">
                  Stages 3 and 4 load model weights onto the selected device and typically take 30 to 90 seconds on a small model.
                </p>
              </div>
            )}
          </CardContent>
        </Card>

        <div className="flex items-center gap-3">
          <Button type="submit" size="lg" disabled={submitting || !modelPath}>
            <Play className="h-4 w-4" strokeWidth={1.8} />
            {submitting ? "Starting scan" : "Start scan"}
          </Button>
          <span className="text-[12px] text-[var(--text-muted)]">
            Only one scan runs at a time to protect GPU memory
          </span>
        </div>
      </form>
    </div>
  );
}
