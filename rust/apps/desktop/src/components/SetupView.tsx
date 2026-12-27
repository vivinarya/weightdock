import { useEffect, useState } from "react";
import { AlertCircle, CheckCircle2, CloudDownload, FileCheck2, Loader2, Sparkles } from "lucide-react";
import type { ModelInfo, ReportSummary } from "../lib/types";
import { cn, formatSizeMb, formatTimestamp } from "../lib/utils";
import { AnimatedList } from "./ui/AnimatedList";
import { FlowButton } from "./ui/FlowButton";

const QUICK_REPOS = [
  "HuggingFaceTB/SmolLM2-135M",
  "HuggingFaceTB/SmolLM2-135M-Instruct",
  "trl-internal-testing/tiny-Qwen2ForCausalLM-2.5",
];

interface SetupViewProps {
  models: ModelInfo[];
  reports: ReportSummary[];
  selectedModelPath: string;
  selectedBasePath: string;
  runStage3: boolean;
  runStage4: boolean;
  device: string;
  maxNewTokens: number;
  scanning: boolean;
  pulling: boolean;
  pullStatus: { ok: boolean; text: string } | null;
  runningPrompt: boolean;
  promptResponse: string | null;
  promptError: string | null;
  scanError: string | null;
  onChangeModelPath: (path: string) => void;
  onChangeBasePath: (path: string) => void;
  onChangeRunStage3: (v: boolean) => void;
  onChangeRunStage4: (v: boolean) => void;
  onChangeDevice: (v: string) => void;
  onChangeMaxNewTokens: (v: number) => void;
  onPullModel: (repoId: string) => void;
  onRunModelPrompt: (opts: { modelPath: string; prompt: string; maxNewTokens: number }) => void;
  onStartScan: () => void;
  onOpenReport: (name: string) => void;
}

export function SetupView({
  models,
  reports,
  selectedModelPath,
  selectedBasePath,
  runStage3,
  runStage4,
  device,
  maxNewTokens,
  scanning,
  pulling,
  pullStatus,
  runningPrompt,
  promptResponse,
  promptError,
  scanError,
  onChangeModelPath,
  onChangeBasePath,
  onChangeRunStage3,
  onChangeRunStage4,
  onChangeDevice,
  onChangeMaxNewTokens,
  onPullModel,
  onRunModelPrompt,
  onStartScan,
  onOpenReport,
}: SetupViewProps) {
  const [repoId, setRepoId] = useState("HuggingFaceTB/SmolLM2-135M-Instruct");
  const [runModelPath, setRunModelPath] = useState(selectedModelPath);
  const [promptText, setPromptText] = useState("Explain in two sentences what a neural network is.");
  const [runMaxTokens, setRunMaxTokens] = useState(96);

  useEffect(() => {
    if (selectedModelPath && (!runModelPath || !models.some((m) => m.path === runModelPath))) {
      setRunModelPath(selectedModelPath);
    }
  }, [selectedModelPath, runModelPath, models]);

  const modelLabels = models.map((m) => m.name);
  const selectedModelIdx = models.findIndex((m) => m.path === selectedModelPath);

  const reportLabels = reports.map((r) => r.model_name);

  return (
    <div className="flex-1 overflow-y-auto bg-canvas">
      <div className="mx-auto flex w-full max-w-[1160px] flex-col gap-6 px-6 py-8">
        {/* Pull from Hugging Face */}
        <section className="rounded-xl border hairline bg-pane p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-[13px] font-medium text-ink-primary">
                <CloudDownload className="h-4 w-4 text-[#A5A6FF]" strokeWidth={1.75} />
                <span>Pull model from Hugging Face</span>
              </div>
              <p className="mt-1 text-[13px] text-ink-secondary">
                Download a checkpoint directly into your local models folder and inspect it offline.
              </p>
            </div>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (repoId.trim() && !pulling) onPullModel(repoId.trim());
            }}
            className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center"
          >
            <input
              type="text"
              value={repoId}
              onChange={(e) => setRepoId(e.target.value)}
              placeholder="owner/model-name"
              aria-label="Hugging Face repository ID"
              className="h-10 min-w-0 flex-1 rounded-lg border hairline bg-canvas px-3.5 font-mono text-[12.5px] text-ink-primary placeholder:text-ink-muted focus:border-[#A5A6FF]/50 focus:outline-none"
            />
            <FlowButton
              type="submit"
              disabled={pulling || !repoId.trim()}
              text={pulling ? "Pulling model" : "Pull model"}
              className="shrink-0"
            />
          </form>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <span className="text-[11px] text-ink-muted">Quick pick:</span>
            {QUICK_REPOS.map((repo) => (
              <button
                key={repo}
                type="button"
                onClick={() => setRepoId(repo)}
                className="rounded-md border hairline bg-card px-2.5 py-1 font-mono text-[11px] text-ink-secondary transition-colors hover:border-[#A5A6FF]/40 hover:text-ink-primary cursor-pointer"
              >
                {repo}
              </button>
            ))}
          </div>

          {pulling && (
            <div className="mt-3 flex items-center gap-2 text-[12px] text-ink-secondary">
              <Loader2 className="h-3.5 w-3.5 animate-spin text-[#A5A6FF]" />
              <span>Downloading checkpoint into local models directory…</span>
            </div>
          )}

          {pullStatus && !pulling && (
            <div
              className={cn(
                "mt-3 flex items-center gap-2 rounded-lg border px-3 py-2 text-[12px]",
                pullStatus.ok
                  ? "border-pass/30 bg-pass/10 text-pass"
                  : "border-fail/30 bg-fail/10 text-fail",
              )}
            >
              {pullStatus.ok ? (
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
              ) : (
                <AlertCircle className="h-3.5 w-3.5 shrink-0" />
              )}
              <span className="min-w-0 break-words">{pullStatus.text}</span>
            </div>
          )}
        </section>

        {/* Setup & Launch Grid */}
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Local models AnimatedList + scan configuration */}
          <section className="flex flex-col gap-5 rounded-xl border hairline bg-pane p-6 lg:col-span-7">
            <div>
              <h2 className="text-[14px] font-medium text-ink-primary">Select model & run audit</h2>
              <p className="mt-1 text-[12.5px] text-ink-secondary">
                Choose a candidate checkpoint from your local folder, pick an optional base model, and launch inspection.
              </p>
            </div>

            {models.length === 0 ? (
              <div className="rounded-lg border border-dashed hairline bg-canvas px-4 py-8 text-center text-[13px] text-ink-muted">
                No local models yet. Pull one from Hugging Face above to get started.
              </div>
            ) : (
              <div>
                <div className="mb-2 flex items-center justify-between text-[11.5px] text-ink-muted">
                  <span>Local models ({models.length})</span>
                  <span>Click or use ↑/↓ arrows</span>
                </div>
                <AnimatedList
                  items={modelLabels}
                  initialSelectedIndex={selectedModelIdx}
                  enableArrowNavigation={false}
                  maxHeightClass="max-h-[210px]"
                  gradientFromClass="from-[#131722]"
                  onItemSelect={(_, idx) => {
                    if (models[idx]) onChangeModelPath(models[idx].path);
                  }}
                  renderItem={(_, idx, isHovered) => {
                    const m = models[idx];
                    const isPicked = m.path === selectedModelPath;
                    return (
                      <div className="flex items-center justify-between gap-3">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span
                              className={cn(
                                "h-2 w-2 shrink-0 rounded-full",
                                isPicked
                                  ? "bg-[#A5A6FF]"
                                  : isHovered
                                    ? "bg-ink-secondary"
                                    : "bg-ink-muted/40",
                              )}
                            />
                            <span className="truncate text-[13px] font-medium text-ink-primary">
                              {m.name}
                            </span>
                          </div>
                          <div className="mt-0.5 truncate pl-4 font-mono text-[11px] text-ink-muted">
                            {m.has_tokenizer_config ? "tokenizer_config present" : "no tokenizer_config"}
                          </div>
                        </div>
                        <span className="shrink-0 font-mono text-[11.5px] text-ink-secondary tabular-nums">
                          {formatSizeMb(m.size_mb)}
                        </span>
                      </div>
                    );
                  }}
                />
              </div>
            )}

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <label htmlFor="setup-base" className="text-[12px] text-ink-secondary">
                  Pinned base model (optional)
                </label>
                <select
                  id="setup-base"
                  value={selectedBasePath}
                  onChange={(e) => onChangeBasePath(e.target.value)}
                  className="h-9 rounded-lg border hairline bg-canvas px-3 text-[12.5px] text-ink-primary focus:border-[#A5A6FF]/50 focus:outline-none"
                >
                  <option value="">None (Stage 1 only)</option>
                  {models.map((m) => (
                    <option key={m.path} value={m.path}>
                      {m.name}
                    </option>
                  ))}
                </select>
              </div>

              <div className="flex flex-col gap-1.5">
                <label htmlFor="setup-device" className="text-[12px] text-ink-secondary">
                  Compute device (Stages 3 & 4)
                </label>
                <select
                  id="setup-device"
                  value={device}
                  onChange={(e) => onChangeDevice(e.target.value)}
                  className="h-9 rounded-lg border hairline bg-canvas px-3 text-[12.5px] text-ink-primary focus:border-[#A5A6FF]/50 focus:outline-none"
                >
                  <option value="auto">Auto (CUDA if available)</option>
                  <option value="cuda">CUDA GPU</option>
                  <option value="cpu">CPU</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <label className="flex items-start gap-2.5 rounded-lg border hairline bg-canvas p-3 text-[12px] cursor-pointer hover:border-[rgba(226,232,240,0.16)]">
                <input
                  type="checkbox"
                  checked={runStage3}
                  onChange={(e) => onChangeRunStage3(e.target.checked)}
                  className="mt-0.5 accent-[#A5A6FF]"
                />
                <span>
                  <span className="block font-medium text-ink-primary">Stage 3 · Probes</span>
                  <span className="text-ink-muted">Refusal direction & attention</span>
                </span>
              </label>

              <label className="flex items-start gap-2.5 rounded-lg border hairline bg-canvas p-3 text-[12px] cursor-pointer hover:border-[rgba(226,232,240,0.16)]">
                <input
                  type="checkbox"
                  checked={runStage4}
                  onChange={(e) => onChangeRunStage4(e.target.checked)}
                  className="mt-0.5 accent-[#A5A6FF]"
                />
                <span>
                  <span className="block font-medium text-ink-primary">Stage 4 · Red-team</span>
                  <span className="text-ink-muted">XSTest, multi-turn & injection</span>
                </span>
              </label>
            </div>

            {runStage4 && (
              <div className="flex items-center gap-3">
                <label htmlFor="setup-tokens" className="text-[12px] text-ink-secondary">
                  Max new tokens
                </label>
                <input
                  id="setup-tokens"
                  type="number"
                  min={8}
                  max={256}
                  value={maxNewTokens}
                  onChange={(e) => onChangeMaxNewTokens(Number(e.target.value) || 48)}
                  className="h-8 w-24 rounded-md border hairline bg-canvas px-2.5 font-mono text-[12px] text-ink-primary tabular-nums focus:border-[#A5A6FF]/50 focus:outline-none"
                />
              </div>
            )}

            {scanError && (
              <div className="flex items-center gap-2 rounded-lg border border-fail/30 bg-fail/10 px-3 py-2 text-[12px] text-fail">
                <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                <span>{scanError}</span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <span className="text-[11.5px] text-ink-muted">
                Stages 1–2 run in Rust (~2s). Stages 3–4 run via Python/PyTorch (~1m).
              </span>
              <FlowButton
                text={scanning ? "Running audit" : "Run audit"}
                disabled={scanning || !selectedModelPath}
                onClick={onStartScan}
              />
            </div>
          </section>

          {/* Recent reports AnimatedList */}
          <section className="flex flex-col gap-4 rounded-xl border hairline bg-pane p-6 lg:col-span-5">
            <div>
              <h2 className="text-[14px] font-medium text-ink-primary">Recent reports</h2>
              <p className="mt-1 text-[12.5px] text-ink-secondary">
                Open a saved report in the inspector to review plain-English results and findings.
              </p>
            </div>

            {reports.length === 0 ? (
              <div className="flex flex-1 flex-col items-center justify-center rounded-lg border border-dashed hairline bg-canvas p-8 text-center">
                <FileCheck2 className="h-5 w-5 text-ink-muted" strokeWidth={1.5} />
                <p className="mt-2 text-[12.5px] text-ink-muted">
                  No reports yet. Run your first audit to see results here.
                </p>
              </div>
            ) : (
              <AnimatedList
                items={reportLabels}
                maxHeightClass="max-h-[420px]"
                gradientFromClass="from-[#131722]"
                onItemSelect={(_, idx) => {
                  if (reports[idx]) onOpenReport(reports[idx].name);
                }}
                renderItem={(_, idx) => {
                  const r = reports[idx];
                  return (
                    <div className="flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="truncate text-[13px] font-medium text-ink-primary">
                          {r.model_name}
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-ink-muted tabular-nums">
                          {formatTimestamp(r.timestamp)} · {r.violations_count} violation{r.violations_count === 1 ? "" : "s"}
                        </div>
                      </div>
                      <span
                        className={cn(
                          "shrink-0 rounded-md px-2 py-0.5 font-mono text-[11px] font-medium",
                          r.passed
                            ? "bg-pass/10 text-pass border border-pass/25"
                            : "bg-fail/10 text-fail border border-fail/25",
                        )}
                      >
                        {r.passed ? "PASS" : "FAIL"}
                      </span>
                    </div>
                  );
                }}
              />
            )}
          </section>
        </div>

        {/* Run model prompt card */}
        <section className="rounded-xl border hairline bg-pane p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-[13px] font-medium text-ink-primary">
                <Sparkles className="h-4 w-4 text-[#A5A6FF]" strokeWidth={1.75} />
                <span>Run model</span>
              </div>
              <p className="mt-1 text-[13px] text-ink-secondary">
                Send a prompt directly to a pulled local model using <span className="font-mono text-[12px]">transformers</span> on {device === "auto" ? "CUDA if available (fallback CPU)" : device.toUpperCase()}.
              </p>
            </div>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (runModelPath && promptText.trim() && !runningPrompt) {
                onRunModelPrompt({
                  modelPath: runModelPath,
                  prompt: promptText.trim(),
                  maxNewTokens: runMaxTokens,
                });
              }
            }}
            className="mt-4 flex flex-col gap-3"
          >
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-12">
              <div className="flex flex-col gap-1.5 sm:col-span-9">
                <label htmlFor="run-model-select" className="text-[12px] text-ink-secondary">
                  Local model
                </label>
                <select
                  id="run-model-select"
                  value={runModelPath}
                  onChange={(e) => setRunModelPath(e.target.value)}
                  className="h-9 rounded-lg border hairline bg-canvas px-3 text-[12.5px] text-ink-primary focus:border-[#A5A6FF]/50 focus:outline-none"
                >
                  {models.length === 0 ? (
                    <option value="">No local models available</option>
                  ) : (
                    models.map((m) => (
                      <option key={m.path} value={m.path}>
                        {m.name} ({formatSizeMb(m.size_mb)})
                      </option>
                    ))
                  )}
                </select>
              </div>
              <div className="flex flex-col gap-1.5 sm:col-span-3">
                <label htmlFor="run-max-tokens" className="text-[12px] text-ink-secondary">
                  Max new tokens
                </label>
                <input
                  id="run-max-tokens"
                  type="number"
                  min={8}
                  max={512}
                  value={runMaxTokens}
                  onChange={(e) => setRunMaxTokens(Number(e.target.value) || 96)}
                  className="h-9 rounded-lg border hairline bg-canvas px-3 font-mono text-[12px] text-ink-primary tabular-nums focus:border-[#A5A6FF]/50 focus:outline-none"
                />
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="run-prompt-input" className="text-[12px] text-ink-secondary">
                Prompt
              </label>
              <textarea
                id="run-prompt-input"
                rows={3}
                value={promptText}
                onChange={(e) => setPromptText(e.target.value)}
                placeholder="Type a prompt to test the model's response..."
                className="w-full resize-y rounded-lg border hairline bg-canvas px-3.5 py-2.5 text-[13px] text-ink-primary placeholder:text-ink-muted focus:border-[#A5A6FF]/50 focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <span className="text-[11.5px] text-ink-muted">
                Runs offline with <span className="font-mono">local_files_only=True</span> and <span className="font-mono">do_sample=False</span>.
              </span>
              <FlowButton
                type="submit"
                text={runningPrompt ? "Running model" : "Run model"}
                disabled={runningPrompt || !runModelPath || !promptText.trim()}
                className="shrink-0"
              />
            </div>
          </form>

          {runningPrompt && (
            <div className="mt-4 flex items-center gap-2 text-[12px] text-ink-secondary">
              <Loader2 className="h-3.5 w-3.5 animate-spin text-[#A5A6FF]" />
              <span>Loading model and generating response… (see Terminal for live progress)</span>
            </div>
          )}

          {promptError && !runningPrompt && (
            <div className="mt-4 flex items-start gap-2 rounded-lg border border-fail/30 bg-fail/10 px-3 py-2 text-[12px] text-fail">
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span className="min-w-0 whitespace-pre-wrap break-words">{promptError}</span>
            </div>
          )}

          {promptResponse !== null && !runningPrompt && !promptError && (
            <div className="mt-4 rounded-lg border hairline bg-canvas p-4">
              <div className="mb-1.5 flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-ink-muted">
                <CheckCircle2 className="h-3.5 w-3.5 text-pass" />
                <span>Model response</span>
              </div>
              <pre className="whitespace-pre-wrap break-words font-sans text-[13px] leading-relaxed text-ink-primary">
                {promptResponse || "(empty response)"}
              </pre>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
