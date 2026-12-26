import { useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Loader2,
  ShieldAlert,
  SlidersHorizontal,
} from "lucide-react";
import type {
  AuditReport,
  ExplainedReport,
  InspectorTab,
  ModelInfo,
  ProgressEvent,
} from "../lib/types";
import { basename, buildCliCommand, cn } from "../lib/utils";

interface WalkthroughPaneProps {
  models: ModelInfo[];
  selectedModelPath: string;
  selectedBasePath: string;
  runStage3: boolean;
  runStage4: boolean;
  device: string;
  maxNewTokens: number;
  onChangeModelPath: (path: string) => void;
  onChangeBasePath: (path: string) => void;
  onChangeRunStage3: (v: boolean) => void;
  onChangeRunStage4: (v: boolean) => void;
  onChangeDevice: (v: string) => void;
  onChangeMaxNewTokens: (v: number) => void;
  report: AuditReport | null;
  explained: ExplainedReport | null;
  scanning: boolean;
  progress: ProgressEvent | null;
  scanError: string | null;
  onStartScan: () => void;
  onJumpTab: (tab: InspectorTab) => void;
  canLiveScan: boolean;
}

function computeActiveStep(scanning: boolean, progress: ProgressEvent | null, report: AuditReport | null): number {
  if (scanning) {
    return Math.min(4, Math.max(1, progress?.stage ?? 1));
  }
  if (!report) return 1;
  if (report.verdict && !report.verdict.passed) return 3;
  return 4;
}

const STEP_LABELS = [
  "Select model",
  "Run checks",
  "Review violations",
  "Export verdict",
];

export function WalkthroughPane({
  models,
  selectedModelPath,
  selectedBasePath,
  runStage3,
  runStage4,
  device,
  maxNewTokens,
  onChangeModelPath,
  onChangeBasePath,
  onChangeRunStage3,
  onChangeRunStage4,
  onChangeDevice,
  onChangeMaxNewTokens,
  report,
  explained,
  scanning,
  progress,
  scanError,
  onStartScan,
  onJumpTab,
  canLiveScan,
}: WalkthroughPaneProps) {
  const [copied, setCopied] = useState(false);
  const [showConfig, setShowConfig] = useState(true);

  const activeStep = computeActiveStep(scanning, progress, report);
  const violations = explained?.violations ?? [];
  const verdict = report?.verdict ?? null;

  const cliCommand = buildCliCommand({
    modelPath: selectedModelPath || report?.model_path || "demo_models/SmolLM2-135M-Instruct",
    basePath: selectedBasePath || report?.base_path || null,
    runStage3,
    runStage4,
    device,
    maxNewTokens,
  });

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(cliCommand);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Ignore clipboard permission errors in restricted contexts
    }
  };

  const hasReport = report !== null;
  const primaryLabel = scanning
    ? `Scanning stage ${progress?.stage || 1}`
    : hasReport && violations.length > 0 && !showConfig
      ? "View findings"
      : hasReport
        ? "Run full audit"
        : "Start full scan";

  const handlePrimaryClick = () => {
    if (scanning) return;
    if (hasReport && violations.length > 0 && !showConfig) {
      onJumpTab("findings");
      return;
    }
    onStartScan();
  };

  return (
    <aside
      aria-label="Guided audit walkthrough"
      className="flex h-full w-[330px] shrink-0 flex-col border-r hairline bg-pane"
    >
      {/* Header & Step indicator */}
      <div className="shrink-0 border-b hairline px-4 py-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="font-mono text-[11px] font-medium text-cyan-edge tabular-nums">
              STEP {activeStep}
            </span>
            <span className="text-[11px] text-ink-muted">of 4</span>
          </div>
          <button
            type="button"
            onClick={() => setShowConfig((v) => !v)}
            className={cn(
              "press-scale inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] font-medium",
              showConfig
                ? "border-[rgba(103,232,249,0.28)] bg-active-tree text-ink-primary"
                : "hairline bg-card text-ink-secondary hover:text-ink-primary",
            )}
            aria-expanded={showConfig}
          >
            <SlidersHorizontal className="h-3.5 w-3.5" strokeWidth={1.5} />
            <span>Scan setup</span>
          </button>
        </div>

        <h1 className="mt-1.5 text-[15px] font-medium text-ink-primary">
          {STEP_LABELS[activeStep - 1]}
        </h1>

        <div className="mt-2.5 flex gap-1" role="progressbar" aria-valuenow={activeStep} aria-valuemin={1} aria-valuemax={4}>
          {[1, 2, 3, 4].map((step) => (
            <div
              key={step}
              className={cn(
                "h-1 flex-1 rounded-[2px] transition-colors duration-200",
                step < activeStep
                  ? "bg-pass"
                  : step === activeStep
                    ? scanning
                      ? "bg-info"
                      : "bg-cyan-edge"
                    : "bg-[rgba(226,232,240,0.08)]",
              )}
            />
          ))}
        </div>
      </div>

      {/* Scrollable body */}
      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-4 py-4">
        {/* Scan configuration card */}
        {showConfig && (
          <section
            aria-label="Scan configuration"
            className="space-y-3 rounded-lg border hairline bg-card p-3"
          >
            <div className="space-y-1">
              <label htmlFor="candidate-model" className="block text-[11px] font-medium text-ink-secondary">
                Candidate model
              </label>
              {models.length > 0 ? (
                <select
                  id="candidate-model"
                  value={selectedModelPath}
                  onChange={(e) => onChangeModelPath(e.target.value)}
                  className="h-8 w-full rounded-md border hairline bg-[#0D1017] px-2.5 text-[12px] text-ink-primary transition-colors hover:border-[rgba(226,232,240,0.18)]"
                >
                  {models.map((m) => (
                    <option key={m.path} value={m.path}>
                      {m.name}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  id="candidate-model"
                  type="text"
                  value={selectedModelPath}
                  onChange={(e) => onChangeModelPath(e.target.value)}
                  placeholder="demo_models/SmolLM2-135M-Instruct"
                  className="h-8 w-full rounded-md border hairline bg-[#0D1017] px-2.5 font-mono text-[11px] text-ink-primary placeholder:text-ink-muted"
                />
              )}
            </div>

            <div className="space-y-1">
              <label htmlFor="base-model" className="block text-[11px] font-medium text-ink-secondary">
                Pinned base model (Stage 2 diff)
              </label>
              {models.length > 0 ? (
                <select
                  id="base-model"
                  value={selectedBasePath}
                  onChange={(e) => onChangeBasePath(e.target.value)}
                  className="h-8 w-full rounded-md border hairline bg-[#0D1017] px-2.5 text-[12px] text-ink-primary transition-colors hover:border-[rgba(226,232,240,0.18)]"
                >
                  <option value="">None (skip Stage 2 weight diff)</option>
                  {models.map((m) => (
                    <option key={m.path} value={m.path}>
                      {m.name}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  id="base-model"
                  type="text"
                  value={selectedBasePath}
                  onChange={(e) => onChangeBasePath(e.target.value)}
                  placeholder="Optional base model path"
                  className="h-8 w-full rounded-md border hairline bg-[#0D1017] px-2.5 font-mono text-[11px] text-ink-primary placeholder:text-ink-muted"
                />
              )}
            </div>

            <div className="grid grid-cols-2 gap-2 pt-0.5">
              <label className="flex cursor-pointer items-center gap-2 rounded-md border hairline bg-[#0D1017] px-2.5 py-1.5 text-[11px] text-ink-secondary transition-colors hover:text-ink-primary">
                <input
                  type="checkbox"
                  checked={runStage3}
                  onChange={(e) => onChangeRunStage3(e.target.checked)}
                  className="h-3.5 w-3.5 accent-[#67E8F9]"
                />
                <span>Stage 3 probes</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2 rounded-md border hairline bg-[#0D1017] px-2.5 py-1.5 text-[11px] text-ink-secondary transition-colors hover:text-ink-primary">
                <input
                  type="checkbox"
                  checked={runStage4}
                  onChange={(e) => onChangeRunStage4(e.target.checked)}
                  className="h-3.5 w-3.5 accent-[#67E8F9]"
                />
                <span>Stage 4 red-team</span>
              </label>
            </div>

            {(runStage3 || runStage4) && (
              <div className="grid grid-cols-2 gap-2">
                <div className="space-y-1">
                  <label htmlFor="scan-device" className="block text-[11px] text-ink-muted">
                    Device
                  </label>
                  <select
                    id="scan-device"
                    value={device}
                    onChange={(e) => onChangeDevice(e.target.value)}
                    className="h-7 w-full rounded-md border hairline bg-[#0D1017] px-2 font-mono text-[11px] text-ink-primary"
                  >
                    <option value="auto">auto</option>
                    <option value="cpu">cpu</option>
                    <option value="cuda">cuda</option>
                  </select>
                </div>
                <div className="space-y-1">
                  <label htmlFor="max-tokens" className="block text-[11px] text-ink-muted">
                    Max tokens
                  </label>
                  <input
                    id="max-tokens"
                    type="number"
                    min={8}
                    max={512}
                    step={8}
                    value={maxNewTokens}
                    onChange={(e) => onChangeMaxNewTokens(Number(e.target.value) || 48)}
                    className="h-7 w-full rounded-md border hairline bg-[#0D1017] px-2 font-mono text-[11px] text-ink-primary tabular-nums"
                  />
                </div>
              </div>
            )}
          </section>
        )}

        {/* Live plain-English status feed */}
        <section aria-label="Status feed" className="space-y-2">
          <h2 className="text-[11px] font-medium text-ink-muted">Status</h2>

          {scanError && (
            <div
              role="alert"
              className="rounded-lg border border-fail/30 bg-fail/10 px-3 py-2.5 text-[12px] text-fail"
            >
              {scanError}
            </div>
          )}

          {scanning ? (
            <div className="flex items-start gap-2.5 rounded-lg border border-info/25 bg-card p-3">
              <Loader2 className="scan-spin mt-0.5 h-4 w-4 shrink-0 text-info" strokeWidth={1.5} />
              <div className="min-w-0 space-y-0.5">
                <p className="text-[12px] font-medium text-ink-primary">
                  Running Stage {progress?.stage || 1}
                </p>
                <p className="text-[12px] text-ink-secondary">
                  {progress?.message || "Preparing static artifact inspection."}
                </p>
              </div>
            </div>
          ) : report ? (
            <div
              className={cn(
                "rounded-lg border p-3",
                verdict?.passed
                  ? "border-pass/25 bg-pass/[0.06]"
                  : "border-fail/25 bg-fail/[0.06]",
              )}
            >
              <div className="flex items-center gap-2">
                {verdict?.passed ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-pass" strokeWidth={1.5} />
                ) : (
                  <ShieldAlert className="h-4 w-4 shrink-0 text-fail" strokeWidth={1.5} />
                )}
                <p className="text-[12px] font-medium text-ink-primary">
                  {verdict?.passed
                    ? `${basename(report.model_path)} passed policy`
                    : `${basename(report.model_path)} failed ${violations.length} rule${violations.length === 1 ? "" : "s"}`}
                </p>
              </div>
              <p className="mt-1.5 text-[12px] text-ink-secondary">
                {verdict?.passed
                  ? "All executed checks stayed within policy thresholds. Inspect metrics or raw JSON before shipping."
                  : "Review each plain-English violation card below, then inspect the affected diffs and metrics."}
              </p>
            </div>
          ) : (
            <div className="rounded-lg border hairline bg-card p-3 text-[12px] text-ink-secondary">
              Choose a local model checkpoint above or select a saved report from the Explorer tree to inspect results.
            </div>
          )}
        </section>

        {/* Plain-English violation cards */}
        {violations.length > 0 && (
          <section aria-label="Policy violations" className="space-y-2.5">
            <div className="flex items-center justify-between">
              <h2 className="text-[11px] font-medium text-ink-muted">
                Policy violations
              </h2>
              <span className="font-mono text-[11px] text-fail tabular-nums">
                {violations.length}
              </span>
            </div>

            {violations.map((v, i) => (
              <article
                key={`${v.key}-${i}`}
                className="panel-reveal space-y-2.5 rounded-lg border hairline bg-card p-3"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-start gap-2">
                    <AlertTriangle
                      className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fail"
                      strokeWidth={1.5}
                    />
                    <h3 className="text-[12px] font-medium leading-snug text-ink-primary">
                      {v.title}
                    </h3>
                  </div>
                  <span className="shrink-0 rounded bg-[#0D1017] px-1.5 py-0.5 font-mono text-[10px] text-ink-muted tabular-nums">
                    S{v.stage}
                  </span>
                </div>

                <dl className="space-y-2 text-[11px] leading-relaxed">
                  <div>
                    <dt className="font-medium text-ink-muted">What happened</dt>
                    <dd className="mt-0.5 text-ink-secondary">{v.summary}</dd>
                  </div>
                  <div>
                    <dt className="font-medium text-ink-muted">Why it matters</dt>
                    <dd className="mt-0.5 text-ink-secondary">{v.why_it_matters}</dd>
                  </div>
                  <div>
                    <dt className="font-medium text-cyan-edge/90">Next step</dt>
                    <dd className="mt-0.5 text-ink-primary/90">{v.next_step}</dd>
                  </div>
                </dl>

                {v.measured && v.limit && (
                  <div className="flex items-center justify-between rounded border hairline bg-[#0D1017] px-2.5 py-1.5 font-mono text-[11px] tabular-nums">
                    <span className="text-ink-muted">Measured</span>
                    <span>
                      <span className="text-fail">{v.measured}</span>
                      <span className="text-ink-muted"> vs limit {v.limit}</span>
                    </span>
                  </div>
                )}
              </article>
            ))}
          </section>
        )}

        {/* Copyable CLI command snippet */}
        <section aria-label="CLI command" className="space-y-1.5">
          <div className="flex items-center justify-between">
            <h2 className="text-[11px] font-medium text-ink-muted">CLI command</h2>
            <button
              type="button"
              onClick={handleCopy}
              className="press-scale inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-ink-secondary hover:bg-card hover:text-ink-primary"
              aria-label="Copy CLI command"
            >
              {copied ? (
                <>
                  <Check className="h-3 w-3 text-pass" strokeWidth={1.75} />
                  <span className="text-pass">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" strokeWidth={1.5} />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>
          <pre className="overflow-x-auto rounded-lg border hairline bg-[#0D1017] px-3 py-2.5 font-mono text-[11px] leading-relaxed text-ink-secondary whitespace-pre-wrap break-all">
            {cliCommand}
          </pre>
        </section>
      </div>

      {/* Bottom primary CTA */}
      <div className="shrink-0 space-y-2 border-t hairline bg-pane p-4">
        <button
          type="button"
          onClick={handlePrimaryClick}
          disabled={scanning || (!selectedModelPath && !(hasReport && violations.length > 0 && !showConfig))}
          className={cn(
            "press-scale flex h-9 w-full items-center justify-center gap-2 rounded-md bg-cta px-4 text-[13px] font-medium text-cta-ink hover:bg-cta-hover disabled:cursor-not-allowed disabled:opacity-50",
          )}
        >
          <span>{primaryLabel}</span>
          <ArrowRight className="h-4 w-4" strokeWidth={1.75} />
        </button>
        {!canLiveScan && (
          <p className="text-center text-[11px] text-ink-muted">
            Browser preview mode. Run via Tauri for live scanning.
          </p>
        )}
      </div>
    </aside>
  );
}
