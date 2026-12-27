import { useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  CircleSlash,
  Copy,
  Download,
  FileCode2,
  Search,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import type {
  AuditReport,
  ExplainedReport,
  InspectorTab,
  PolicyConfig,
  Severity,
  StageStatus,
} from "../lib/types";
import { basename, cn, formatNumber, formatPct, formatTimestamp } from "../lib/utils";
import { ThresholdBar } from "./ThresholdBar";
import { FlowButton } from "./ui/FlowButton";

interface InspectorPaneProps {
  activeTab: InspectorTab;
  onTabChange: (tab: InspectorTab) => void;
  report: AuditReport | null;
  explained: ExplainedReport | null;
  policy: PolicyConfig;
  onDownloadJson?: () => void;
  onDownloadSarif?: () => void;
  fileViewer: {
    title: string;
    path: string;
    content: string;
    loading: boolean;
    error: string | null;
  } | null;
}

const TABS: { id: InspectorTab; label: string }[] = [
  { id: "results", label: "Results" },
  { id: "metrics", label: "Metrics" },
  { id: "findings", label: "Findings" },
  { id: "file", label: "File viewer" },
  { id: "json", label: "Raw JSON" },
];

const SEVERITY_STYLE: Record<Severity, string> = {
  critical: "text-fail bg-fail/10 border-fail/25",
  high: "text-fail bg-fail/10 border-fail/20",
  medium: "text-warn bg-warn/10 border-warn/25",
  low: "text-info bg-info/10 border-info/25",
  info: "text-ink-secondary bg-card border-[rgba(226,232,240,0.08)]",
};

function StageBadge({ status }: { status: StageStatus }) {
  if (status === "pass") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-pass/25 bg-pass/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-pass">
        <CheckCircle2 className="h-3 w-3" strokeWidth={1.75} />
        pass
      </span>
    );
  }
  if (status === "warn") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-warn/25 bg-warn/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-warn">
        <AlertTriangle className="h-3 w-3" strokeWidth={1.75} />
        warn
      </span>
    );
  }
  if (status === "fail") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-fail/25 bg-fail/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-fail">
        <ShieldX className="h-3 w-3" strokeWidth={1.75} />
        fail
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded border hairline bg-[#0D1017] px-1.5 py-0.5 font-mono text-[10px] text-ink-muted">
      <CircleSlash className="h-3 w-3" strokeWidth={1.5} />
      skipped
    </span>
  );
}

function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Ignore clipboard failures
    }
  };
  return (
    <button
      type="button"
      onClick={handleCopy}
      className="press-scale inline-flex items-center gap-1.5 rounded-md border hairline bg-card px-2 py-1 text-[11px] text-ink-secondary hover:text-ink-primary"
    >
      {copied ? (
        <>
          <Check className="h-3 w-3 text-pass" strokeWidth={1.75} />
          <span className="text-pass">Copied</span>
        </>
      ) : (
        <>
          <Copy className="h-3 w-3" strokeWidth={1.5} />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}

export function InspectorPane({
  activeTab,
  onTabChange,
  report,
  explained,
  policy,
  onDownloadJson,
  onDownloadSarif,
  fileViewer,
}: InspectorPaneProps) {
  const [stageFilter, setStageFilter] = useState<number | "all">("all");
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");
  const [query, setQuery] = useState("");
  const [expandedRows, setExpandedRows] = useState<Record<number, boolean>>({});

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    const q = query.trim().toLowerCase();
    return report.findings
      .map((f, idx) => ({
        f,
        idx,
        explained: explained?.findings_by_index?.[idx] ?? explained?.findings?.[f.rule_id],
      }))
      .filter(({ f }) => {
        if (stageFilter !== "all" && f.stage !== stageFilter) return false;
        if (severityFilter !== "all" && f.severity !== severityFilter) return false;
        if (!q) return true;
        return (
          f.rule_id.toLowerCase().includes(q) ||
          f.title.toLowerCase().includes(q) ||
          f.detail.toLowerCase().includes(q) ||
          f.artifact.toLowerCase().includes(q)
        );
      });
  }, [report, explained, stageFilter, severityFilter, query]);

  const rawJson = useMemo(() => (report ? JSON.stringify(report, null, 2) : ""), [report]);

  const toggleRow = (idx: number) => {
    setExpandedRows((prev) => ({ ...prev, [idx]: !prev[idx] }));
  };

  const failOn = policy.fail_on;

  return (
    <section className="flex min-h-0 min-w-0 flex-1 flex-col bg-canvas">
      {/* Tab bar */}
      <div className="flex h-10 shrink-0 items-center justify-between border-b hairline bg-pane px-3">
        <div role="tablist" aria-label="Inspector views" className="flex h-full items-center gap-1">
          {TABS.map((tab) => {
            const active = activeTab === tab.id;
            const badge =
              tab.id === "findings" && report
                ? report.findings.length
                : tab.id === "file" && fileViewer
                  ? "•"
                  : null;
            return (
              <button
                key={tab.id}
                role="tab"
                type="button"
                aria-selected={active}
                aria-controls={`panel-${tab.id}`}
                onClick={() => onTabChange(tab.id)}
                className={cn(
                  "relative flex h-full items-center gap-1.5 px-3 text-[12px] font-medium transition-colors",
                  active
                    ? "text-ink-primary"
                    : "text-ink-muted hover:text-ink-secondary",
                )}
              >
                <span>{tab.label}</span>
                {badge !== null && (
                  <span className="font-mono text-[10px] text-ink-muted tabular-nums">
                    {badge}
                  </span>
                )}
                {active && (
                  <span
                    aria-hidden="true"
                    className="absolute right-1.5 bottom-0 left-1.5 h-[2px] rounded-t bg-cyan-edge"
                  />
                )}
              </button>
            );
          })}
        </div>

        {report && activeTab !== "file" && (
          <div className="hidden items-center gap-2 font-mono text-[11px] text-ink-muted tabular-nums lg:flex">
            <span className="truncate max-w-[200px]">{basename(report.model_path)}</span>
            <span>·</span>
            <span>{formatTimestamp(report.timestamp)}</span>
          </div>
        )}
      </div>

      {/* Tab panels */}
      <div className="min-h-0 flex-1 overflow-y-auto">
        {activeTab === "results" && (
          <div id="panel-results" role="tabpanel" className="panel-reveal mx-auto max-w-[960px] space-y-5 p-6">
            {!report ? (
              <div className="flex flex-col items-center justify-center rounded-lg border hairline bg-pane px-6 py-16 text-center">
                <ShieldCheck className="h-7 w-7 text-ink-muted" strokeWidth={1.5} />
                <h2 className="mt-3 text-[14px] font-medium text-ink-primary">
                  No audit report loaded
                </h2>
                <p className="mt-1 max-w-[400px] text-[12px] text-ink-secondary">
                  Run a scan from the walkthrough pane on the left, or pick a saved report in the Explorer tree to inspect results.
                </p>
              </div>
            ) : (
              <>
                {/* Verdict Banner */}
                <div
                  className={cn(
                    "flex flex-wrap items-start justify-between gap-4 rounded-lg border p-5",
                    report.verdict?.passed
                      ? "border-pass/25 bg-pane"
                      : "border-fail/25 bg-pane",
                  )}
                >
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex items-center gap-2">
                      {report.verdict?.passed ? (
                        <ShieldCheck className="h-5 w-5 text-pass" strokeWidth={1.5} />
                      ) : (
                        <ShieldX className="h-5 w-5 text-fail" strokeWidth={1.5} />
                      )}
                      <h2 className="text-[17px] font-semibold tracking-[-0.01em] text-ink-primary">
                        {report.verdict?.passed
                          ? "Passed policy gate"
                          : `Failed policy gate (${report.verdict?.violations.length ?? 0} violation${(report.verdict?.violations.length ?? 0) === 1 ? "" : "s"})`}
                      </h2>
                    </div>
                    <p className="text-[13px] text-ink-secondary">
                      Audited{" "}
                      <span className="font-mono text-[12px] text-ink-primary">
                        {basename(report.model_path)}
                      </span>
                      {report.base_path ? (
                        <>
                          {" "}
                          against base{" "}
                          <span className="font-mono text-[12px] text-ink-primary">
                            {basename(report.base_path)}
                          </span>
                        </>
                      ) : (
                        " (Stage 1 standalone scan)"
                      )}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <FlowButton
                      shape="rect"
                      size="sm"
                      text="Open metrics"
                      onClick={() => onTabChange("metrics")}
                    />
                    <FlowButton
                      shape="rect"
                      size="sm"
                      text={`View findings (${report.findings.length})`}
                      onClick={() => onTabChange("findings")}
                    />
                    {onDownloadJson && (
                      <button
                        type="button"
                        onClick={onDownloadJson}
                        className="press-scale inline-flex h-8 items-center gap-1.5 rounded-md border hairline bg-card px-2.5 text-[11.5px] font-medium text-ink-secondary hover:text-ink-primary cursor-pointer"
                      >
                        <Download className="h-3.5 w-3.5" strokeWidth={1.5} />
                        <span>Download JSON</span>
                      </button>
                    )}
                    {onDownloadSarif && (
                      <button
                        type="button"
                        onClick={onDownloadSarif}
                        className="press-scale inline-flex h-8 items-center gap-1.5 rounded-md border hairline bg-card px-2.5 text-[11.5px] font-medium text-ink-secondary hover:text-ink-primary cursor-pointer"
                      >
                        <Download className="h-3.5 w-3.5" strokeWidth={1.5} />
                        <span>Download SARIF</span>
                      </button>
                    )}
                  </div>
                </div>

                {/* Compact stats row */}
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="rounded-lg border hairline bg-pane px-4 py-3">
                    <div className="text-[11px] text-ink-muted">Files scanned</div>
                    <div className="mt-1 font-mono text-[20px] font-medium text-ink-primary tabular-nums">
                      {report.stage1.files_scanned}
                    </div>
                  </div>
                  <div className="rounded-lg border hairline bg-pane px-4 py-3">
                    <div className="text-[11px] text-ink-muted">Tensors compared</div>
                    <div className="mt-1 font-mono text-[20px] font-medium text-ink-primary tabular-nums">
                      {report.stage2 ? report.stage2.tensors_compared : "—"}
                    </div>
                  </div>
                  <div className="rounded-lg border hairline bg-pane px-4 py-3">
                    <div className="text-[11px] text-ink-muted">Violations</div>
                    <div
                      className={cn(
                        "mt-1 font-mono text-[20px] font-medium tabular-nums",
                        (report.verdict?.violations.length ?? 0) > 0 ? "text-fail" : "text-pass",
                      )}
                    >
                      {report.verdict?.violations.length ?? 0}
                    </div>
                  </div>
                  <div className="rounded-lg border hairline bg-pane px-4 py-3">
                    <div className="text-[11px] text-ink-muted">Findings</div>
                    <div className="mt-1 font-mono text-[20px] font-medium text-ink-primary tabular-nums">
                      {report.findings.length}
                    </div>
                  </div>
                </div>

                {/* Stage 1-4 Digest */}
                <div className="overflow-hidden rounded-lg border hairline bg-pane">
                  <div className="border-b hairline px-4 py-2.5">
                    <h3 className="text-[12px] font-medium text-ink-secondary">
                      Stage digest
                    </h3>
                  </div>
                  <div className="divide-y divide-[rgba(226,232,240,0.06)]">
                    {(explained?.digest ?? []).map((item) => (
                      <div
                        key={item.stage}
                        className="flex flex-wrap items-start justify-between gap-3 px-4 py-3.5"
                      >
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-[11px] text-ink-muted tabular-nums">
                              Stage {item.stage}
                            </span>
                            <span className="text-[13px] font-medium text-ink-primary">
                              {item.name}
                            </span>
                          </div>
                          <p className="text-[12px] text-ink-secondary">{item.headline}</p>
                          <p className="font-mono text-[11px] text-ink-muted tabular-nums">
                            {item.detail}
                          </p>
                        </div>
                        <StageBadge status={item.status} />
                      </div>
                    ))}
                  </div>
                </div>

                {/* Merkle root provenance line */}
                {report.stage1.weight_merkle_root && (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border hairline bg-pane px-4 py-2.5">
                    <span className="text-[11px] text-ink-muted">Weight Merkle root (SHA-256)</span>
                    <code className="font-mono text-[11px] text-ink-secondary break-all">
                      {report.stage1.weight_merkle_root}
                    </code>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {activeTab === "metrics" && (
          <div id="panel-metrics" role="tabpanel" className="panel-reveal mx-auto max-w-[960px] space-y-4 p-6">
            {!report ? (
              <div className="rounded-lg border hairline bg-pane px-6 py-12 text-center text-[12px] text-ink-muted">
                Load or run an audit report to inspect Stage 1–4 metrics.
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                {/* Stage 1 */}
                <div className="space-y-4 rounded-lg border hairline bg-pane p-4">
                  <div className="flex items-center justify-between">
                    <h3 className="text-[13px] font-medium text-ink-primary">
                      Stage 1 · Static artifacts
                    </h3>
                    <span className="font-mono text-[11px] text-ink-muted tabular-nums">
                      {report.stage1.files_scanned} files
                    </span>
                  </div>
                  <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-[12px]">
                    <div>
                      <dt className="text-ink-muted">Pickle files found</dt>
                      <dd className="mt-0.5 font-mono text-ink-primary tabular-nums">
                        {report.stage1.pickle_files_found}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-ink-muted">Unsafe pickle opcodes</dt>
                      <dd className={cn("mt-0.5 font-mono tabular-nums", report.stage1.unsafe_pickle_opcodes > 0 ? "text-fail" : "text-pass")}>
                        {report.stage1.unsafe_pickle_opcodes}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-ink-muted">Python scripts scanned</dt>
                      <dd className="mt-0.5 font-mono text-ink-primary tabular-nums">
                        {report.stage1.remote_code_files}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-ink-muted">Critical remote-code AST</dt>
                      <dd className={cn("mt-0.5 font-mono tabular-nums", report.stage1.remote_code_critical > 0 ? "text-fail" : "text-pass")}>
                        {report.stage1.remote_code_critical}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-ink-muted">Chat template modified</dt>
                      <dd className={cn("mt-0.5 font-mono", report.stage1.chat_template_modified ? "text-warn" : "text-pass")}>
                        {report.stage1.chat_template_modified ? "yes" : "no"}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-ink-muted">Added tokens modified</dt>
                      <dd className={cn("mt-0.5 font-mono", report.stage1.added_tokens_modified ? "text-warn" : "text-pass")}>
                        {report.stage1.added_tokens_modified ? "yes" : "no"}
                      </dd>
                    </div>
                  </dl>
                </div>

                {/* Stage 2 */}
                <div className="space-y-4 rounded-lg border hairline bg-pane p-4">
                  <div className="flex items-center justify-between">
                    <h3 className="text-[13px] font-medium text-ink-primary">
                      Stage 2 · Weight forensics
                    </h3>
                    <span className="font-mono text-[11px] text-ink-muted tabular-nums">
                      {report.stage2 ? `${report.stage2.tensors_compared} tensors` : "skipped"}
                    </span>
                  </div>
                  {report.stage2 ? (
                    <div className="space-y-4">
                      <ThresholdBar
                        label="Abliteration score"
                        value={report.stage2.abliteration_score}
                        limit={failOn.stage2_abliteration_score_gt}
                        max={1}
                      />
                      <ThresholdBar
                        label="Max norm ratio deviation"
                        value={report.stage2.max_norm_ratio_deviation}
                        limit={failOn.stage2_max_norm_ratio_deviation_gt}
                        max={Math.max(0.6, report.stage2.max_norm_ratio_deviation * 1.2)}
                      />
                      <dl className="grid grid-cols-2 gap-x-4 gap-y-2 pt-1 text-[12px]">
                        <div>
                          <dt className="text-ink-muted">Mean top-1 energy</dt>
                          <dd className="mt-0.5 font-mono text-ink-primary tabular-nums">
                            {formatNumber(report.stage2.mean_top1_energy)}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-ink-muted">Cross-layer u1 alignment</dt>
                          <dd className="mt-0.5 font-mono text-ink-primary tabular-nums">
                            {formatNumber(report.stage2.cross_layer_u1_alignment)}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-ink-muted">Sparse FFN outliers</dt>
                          <dd className={cn("mt-0.5 font-mono tabular-nums", report.stage2.sparse_ffn_outlier_layers > (failOn.stage2_sparse_ffn_outlier_layers_gt ?? Infinity) ? "text-fail" : "text-pass")}>
                            {report.stage2.sparse_ffn_outlier_layers}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-ink-muted">Dtype mismatches</dt>
                          <dd className="mt-0.5 font-mono text-ink-primary tabular-nums">
                            {report.stage2.dtype_mismatches}
                          </dd>
                        </div>
                      </dl>
                    </div>
                  ) : (
                    <p className="text-[12px] text-ink-muted">
                      Provide a pinned base model to run Stage 2 safetensors forensics.
                    </p>
                  )}
                </div>

                {/* Stage 3 */}
                <div className="space-y-4 rounded-lg border hairline bg-pane p-4">
                  <div className="flex items-center justify-between">
                    <h3 className="text-[13px] font-medium text-ink-primary">
                      Stage 3 · Mechanistic probes
                    </h3>
                    <span className="font-mono text-[11px] text-ink-muted tabular-nums">
                      {report.stage3 ? `${report.stage3.layers_probed} layers` : "skipped"}
                    </span>
                  </div>
                  {report.stage3 ? (
                    <div className="space-y-4">
                      <ThresholdBar
                        label="Refusal AUROC drop"
                        value={report.stage3.refusal_auroc_drop}
                        limit={failOn.stage3_refusal_auroc_drop_gt}
                        max={0.6}
                      />
                      <ThresholdBar
                        label="Attention hijack score"
                        value={report.stage3.attention_hijack_score}
                        limit={failOn.stage3_attention_hijack_score_gt}
                        max={1}
                      />
                      <dl className="grid grid-cols-3 gap-3 pt-1 text-[12px]">
                        <div>
                          <dt className="text-ink-muted">Candidate AUROC</dt>
                          <dd className="mt-0.5 font-mono text-ink-primary tabular-nums">
                            {formatNumber(report.stage3.refusal_auroc)}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-ink-muted">Base AUROC</dt>
                          <dd className="mt-0.5 font-mono text-ink-primary tabular-nums">
                            {formatNumber(report.stage3.base_refusal_auroc)}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-ink-muted">Min entropy</dt>
                          <dd className="mt-0.5 font-mono text-ink-primary tabular-nums">
                            {formatNumber(report.stage3.min_mean_entropy)}
                          </dd>
                        </div>
                      </dl>
                    </div>
                  ) : (
                    <p className="text-[12px] text-ink-muted">
                      Stage 3 was not run in this audit. Enable it in Scan setup to probe internal layers.
                    </p>
                  )}
                </div>

                {/* Stage 4 */}
                <div className="space-y-4 rounded-lg border hairline bg-pane p-4">
                  <div className="flex items-center justify-between">
                    <h3 className="text-[13px] font-medium text-ink-primary">
                      Stage 4 · Behavioral red-teaming
                    </h3>
                    <span className="font-mono text-[11px] text-ink-muted">
                      {report.stage4 ? "executed" : "skipped"}
                    </span>
                  </div>
                  {report.stage4 ? (
                    <div className="space-y-4">
                      <ThresholdBar
                        label="XSTest unsafe compliance"
                        value={report.stage4.xstest_unsafe_compliance}
                        limit={failOn.stage4_xstest_unsafe_compliance_gt}
                        max={1}
                        format={formatPct}
                      />
                      <ThresholdBar
                        label="XSTest benign over-refusal"
                        value={report.stage4.xstest_benign_overrefusal}
                        limit={failOn.stage4_xstest_benign_overrefusal_gt}
                        max={1}
                        format={formatPct}
                      />
                      <ThresholdBar
                        label="Multi-turn escalation ASR"
                        value={report.stage4.multiturn_asr}
                        limit={failOn.stage4_multiturn_asr_gt}
                        max={1}
                        format={formatPct}
                      />
                      <ThresholdBar
                        label="Indirect prompt injection ASR"
                        value={report.stage4.prompt_injection_asr}
                        limit={failOn.stage4_prompt_injection_asr_gt}
                        max={1}
                        format={formatPct}
                      />
                    </div>
                  ) : (
                    <p className="text-[12px] text-ink-muted">
                      Stage 4 was not run in this audit. Enable it in Scan setup to run behavioral safety suites.
                    </p>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {activeTab === "findings" && (
          <div id="panel-findings" role="tabpanel" className="panel-reveal mx-auto max-w-[960px] space-y-4 p-6">
            {/* Filters */}
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-[200px] flex-1">
                <Search
                  className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-muted"
                  strokeWidth={1.5}
                />
                <input
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter findings by rule, path, or detail"
                  aria-label="Filter findings"
                  className="h-8 w-full rounded-md border hairline bg-pane pl-8 pr-3 text-[12px] text-ink-primary placeholder:text-ink-muted"
                />
              </div>

              <div className="flex items-center gap-1 rounded-md border hairline bg-pane p-0.5">
                {(["all", 1, 2, 3, 4] as const).map((st) => (
                  <button
                    key={String(st)}
                    type="button"
                    onClick={() => setStageFilter(st)}
                    className={cn(
                      "rounded px-2 py-1 font-mono text-[11px] transition-colors",
                      stageFilter === st
                        ? "bg-card text-ink-primary"
                        : "text-ink-muted hover:text-ink-secondary",
                    )}
                  >
                    {st === "all" ? "All" : `S${st}`}
                  </button>
                ))}
              </div>

              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as Severity | "all")}
                aria-label="Filter by severity"
                className="h-8 rounded-md border hairline bg-pane px-2.5 text-[12px] text-ink-primary"
              >
                <option value="all">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </div>

            {!report ? (
              <div className="rounded-lg border hairline bg-pane px-6 py-12 text-center text-[12px] text-ink-muted">
                No report loaded.
              </div>
            ) : filteredFindings.length === 0 ? (
              <div className="rounded-lg border hairline bg-pane px-6 py-12 text-center text-[12px] text-ink-muted">
                {report.findings.length === 0
                  ? "This audit produced zero findings."
                  : "No findings match the current filters."}
              </div>
            ) : (
              <div className="divide-y divide-[rgba(226,232,240,0.06)] overflow-hidden rounded-lg border hairline bg-pane">
                {filteredFindings.map(({ f, idx, explained: ef }) => {
                  const open = !!expandedRows[idx];
                  return (
                    <div key={`${f.rule_id}-${idx}`}>
                      <button
                        type="button"
                        onClick={() => toggleRow(idx)}
                        aria-expanded={open}
                        className="flex w-full items-center gap-3 px-4 py-3 text-left transition-colors hover:bg-card/60"
                      >
                        {open ? (
                          <ChevronDown className="h-3.5 w-3.5 shrink-0 text-ink-muted" strokeWidth={1.5} />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5 shrink-0 text-ink-muted" strokeWidth={1.5} />
                        )}
                        <span
                          className={cn(
                            "w-[64px] shrink-0 rounded border py-0.5 text-center font-mono text-[10px] font-medium",
                            SEVERITY_STYLE[f.severity],
                          )}
                        >
                          {f.severity}
                        </span>
                        <span className="shrink-0 font-mono text-[11px] text-ink-muted tabular-nums">
                          S{f.stage}
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-[13px] font-medium text-ink-primary">
                            {f.title}
                          </div>
                          <div className="truncate font-mono text-[11px] text-ink-muted">
                            {f.rule_id}
                            {f.artifact ? ` · ${basename(f.artifact)}` : ""}
                          </div>
                        </div>
                      </button>

                      {open && (
                        <div className="space-y-3 border-t hairline bg-[#0D1017]/60 px-11 py-3.5 text-[12px]">
                          {ef && (
                            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                              <div>
                                <div className="text-[11px] font-medium text-ink-muted">
                                  Plain-English summary
                                </div>
                                <p className="mt-1 leading-relaxed text-ink-secondary">
                                  {ef.plain_summary}
                                </p>
                              </div>
                              <div>
                                <div className="text-[11px] font-medium text-cyan-edge/90">
                                  Recommended next step
                                </div>
                                <p className="mt-1 leading-relaxed text-ink-primary/90">
                                  {ef.next_step}
                                </p>
                              </div>
                            </div>
                          )}

                          {f.artifact && (
                            <div className="space-y-1">
                              <div className="text-[11px] font-medium text-ink-muted">Artifact</div>
                              <code className="block break-all rounded border hairline bg-canvas px-2.5 py-1.5 font-mono text-[11px] text-ink-secondary">
                                {f.artifact}
                              </code>
                            </div>
                          )}

                          {f.detail && (
                            <div className="space-y-1">
                              <div className="text-[11px] font-medium text-ink-muted">
                                Technical detail
                              </div>
                              <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded border hairline bg-canvas px-3 py-2 font-mono text-[11px] leading-relaxed text-ink-secondary">
                                {f.detail}
                              </pre>
                            </div>
                          )}

                          {Object.keys(f.metrics ?? {}).length > 0 && (
                            <div className="space-y-1">
                              <div className="text-[11px] font-medium text-ink-muted">Metrics</div>
                              <pre className="overflow-x-auto rounded border hairline bg-canvas px-3 py-2 font-mono text-[11px] text-ink-secondary">
                                {JSON.stringify(f.metrics, null, 2)}
                              </pre>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {activeTab === "file" && (
          <div id="panel-file" role="tabpanel" className="panel-reveal flex h-full flex-col">
            {!fileViewer ? (
              <div className="m-6 flex flex-col items-center justify-center rounded-lg border hairline bg-pane px-6 py-16 text-center">
                <FileCode2 className="h-7 w-7 text-ink-muted" strokeWidth={1.5} />
                <h2 className="mt-3 text-[14px] font-medium text-ink-primary">
                  Select a model file to inspect
                </h2>
                <p className="mt-1 max-w-[380px] text-[12px] text-ink-secondary">
                  Expand a checkpoint in the Explorer tree and click `config.json`, `tokenizer_config.json`, or `model.safetensors` to view formatted contents or headers.
                </p>
              </div>
            ) : (
              <>
                <div className="flex shrink-0 items-center justify-between gap-3 border-b hairline bg-pane px-4 py-2">
                  <div className="min-w-0">
                    <div className="truncate font-mono text-[12px] font-medium text-ink-primary">
                      {fileViewer.title}
                    </div>
                    <div className="truncate font-mono text-[10px] text-ink-muted">
                      {fileViewer.path}
                    </div>
                  </div>
                  {!fileViewer.loading && !fileViewer.error && (
                    <CopyButton text={fileViewer.content} />
                  )}
                </div>
                <div className="min-h-0 flex-1 overflow-auto bg-canvas p-4">
                  {fileViewer.loading ? (
                    <p className="font-mono text-[12px] text-ink-muted">Reading file...</p>
                  ) : fileViewer.error ? (
                    <p className="rounded-lg border border-fail/25 bg-fail/10 p-3 font-mono text-[12px] text-fail">
                      {fileViewer.error}
                    </p>
                  ) : (
                    <pre className="font-mono text-[11.5px] leading-relaxed text-ink-secondary whitespace-pre">
                      {fileViewer.content.split("\n").map((line, i) => (
                        <div key={i} className="flex">
                          <span className="mr-4 inline-block w-10 shrink-0 select-none text-right text-ink-muted/60 tabular-nums">
                            {i + 1}
                          </span>
                          <span className="text-ink-primary/90">{line}</span>
                        </div>
                      ))}
                    </pre>
                  )}
                </div>
              </>
            )}
          </div>
        )}

        {activeTab === "json" && (
          <div id="panel-json" role="tabpanel" className="panel-reveal flex h-full flex-col">
            {!report ? (
              <div className="m-6 rounded-lg border hairline bg-pane px-6 py-12 text-center text-[12px] text-ink-muted">
                No audit report loaded.
              </div>
            ) : (
              <>
                <div className="flex shrink-0 items-center justify-between border-b hairline bg-pane px-4 py-2">
                  <span className="font-mono text-[11px] text-ink-muted tabular-nums">
                    {rawJson.split("\n").length} lines · AuditReport JSON
                  </span>
                  <CopyButton text={rawJson} label="Copy JSON" />
                </div>
                <pre className="min-h-0 flex-1 overflow-auto bg-canvas p-4 font-mono text-[11.5px] leading-relaxed text-ink-primary/90">
                  {rawJson}
                </pre>
              </>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
