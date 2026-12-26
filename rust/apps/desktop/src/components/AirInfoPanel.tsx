import { useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Sparkles,
} from "lucide-react";
import type { AuditReport, ExplainedReport, InspectorTab, PolicyConfig } from "../lib/types";
import { basename, cn, truncateMiddle } from "../lib/utils";
import { FlowButton } from "./ui/FlowButton";

interface AirInfoPanelProps {
  report: AuditReport | null;
  explained: ExplainedReport | null;
  policy: PolicyConfig;
  onJumpTab: (tab: InspectorTab) => void;
  onNewScan: () => void;
}

export function AirInfoPanel({
  report,
  explained,
  policy,
  onJumpTab,
  onNewScan,
}: AirInfoPanelProps) {
  const [openMeta, setOpenMeta] = useState(true);
  const [openPolicy, setOpenPolicy] = useState(false);
  const [copiedMerkle, setCopiedMerkle] = useState(false);

  const violations = explained?.violations ?? [];
  const passed = report?.verdict?.passed ?? false;

  const copyMerkle = () => {
    if (!report?.stage1.weight_merkle_root) return;
    navigator.clipboard?.writeText(report.stage1.weight_merkle_root).then(() => {
      setCopiedMerkle(true);
      setTimeout(() => setCopiedMerkle(false), 1500);
    });
  };

  return (
    <aside className="flex w-[340px] shrink-0 flex-col border-l hairline bg-pane overflow-hidden">
      <div className="flex h-10 shrink-0 items-center gap-2 border-b hairline px-4 text-[12px] font-medium text-ink-primary">
        <Sparkles className="h-3.5 w-3.5 text-[#A5A6FF]" strokeWidth={1.75} />
        <span>Guide &amp; Metadata</span>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-4 flex flex-col gap-4">
        {/* Suggested actions (Air-style prompt chips using FlowButton rect) */}
        <div>
          <div className="mb-2 text-[11px] font-medium text-ink-muted">Suggested actions</div>
          <div className="flex flex-wrap gap-1.5">
            <FlowButton shape="rect" size="sm" text="Inspect metrics" onClick={() => onJumpTab("metrics")} />
            <FlowButton shape="rect" size="sm" text="Review findings" onClick={() => onJumpTab("findings")} />
            <FlowButton shape="rect" size="sm" text="Raw JSON" onClick={() => onJumpTab("json")} />
            <FlowButton shape="rect" size="sm" text="New scan" onClick={onNewScan} />
          </div>
        </div>

        {/* Plain-English explanation feed */}
        {report && (
          <div className="flex flex-col gap-2.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-ink-muted">
                {passed ? "Verdict summary" : `Why it failed (${violations.length})`}
              </span>
            </div>

            {passed ? (
              <div className="rounded-lg border border-pass/25 bg-pass/10 p-3 text-[12.5px] text-ink-primary flex items-start gap-2">
                <CheckCircle2 className="h-4 w-4 text-pass shrink-0 mt-0.5" />
                <span>All policy checks passed for this checkpoint.</span>
              </div>
            ) : (
              violations.map((v, i) => (
                <div
                  key={`${v.key}-${i}`}
                  className="rounded-lg border hairline bg-canvas p-3 flex flex-col gap-2"
                >
                  <div className="flex items-start gap-2">
                    <AlertTriangle className="h-3.5 w-3.5 text-fail shrink-0 mt-0.5" />
                    <span className="text-[12.5px] font-medium text-ink-primary leading-snug">
                      {v.title}
                    </span>
                  </div>
                  <p className="m-0 text-[12px] text-ink-secondary leading-relaxed">
                    {v.summary}
                  </p>
                  <div className="rounded-md bg-pane border hairline p-2 text-[11.5px] text-ink-secondary leading-relaxed">
                    <span className="text-[#A5A6FF] font-medium">Next: </span>
                    {v.next_step}
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {/* Expandable metadata accordion */}
        {report && (
          <div className="rounded-lg border hairline bg-canvas overflow-hidden">
            <button
              type="button"
              onClick={() => setOpenMeta((v) => !v)}
              className="flex w-full items-center justify-between px-3 py-2.5 text-[12px] font-medium text-ink-primary hover:bg-card/60 cursor-pointer"
            >
              <span>Model metadata</span>
              {openMeta ? (
                <ChevronDown className="h-3.5 w-3.5 text-ink-muted" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-ink-muted" />
              )}
            </button>
            {openMeta && (
              <div className="border-t hairline px-3 py-2.5 flex flex-col gap-2 text-[11.5px] font-mono">
                <div className="flex justify-between gap-2">
                  <span className="text-ink-muted">Model</span>
                  <span className="text-ink-primary truncate">{basename(report.model_path)}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-ink-muted">Base</span>
                  <span className="text-ink-secondary truncate">
                    {report.base_path ? basename(report.base_path) : "none"}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-ink-muted">Files</span>
                  <span className="text-ink-primary tabular-nums">{report.stage1.files_scanned}</span>
                </div>
                <div className="flex items-center justify-between gap-2 pt-1 border-t hairline">
                  <span className="text-ink-muted truncate" title={report.stage1.weight_merkle_root}>
                    {truncateMiddle(report.stage1.weight_merkle_root, 18)}
                  </span>
                  <button
                    type="button"
                    onClick={copyMerkle}
                    className="inline-flex items-center gap-1 rounded border hairline bg-card px-1.5 py-0.5 text-[10.5px] text-ink-secondary hover:text-ink-primary cursor-pointer"
                  >
                    {copiedMerkle ? (
                      <Check className="h-3 w-3 text-pass" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    {copiedMerkle ? "Copied" : "Copy"}
                  </button>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Expandable policy accordion */}
        <div className="rounded-lg border hairline bg-canvas overflow-hidden">
          <button
            type="button"
            onClick={() => setOpenPolicy((v) => !v)}
            className="flex w-full items-center justify-between px-3 py-2.5 text-[12px] font-medium text-ink-primary hover:bg-card/60 cursor-pointer"
          >
            <span>Active policy rules</span>
            {openPolicy ? (
              <ChevronDown className="h-3.5 w-3.5 text-ink-muted" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5 text-ink-muted" />
            )}
          </button>
          {openPolicy && (
            <div className="border-t hairline px-3 py-2.5 flex flex-col gap-1.5 text-[11px] font-mono max-h-[200px] overflow-y-auto">
              {Object.entries(policy.fail_on ?? {}).map(([k, v]) => (
                <div key={k} className="flex justify-between gap-2">
                  <span className="text-ink-muted truncate" title={k}>
                    {k}
                  </span>
                  <span className={cn(v === true ? "text-pass" : "text-ink-secondary")}>
                    {String(v)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}
