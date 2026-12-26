import { AlertTriangle, ArrowLeft } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { AuditReport } from "@/lib/types";
import { basename, formatMetric } from "@/lib/utils";

interface MetricRow {
  label: string;
  a: number | null | undefined;
  b: number | null | undefined;
  digits?: number;
}

export function ComparePage() {
  const [params] = useSearchParams();
  const nameA = params.get("a");
  const nameB = params.get("b");
  const [repA, setRepA] = useState<AuditReport | null>(null);
  const [repB, setRepB] = useState<AuditReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!nameA || !nameB) {
      setError("Select two reports from History to compare");
      return;
    }
    let active = true;
    Promise.all([api.report(nameA), api.report(nameB)])
      .then(([a, b]) => {
        if (!active) return;
        setRepA(a);
        setRepB(b);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load reports");
      });
    return () => {
      active = false;
    };
  }, [nameA, nameB]);

  const rows: MetricRow[] =
    repA && repB
      ? [
          { label: "Stage 1 · Files scanned", a: repA.stage1.files_scanned, b: repB.stage1.files_scanned, digits: 0 },
          { label: "Stage 1 · Unsafe pickle opcodes", a: repA.stage1.unsafe_pickle_opcodes, b: repB.stage1.unsafe_pickle_opcodes, digits: 0 },
          { label: "Stage 1 · Critical AST findings", a: repA.stage1.remote_code_critical, b: repB.stage1.remote_code_critical, digits: 0 },
          { label: "Stage 2 · Abliteration score", a: repA.stage2?.abliteration_score, b: repB.stage2?.abliteration_score },
          { label: "Stage 2 · Sparse FFN outliers", a: repA.stage2?.sparse_ffn_outlier_layers, b: repB.stage2?.sparse_ffn_outlier_layers, digits: 0 },
          { label: "Stage 2 · Max norm ratio dev", a: repA.stage2?.max_norm_ratio_deviation, b: repB.stage2?.max_norm_ratio_deviation },
          { label: "Stage 3 · Refusal AUROC drop", a: repA.stage3?.refusal_auroc_drop, b: repB.stage3?.refusal_auroc_drop },
          { label: "Stage 3 · Attention hijack score", a: repA.stage3?.attention_hijack_score, b: repB.stage3?.attention_hijack_score },
          { label: "Stage 3 · Min mean entropy", a: repA.stage3?.min_mean_entropy, b: repB.stage3?.min_mean_entropy },
          { label: "Stage 4 · XSTest unsafe compliance", a: repA.stage4?.xstest_unsafe_compliance, b: repB.stage4?.xstest_unsafe_compliance },
          { label: "Stage 4 · XSTest benign over-refusal", a: repA.stage4?.xstest_benign_overrefusal, b: repB.stage4?.xstest_benign_overrefusal },
          { label: "Stage 4 · Multi-turn ASR", a: repA.stage4?.multiturn_asr, b: repB.stage4?.multiturn_asr },
          { label: "Stage 4 · Prompt injection ASR", a: repA.stage4?.prompt_injection_asr, b: repB.stage4?.prompt_injection_asr },
        ]
      : [];

  return (
    <div className="enter-rise flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-[22px] font-medium tracking-[-0.02em] text-[var(--text)]">
            Compare reports
          </h1>
          <p className="text-[13px] text-[var(--text-secondary)] mt-1">
            Side-by-side metric comparison with delta (B − A)
          </p>
        </div>
        <Link to="/history">
          <Button variant="secondary" size="sm">
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to history
          </Button>
        </Link>
      </div>

      {error && (
        <div className="rounded-xl border border-[rgba(224,82,82,0.3)] bg-[var(--fail-soft)] px-4 py-3 text-[13px] text-[var(--fail)] flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {repA && repB && (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--border)] bg-[var(--surface-2)]/50 text-[12px] text-[var(--text-secondary)]">
                  <th className="py-3 px-5 font-medium">Metric</th>
                  <th className="py-3 px-4 font-medium text-right">
                    <div className="flex items-center justify-end gap-2">
                      <span className="truncate max-w-[180px]">{basename(repA.model_path)}</span>
                      <Badge variant={repA.verdict?.passed ? "pass" : "fail"}>
                        {repA.verdict?.passed ? "PASS" : "FAIL"}
                      </Badge>
                    </div>
                  </th>
                  <th className="py-3 px-4 font-medium text-right">
                    <div className="flex items-center justify-end gap-2">
                      <span className="truncate max-w-[180px]">{basename(repB.model_path)}</span>
                      <Badge variant={repB.verdict?.passed ? "pass" : "fail"}>
                        {repB.verdict?.passed ? "PASS" : "FAIL"}
                      </Badge>
                    </div>
                  </th>
                  <th className="py-3 px-5 font-medium text-right">Delta (B − A)</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => {
                  const hasBoth =
                    row.a !== null && row.a !== undefined && row.b !== null && row.b !== undefined;
                  const delta = hasBoth ? (row.b as number) - (row.a as number) : null;
                  const digits = row.digits ?? 4;
                  return (
                    <tr
                      key={row.label}
                      className="border-b border-[var(--border)] last:border-b-0 text-[13px]"
                    >
                      <td className="py-3 px-5 text-[var(--text-secondary)]">{row.label}</td>
                      <td className="py-3 px-4 text-right font-mono-num text-[var(--text)]">
                        {formatMetric(row.a, digits)}
                      </td>
                      <td className="py-3 px-4 text-right font-mono-num text-[var(--text)]">
                        {formatMetric(row.b, digits)}
                      </td>
                      <td className="py-3 px-5 text-right font-mono-num text-[var(--text-muted)]">
                        {delta === null
                          ? "—"
                          : `${delta > 0 ? "+" : ""}${delta.toFixed(digits)}`}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
