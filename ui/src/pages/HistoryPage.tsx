import { AlertTriangle, CheckCircle2, GitCompare } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { ReportSummary } from "@/lib/types";
import { basename, formatTimestamp } from "@/lib/utils";

export function HistoryPage() {
  const navigate = useNavigate();
  const [reports, setReports] = useState<ReportSummary[] | null>(null);
  const [selected, setSelected] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api
      .reports()
      .then((list) => {
        if (active) setReports(list);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load history");
      });
    return () => {
      active = false;
    };
  }, []);

  function toggleSelect(name: string) {
    setSelected((prev) => {
      if (prev.includes(name)) return prev.filter((n) => n !== name);
      if (prev.length >= 2) return [prev[1], name];
      return [...prev, name];
    });
  }

  function goCompare() {
    if (selected.length !== 2) return;
    navigate(`/compare?a=${encodeURIComponent(selected[0])}&b=${encodeURIComponent(selected[1])}`);
  }

  return (
    <div className="enter-rise flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-[22px] font-medium tracking-[-0.02em] text-[var(--text)]">
            History
          </h1>
          <p className="text-[13px] text-[var(--text-secondary)] mt-1">
            Select two reports to compare metrics side by side
          </p>
        </div>
        <Button
          variant={selected.length === 2 ? "default" : "secondary"}
          disabled={selected.length !== 2}
          onClick={goCompare}
        >
          <GitCompare className="h-3.5 w-3.5" />
          Compare reports ({selected.length}/2)
        </Button>
      </div>

      {error && (
        <div className="rounded-xl border border-[rgba(224,82,82,0.3)] bg-[var(--fail-soft)] px-4 py-3 text-[13px] text-[var(--fail)] flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <Card>
        <div className="overflow-x-auto">
          {reports === null ? (
            <div className="p-5 flex flex-col gap-3">
              {[0, 1, 2, 3].map((i) => (
                <div key={i} className="h-10 rounded-md bg-[var(--surface-2)]" />
              ))}
            </div>
          ) : reports.length === 0 ? (
            <div className="p-10 text-center text-[13px] text-[var(--text-muted)]">
              No saved reports yet
            </div>
          ) : (
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--border)] bg-[var(--surface-2)]/50 text-[12px] text-[var(--text-secondary)]">
                  <th className="w-12 py-2.5 pl-4" />
                  <th className="py-2.5 px-3 font-medium">Verdict</th>
                  <th className="py-2.5 px-4 font-medium">Model</th>
                  <th className="py-2.5 px-4 font-medium">Base</th>
                  <th className="py-2.5 px-4 font-medium">Stages</th>
                  <th className="py-2.5 px-4 font-medium text-right">Findings</th>
                  <th className="py-2.5 px-4 font-medium text-right">Violations</th>
                  <th className="py-2.5 px-5 font-medium text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {reports.map((r) => {
                  const checked = selected.includes(r.name);
                  return (
                    <tr
                      key={r.name}
                      className="border-b border-[var(--border)] last:border-b-0 row-hover text-[13px]"
                    >
                      <td className="py-3 pl-4">
                        <input
                          type="checkbox"
                          aria-label={`Select ${r.name} for comparison`}
                          checked={checked}
                          onChange={() => toggleSelect(r.name)}
                          className="accent-[#f4f5f7] cursor-pointer"
                        />
                      </td>
                      <td className="py-3 px-3">
                        <Badge variant={r.passed ? "pass" : "fail"}>
                          {r.passed ? (
                            <CheckCircle2 className="h-3 w-3" />
                          ) : (
                            <AlertTriangle className="h-3 w-3" />
                          )}
                          {r.passed ? "PASS" : "FAIL"}
                        </Badge>
                      </td>
                      <td className="py-3 px-4 font-medium text-[var(--text)] max-w-[260px]">
                        <Link
                          to={`/reports/${encodeURIComponent(r.name)}`}
                          className="hover:underline truncate block"
                          title={r.model_path}
                        >
                          {basename(r.model_path)}
                        </Link>
                      </td>
                      <td className="py-3 px-4 text-[var(--text-secondary)] max-w-[200px] truncate">
                        {r.base_path ? basename(r.base_path) : "None"}
                      </td>
                      <td className="py-3 px-4 font-mono-num text-[var(--text-secondary)] whitespace-nowrap">
                        {r.stages.join(", ")}
                      </td>
                      <td className="py-3 px-4 text-right font-mono-num text-[var(--text-secondary)]">
                        {r.findings_count}
                      </td>
                      <td className="py-3 px-4 text-right font-mono-num text-[var(--text)]">
                        {r.violations_count}
                      </td>
                      <td className="py-3 px-5 text-right font-mono-num text-[var(--text-muted)] whitespace-nowrap">
                        {formatTimestamp(r.timestamp)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </Card>
    </div>
  );
}
