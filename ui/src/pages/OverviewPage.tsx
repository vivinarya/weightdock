import { AlertTriangle, ArrowRight, CheckCircle2, Play, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { HealthInfo, ReportSummary } from "@/lib/types";
import { basename, formatTimestamp, pluralize } from "@/lib/utils";

export function OverviewPage() {
  const [reports, setReports] = useState<ReportSummary[] | null>(null);
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([api.reports(), api.health()])
      .then(([r, h]) => {
        if (!active) return;
        setReports(r);
        setHealth(h);
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : "Failed to load overview");
      });
    return () => {
      active = false;
    };
  }, []);

  const latest = reports?.[0] ?? null;
  const totalPassed = reports ? reports.filter((r) => r.passed).length : 0;
  const totalFailed = reports ? reports.length - totalPassed : 0;

  return (
    <div className="enter-rise flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-[22px] font-medium tracking-[-0.02em] text-[var(--text)]">
            Overview
          </h1>
          <p className="text-[13px] text-[var(--text-secondary)] mt-1">
            Static, weight forensic, mechanistic, and behavioral audits on local checkpoints
          </p>
        </div>
        <div className="flex items-center gap-2.5 flex-shrink-0">
          {health?.active_job_id && (
            <Link to={`/runs/${health.active_job_id}`}>
              <Button variant="secondary">
                <span className="h-2 w-2 rounded-full bg-[var(--info)]" />
                View running scan
              </Button>
            </Link>
          )}
          <Link to="/scan">
            <Button>
              <Play className="h-3.5 w-3.5" strokeWidth={1.8} />
              New scan
            </Button>
          </Link>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-[rgba(224,82,82,0.3)] bg-[var(--fail-soft)] px-4 py-3 text-[13px] text-[var(--fail)] flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Summary strip with reserved min-height to prevent layout shift */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card className="md:col-span-2 min-h-[124px]">
          <CardContent className="h-full flex flex-col justify-between gap-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12px] text-[var(--text-secondary)]">Latest verdict</span>
              {latest && (
                <Badge variant={latest.passed ? "pass" : "fail"}>
                  {latest.passed ? "PASS" : "FAIL"}
                </Badge>
              )}
            </div>
            {reports === null ? (
              <div className="h-10 w-48 rounded-md bg-[var(--surface-2)]" />
            ) : latest ? (
              <div className="flex flex-wrap items-end justify-between gap-3 min-w-0">
                <div className="min-w-0">
                  <div className="text-[18px] font-medium text-[var(--text)] truncate">
                    {basename(latest.model_path)}
                  </div>
                  <div className="text-[12px] font-mono-num text-[var(--text-muted)] mt-1">
                    {formatTimestamp(latest.timestamp)} · {pluralize(latest.violations_count, "violation")}
                  </div>
                </div>
                <Link to={`/reports/${encodeURIComponent(latest.name)}`}>
                  <Button variant="secondary" size="sm">
                    Open report
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Button>
                </Link>
              </div>
            ) : (
              <div className="text-[14px] text-[var(--text-muted)]">
                No scans yet. Start one to inspect a local model
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="min-h-[124px]">
          <CardContent className="h-full flex flex-col justify-between">
            <span className="text-[12px] text-[var(--text-secondary)]">Passed reports</span>
            <div className="text-[28px] font-medium font-mono-num leading-none text-[var(--pass)]">
              {reports === null ? "—" : totalPassed}
            </div>
            <span className="text-[12px] text-[var(--text-muted)]">
              {reports === null ? "Loading" : `of ${pluralize(reports.length, "report")}`}
            </span>
          </CardContent>
        </Card>

        <Card className="min-h-[124px]">
          <CardContent className="h-full flex flex-col justify-between">
            <span className="text-[12px] text-[var(--text-secondary)]">Failed reports</span>
            <div className="text-[28px] font-medium font-mono-num leading-none text-[var(--fail)]">
              {reports === null ? "—" : totalFailed}
            </div>
            <span className="text-[12px] text-[var(--text-muted)]">
              {reports === null ? "Loading" : `of ${pluralize(reports.length, "report")}`}
            </span>
          </CardContent>
        </Card>
      </div>

      {/* Recent reports table */}
      <Card>
        <CardHeader>
          <CardTitle>Recent reports</CardTitle>
          <Link
            to="/history"
            className="text-[12px] text-[var(--text-secondary)] hover:text-[var(--text)] transition-colors"
          >
            View all
          </Link>
        </CardHeader>
        <div className="overflow-x-auto">
          {reports === null ? (
            <div className="p-5 flex flex-col gap-3">
              {[0, 1, 2].map((i) => (
                <div key={i} className="h-10 rounded-md bg-[var(--surface-2)]" />
              ))}
            </div>
          ) : reports.length === 0 ? (
            <div className="p-10 text-center flex flex-col items-center gap-3">
              <ShieldAlert className="h-6 w-6 text-[var(--text-muted)]" strokeWidth={1.5} />
              <div className="text-[14px] text-[var(--text-secondary)]">
                No audit reports found in this workspace
              </div>
              <Link to="/scan">
                <Button variant="secondary" size="sm">
                  Start first scan
                </Button>
              </Link>
            </div>
          ) : (
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--border)] bg-[var(--surface-2)]/50 text-[12px] text-[var(--text-secondary)]">
                  <th className="py-2.5 px-5 font-medium">Verdict</th>
                  <th className="py-2.5 px-4 font-medium">Model</th>
                  <th className="py-2.5 px-4 font-medium">Base</th>
                  <th className="py-2.5 px-4 font-medium">Stages</th>
                  <th className="py-2.5 px-4 font-medium text-right">Violations</th>
                  <th className="py-2.5 px-5 font-medium text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {reports.slice(0, 8).map((r) => (
                  <tr
                    key={r.name}
                    className="border-b border-[var(--border)] last:border-b-0 row-hover text-[13px]"
                  >
                    <td className="py-3 px-5">
                      <Badge variant={r.passed ? "pass" : "fail"}>
                        {r.passed ? (
                          <CheckCircle2 className="h-3 w-3" />
                        ) : (
                          <AlertTriangle className="h-3 w-3" />
                        )}
                        {r.passed ? "PASS" : "FAIL"}
                      </Badge>
                    </td>
                    <td className="py-3 px-4 font-medium text-[var(--text)] min-w-0 max-w-[260px]">
                      <Link
                        to={`/reports/${encodeURIComponent(r.name)}`}
                        className="hover:underline truncate block"
                        title={r.model_path}
                      >
                        {basename(r.model_path)}
                      </Link>
                    </td>
                    <td className="py-3 px-4 text-[var(--text-secondary)] max-w-[220px] truncate" title={r.base_path ?? ""}>
                      {r.base_path ? basename(r.base_path) : "None"}
                    </td>
                    <td className="py-3 px-4 font-mono-num text-[var(--text-secondary)] whitespace-nowrap">
                      {r.stages.join(", ")}
                    </td>
                    <td className="py-3 px-4 text-right font-mono-num text-[var(--text)]">
                      {r.violations_count}
                    </td>
                    <td className="py-3 px-5 text-right font-mono-num text-[var(--text-muted)] whitespace-nowrap">
                      {formatTimestamp(r.timestamp)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </Card>
    </div>
  );
}
