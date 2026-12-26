import { AlertTriangle, ArrowRight, CheckCircle2, Circle, Loader2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { ScanEvent, ScanJob } from "@/lib/types";
import { basename, formatElapsed, formatTimestamp } from "@/lib/utils";

const STAGE_META = [
  { num: 1, label: "Stage 1 · Static artifacts and template" },
  { num: 2, label: "Stage 2 · Weight forensics" },
  { num: 3, label: "Stage 3 · Mechanistic probes" },
  { num: 4, label: "Stage 4 · Behavioral red-teaming" },
];

export function LiveRunPage() {
  const { jobId } = useParams<{ jobId: string }>();
  const navigate = useNavigate();
  const [job, setJob] = useState<ScanJob | null>(null);
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [finalState, setFinalState] = useState<{
    status: string;
    report_name: string | null;
    error: string | null;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [, setTick] = useState(0);

  useEffect(() => {
    if (!jobId) return;
    let cancelled = false;
    api
      .scan(jobId)
      .then((data) => {
        if (cancelled) return;
        setJob(data);
        setEvents(data.events);
        if (data.status === "done" || data.status === "failed") {
          setFinalState({
            status: data.status,
            report_name: data.report_name,
            error: data.error,
          });
        }
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load job");
      });

    const es = new EventSource(api.scanEventsUrl(jobId));
    es.onmessage = (msg) => {
      try {
        const ev = JSON.parse(msg.data) as ScanEvent;
        if (ev.type === "end") {
          setFinalState({
            status: ev.status ?? "done",
            report_name: ev.report_name ?? null,
            error: ev.error ?? null,
          });
          es.close();
          if (ev.status === "done" && ev.report_name) {
            setTimeout(() => {
              navigate(`/reports/${encodeURIComponent(ev.report_name!)}`, { replace: true });
            }, 900);
          }
        } else {
          setEvents((prev) => [...prev, ev]);
        }
      } catch {
        // ignore malformed event
      }
    };
    es.onerror = () => {
      es.close();
    };

    const timer = setInterval(() => setTick((t) => t + 1), 1000);
    return () => {
      cancelled = true;
      es.close();
      clearInterval(timer);
    };
  }, [jobId, navigate]);

  const stageStatus = (stageNum: number): "pending" | "running" | "done" | "skipped" | "failed" => {
    if (job) {
      if (stageNum === 2 && !job.params.base_path) return "skipped";
      if (stageNum === 3 && !job.params.run_stage3) return "skipped";
      if (stageNum === 4 && !job.params.run_stage4) return "skipped";
    }
    const matching = events.filter((e) => e.stage === stageNum);
    if (matching.length === 0) return finalState?.status === "failed" ? "pending" : "pending";
    const last = matching[matching.length - 1];
    if (last.status === "done") return "done";
    if (last.status === "failed") return "failed";
    return "running";
  };

  const currentStatus = finalState?.status ?? job?.status ?? "running";

  return (
    <div className="enter-rise flex flex-col gap-6 max-w-[900px]">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2.5">
            <h1 className="text-[22px] font-medium tracking-[-0.02em] text-[var(--text)]">
              Scan run
            </h1>
            <Badge
              variant={
                currentStatus === "done"
                  ? "pass"
                  : currentStatus === "failed"
                  ? "fail"
                  : "info"
              }
            >
              {currentStatus}
            </Badge>
          </div>
          <p className="text-[13px] text-[var(--text-secondary)] mt-1 font-mono-num">
            {job ? `${basename(job.params.model_path)} · elapsed ${formatElapsed(job.started_at, finalState ? job.finished_at ?? new Date().toISOString() : null)}` : `Job ${jobId}`}
          </p>
        </div>
        {finalState?.report_name && (
          <Link to={`/reports/${encodeURIComponent(finalState.report_name)}`}>
            <Button>
              Open report
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          </Link>
        )}
      </div>

      {(error || finalState?.error) && (
        <div
          role="alert"
          className="rounded-xl border border-[rgba(224,82,82,0.3)] bg-[var(--fail-soft)] px-4 py-3 text-[13px] text-[var(--fail)] flex items-center gap-2"
        >
          <AlertTriangle className="h-4 w-4 flex-shrink-0" />
          <span className="break-words">{error ?? finalState?.error}</span>
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Stage progress</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {STAGE_META.map((s) => {
            const st = stageStatus(s.num);
            const lastMsg = [...events].reverse().find((e) => e.stage === s.num)?.message;
            return (
              <div
                key={s.num}
                className="flex items-center justify-between gap-4 px-3.5 py-3 rounded-lg border border-[var(--border)] bg-[var(--bg)] min-h-[52px]"
              >
                <div className="flex items-center gap-3 min-w-0">
                  {st === "done" ? (
                    <CheckCircle2 className="h-4 w-4 text-[var(--pass)] flex-shrink-0" />
                  ) : st === "running" ? (
                    <Loader2 className="h-4 w-4 text-[var(--info)] animate-spin flex-shrink-0" />
                  ) : st === "failed" ? (
                    <AlertTriangle className="h-4 w-4 text-[var(--fail)] flex-shrink-0" />
                  ) : (
                    <Circle className="h-4 w-4 text-[var(--text-muted)] flex-shrink-0" />
                  )}
                  <div className="min-w-0">
                    <div
                      className="text-[13px] font-medium truncate"
                      style={{
                        color: st === "skipped" ? "var(--text-muted)" : "var(--text)",
                      }}
                    >
                      {s.label}
                    </div>
                    {lastMsg && (
                      <div className="text-[12px] text-[var(--text-secondary)] truncate">
                        {lastMsg}
                      </div>
                    )}
                  </div>
                </div>
                <span className="text-[12px] font-mono-num text-[var(--text-muted)] flex-shrink-0">
                  {st}
                </span>
              </div>
            );
          })}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Event log</CardTitle>
          <span className="text-[12px] font-mono-num text-[var(--text-muted)]">
            {events.length} events
          </span>
        </CardHeader>
        <CardContent className="font-mono-num text-[12px] flex flex-col gap-1.5 max-h-[320px] overflow-y-auto">
          {events.length === 0 ? (
            <div className="text-[var(--text-muted)] py-4">Waiting for first stage event…</div>
          ) : (
            events.map((ev, i) => (
              <div key={i} className="flex items-start gap-3 py-1 border-b border-[var(--border)] last:border-b-0">
                <span className="text-[var(--text-muted)] flex-shrink-0">
                  {ev.ts ? formatTimestamp(ev.ts).split(", ").pop() : "--:--:--"}
                </span>
                <span className="text-[var(--text-secondary)] flex-shrink-0 w-16">
                  stage {ev.stage ?? "?"}
                </span>
                <span className="text-[var(--text)] min-w-0 break-words">
                  {ev.message}
                </span>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
