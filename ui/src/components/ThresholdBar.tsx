import { formatMetric } from "@/lib/utils";

interface ThresholdBarProps {
  label: string;
  value: number | null | undefined;
  limit?: number;
  max?: number;
  digits?: number;
  unit?: string;
  note?: string;
}

export function ThresholdBar({
  label,
  value,
  limit,
  max,
  digits = 4,
  unit = "",
  note,
}: ThresholdBarProps) {
  const hasValue = value !== null && value !== undefined && !Number.isNaN(value);
  const scaleMax =
    max ?? (limit !== undefined ? Math.max(limit * 1.4, hasValue ? value : 0, 1) : Math.max(hasValue ? value : 0, 1));

  let status: "pass" | "warn" | "fail" | "neutral" = "neutral";
  if (hasValue && limit !== undefined) {
    if (value > limit) status = "fail";
    else if (value > limit * 0.75) status = "warn";
    else status = "pass";
  }

  const fillColor =
    status === "fail"
      ? "var(--fail)"
      : status === "warn"
      ? "var(--warn)"
      : status === "pass"
      ? "var(--pass)"
      : "var(--text-secondary)";

  const fillPct = hasValue ? Math.min(100, Math.max(0, (value / scaleMax) * 100)) : 0;
  const limitPct = limit !== undefined ? Math.min(100, Math.max(0, (limit / scaleMax) * 100)) : null;

  return (
    <div className="rounded-lg border border-[var(--border)] bg-[var(--bg)] p-4 min-w-0 flex flex-col gap-2.5">
      <div className="flex items-baseline justify-between gap-2 min-w-0">
        <span className="text-[12px] text-[var(--text-secondary)] truncate">{label}</span>
        {limit !== undefined && (
          <span className="text-[11px] font-mono-num text-[var(--text-muted)] flex-shrink-0">
            limit {limit}
          </span>
        )}
      </div>
      <div className="flex items-baseline gap-2 min-w-0">
        <span
          className="text-[20px] font-medium font-mono-num leading-none"
          style={{ color: hasValue ? fillColor : "var(--text-muted)" }}
        >
          {formatMetric(value, digits)}
          {hasValue && unit ? <span className="text-[12px] ml-0.5 text-[var(--text-muted)]">{unit}</span> : null}
        </span>
        {status !== "neutral" && (
          <span
            className="text-[11px] font-mono-num flex-shrink-0"
            style={{ color: fillColor }}
          >
            {status === "fail" ? "exceeds" : status === "warn" ? "near limit" : "ok"}
          </span>
        )}
      </div>
      {limit !== undefined && (
        <div
          className="relative h-1.5 w-full rounded-full bg-[var(--surface-3)] overflow-visible"
          role="progressbar"
          aria-label={label}
          aria-valuenow={hasValue ? value : 0}
          aria-valuemin={0}
          aria-valuemax={scaleMax}
        >
          <div
            className="h-full rounded-full transition-[width] duration-200"
            style={{ width: `${fillPct}%`, backgroundColor: fillColor }}
          />
          {limitPct !== null && (
            <div
              className="absolute -top-1 bottom-[-4px] w-[2px] bg-[var(--text)] opacity-60 rounded-full"
              style={{ left: `calc(${limitPct}% - 1px)` }}
              title={`Policy limit: ${limit}`}
            />
          )}
        </div>
      )}
      {note && <span className="text-[12px] text-[var(--text-muted)]">{note}</span>}
    </div>
  );
}
