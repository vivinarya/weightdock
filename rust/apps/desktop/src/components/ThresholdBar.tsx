import { cn } from "../lib/utils";

interface ThresholdBarProps {
  label: string;
  value: number | null | undefined;
  limit: number | null | undefined;
  max?: number;
  format?: (n: number) => string;
  hint?: string;
}

export function ThresholdBar({
  label,
  value,
  limit,
  max,
  format = (n) => n.toFixed(4),
  hint,
}: ThresholdBarProps) {
  const hasValue = value !== null && value !== undefined && Number.isFinite(value);
  const hasLimit = limit !== null && limit !== undefined && Number.isFinite(limit);
  const exceeded = hasValue && hasLimit && value > limit;

  const scaleMax =
    max ??
    Math.max(
      hasValue ? value * 1.25 : 0,
      hasLimit ? limit * 1.4 : 0,
      1,
    );

  const valuePct = hasValue ? Math.min(100, Math.max(0, (value / scaleMax) * 100)) : 0;
  const limitPct = hasLimit ? Math.min(98, Math.max(2, (limit / scaleMax) * 100)) : null;

  return (
    <div className="space-y-1.5">
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-[12px] text-ink-secondary">{label}</span>
        <div className="flex items-baseline gap-2 font-mono text-[11px] tabular-nums">
          <span
            className={cn(
              "font-medium",
              !hasValue
                ? "text-ink-muted"
                : exceeded
                  ? "text-fail"
                  : "text-ink-primary",
            )}
          >
            {hasValue ? format(value) : "—"}
          </span>
          {hasLimit && (
            <span className="text-ink-muted">/ {format(limit)}</span>
          )}
        </div>
      </div>

      <div className="relative h-1.5 w-full overflow-hidden rounded-[3px] bg-[#0D1017] ring-1 ring-inset ring-[rgba(226,232,240,0.06)]">
        {hasValue && (
          <div
            className={cn(
              "h-full rounded-[3px] transition-[transform] duration-200 ease-[cubic-bezier(0.23,1,0.32,1)] origin-left",
              exceeded ? "bg-fail" : "bg-pass",
            )}
            style={{
              width: "100%",
              transform: `scaleX(${Math.max(valuePct / 100, hasValue && value > 0 ? 0.015 : 0)})`,
            }}
          />
        )}
        {limitPct !== null && (
          <div
            className="pointer-events-none absolute top-0 bottom-0 w-[1.5px] bg-ink-primary/65"
            style={{ left: `${limitPct}%` }}
            title={`Policy limit: ${format(limit as number)}`}
          />
        )}
      </div>

      {hint && <p className="text-[11px] text-ink-muted">{hint}</p>}
    </div>
  );
}
