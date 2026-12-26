import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function truncateMiddle(text: string, maxLen = 20): string {
  if (text.length <= maxLen) return text;
  const keep = Math.max(4, Math.floor((maxLen - 1) / 2));
  return `${text.slice(0, keep)}…${text.slice(-keep)}`;
}

export function basename(filePath: string | null | undefined): string {
  if (!filePath) return "—";
  const parts = filePath.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] ?? filePath;
}

export function joinModelPath(modelDir: string, relFile: string): string {
  const sep = modelDir.includes("\\") ? "\\" : "/";
  const cleanDir = modelDir.replace(/[\\/]+$/, "");
  const cleanRel = relFile.replace(/^[\\/]+/, "").replace(/\//g, sep);
  return `${cleanDir}${sep}${cleanRel}`;
}

export function formatTimestamp(ts: string): string {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatTimeShort(d: Date = new Date()): string {
  return d.toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatNumber(val: number | null | undefined, digits = 4): string {
  if (val === null || val === undefined || Number.isNaN(val)) return "—";
  return val.toFixed(digits);
}

export function formatPct(val: number | null | undefined): string {
  if (val === null || val === undefined || Number.isNaN(val)) return "—";
  const pct = val * 100;
  return `${Number.isInteger(pct) ? pct.toFixed(0) : pct.toFixed(1)}%`;
}

export function formatSizeMb(mb: number): string {
  if (!Number.isFinite(mb)) return "—";
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
  return `${mb.toFixed(1)} MB`;
}

export function buildCliCommand(opts: {
  modelPath: string;
  basePath: string | null;
  runStage3: boolean;
  runStage4: boolean;
  device: string;
  maxNewTokens: number;
}): string {
  const parts = ["model-audit-cli scan"];
  parts.push(`--model "${opts.modelPath || "demo_models/model"}"`);
  if (opts.basePath) {
    parts.push(`--base "${opts.basePath}"`);
  }
  if (opts.runStage3) parts.push("--stage3");
  if (opts.runStage4) parts.push("--stage4");
  if (opts.runStage3 || opts.runStage4) {
    parts.push(`--device ${opts.device}`);
    parts.push(`--max-new-tokens ${opts.maxNewTokens}`);
  }
  return parts.join(" ");
}
