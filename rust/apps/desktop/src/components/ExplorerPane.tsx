import { useState } from "react";
import {
  Box,
  ChevronDown,
  ChevronRight,
  FileCode2,
  FileJson,
  FileText,
  Folder,
  FolderOpen,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import type { ModelInfo, ReportSummary } from "../lib/types";
import { cn, formatSizeMb } from "../lib/utils";

interface ExplorerPaneProps {
  models: ModelInfo[];
  modelFiles: Record<string, string[]>;
  reports: ReportSummary[];
  activeFilePath: string | null;
  activeReportName: string | null;
  onExpandModel: (modelPath: string) => void;
  onSelectModelFile: (modelPath: string, relFile: string) => void;
  onSelectReport: (name: string) => void;
}

function fileIcon(name: string) {
  const lower = name.toLowerCase();
  if (lower.endsWith(".json")) return FileJson;
  if (lower.endsWith(".py") || lower.endsWith(".yaml") || lower.endsWith(".yml")) return FileCode2;
  return FileText;
}

export function ExplorerPane({
  models,
  modelFiles,
  reports,
  activeFilePath,
  activeReportName,
  onExpandModel,
  onSelectModelFile,
  onSelectReport,
}: ExplorerPaneProps) {
  const [modelsOpen, setModelsOpen] = useState(true);
  const [reportsOpen, setReportsOpen] = useState(true);
  const [expandedModels, setExpandedModels] = useState<Record<string, boolean>>({});

  const toggleModel = (path: string) => {
    const next = !expandedModels[path];
    setExpandedModels((prev) => ({ ...prev, [path]: next }));
    if (next) onExpandModel(path);
  };

  return (
    <nav
      aria-label="Files and models explorer"
      className="flex h-full w-[230px] shrink-0 flex-col border-r hairline bg-pane"
    >
      <div className="flex h-10 shrink-0 items-center border-b hairline px-3">
        <span className="text-[12px] font-medium text-ink-secondary">Explorer</span>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto py-2">
        {/* Models section */}
        <div>
          <button
            type="button"
            onClick={() => setModelsOpen((v) => !v)}
            className="flex h-7 w-full items-center gap-1.5 px-2.5 text-[11px] font-medium text-ink-muted hover:text-ink-primary"
            aria-expanded={modelsOpen}
          >
            {modelsOpen ? (
              <ChevronDown className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
            ) : (
              <ChevronRight className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
            )}
            <span>Models</span>
            <span className="ml-auto font-mono text-[10px] tabular-nums">{models.length}</span>
          </button>

          {modelsOpen && (
            <div className="mt-0.5 space-y-0.5">
              {models.length === 0 ? (
                <p className="px-6 py-1.5 text-[11px] text-ink-muted">
                  No local models found
                </p>
              ) : (
                models.map((m) => {
                  const isOpen = !!expandedModels[m.path];
                  const files = modelFiles[m.path] ?? [];
                  return (
                    <div key={m.path}>
                      <button
                        type="button"
                        onClick={() => toggleModel(m.path)}
                        className="flex h-8 w-full items-center gap-2 px-3 text-left text-[12px] text-ink-primary transition-colors hover:bg-card"
                        aria-expanded={isOpen}
                      >
                        {isOpen ? (
                          <FolderOpen className="h-3.5 w-3.5 shrink-0 text-ink-secondary" strokeWidth={1.5} />
                        ) : (
                          <Folder className="h-3.5 w-3.5 shrink-0 text-ink-secondary" strokeWidth={1.5} />
                        )}
                        <span className="min-w-0 flex-1 truncate">{m.name}</span>
                        <span className="shrink-0 font-mono text-[10px] text-ink-muted tabular-nums">
                          {formatSizeMb(m.size_mb).replace(" ", "")}
                        </span>
                      </button>

                      {isOpen && (
                        <div className="space-y-0.5 pb-1">
                          {files.length === 0 ? (
                            <p className="pl-9 pr-3 py-1 text-[11px] text-ink-muted">
                              Empty or unavailable
                            </p>
                          ) : (
                            files.map((rel) => {
                              const fullHint = `${m.path}::${rel}`;
                              const isSelected = activeFilePath === fullHint;
                              const Icon = rel.endsWith(".safetensors") || rel.endsWith(".gguf")
                                ? Box
                                : fileIcon(rel);
                              return (
                                <button
                                  key={rel}
                                  type="button"
                                  onClick={() => onSelectModelFile(m.path, rel)}
                                  className={cn(
                                    "relative flex h-7 w-full items-center gap-2 pl-7 pr-3 text-left font-mono text-[11px] transition-colors",
                                    isSelected
                                      ? "bg-active-tree text-ink-primary"
                                      : "text-ink-secondary hover:bg-card hover:text-ink-primary",
                                  )}
                                >
                                  {isSelected && (
                                    <span
                                      aria-hidden="true"
                                      className="absolute left-0 top-0 bottom-0 w-[2px] bg-cyan-edge"
                                    />
                                  )}
                                  <Icon className="h-3.5 w-3.5 shrink-0 text-ink-muted" strokeWidth={1.5} />
                                  <span className="min-w-0 flex-1 truncate">{rel}</span>
                                </button>
                              );
                            })
                          )}
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          )}
        </div>

        {/* Reports section */}
        <div className="mt-4">
          <button
            type="button"
            onClick={() => setReportsOpen((v) => !v)}
            className="flex h-7 w-full items-center gap-1.5 px-2.5 text-[11px] font-medium text-ink-muted hover:text-ink-primary"
            aria-expanded={reportsOpen}
          >
            {reportsOpen ? (
              <ChevronDown className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
            ) : (
              <ChevronRight className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
            )}
            <span>Reports</span>
            <span className="ml-auto font-mono text-[10px] tabular-nums">{reports.length}</span>
          </button>

          {reportsOpen && (
            <div className="mt-0.5 space-y-0.5">
              {reports.length === 0 ? (
                <p className="px-6 py-1.5 text-[11px] text-ink-muted">
                  No saved reports yet
                </p>
              ) : (
                reports.map((r) => {
                  const isSelected = activeReportName === r.name && !activeFilePath;
                  return (
                    <button
                      key={r.name}
                      type="button"
                      onClick={() => onSelectReport(r.name)}
                      className={cn(
                        "relative flex h-9 w-full items-center gap-2 px-3 text-left transition-colors",
                        isSelected
                          ? "bg-active-tree text-ink-primary"
                          : "text-ink-secondary hover:bg-card hover:text-ink-primary",
                      )}
                      title={r.name}
                    >
                      {isSelected && (
                        <span
                          aria-hidden="true"
                          className="absolute left-0 top-0 bottom-0 w-[2px] bg-cyan-edge"
                        />
                      )}
                      {r.passed ? (
                        <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-pass" strokeWidth={1.5} />
                      ) : (
                        <ShieldX className="h-3.5 w-3.5 shrink-0 text-fail" strokeWidth={1.5} />
                      )}
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-[12px] leading-tight text-ink-primary">
                          {r.model_name}
                        </div>
                        <div className="truncate font-mono text-[10px] leading-tight text-ink-muted tabular-nums">
                          {r.passed ? "pass" : `${r.violations_count} fail`} · {r.findings_count} findings
                        </div>
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          )}
        </div>
      </div>
    </nav>
  );
}
