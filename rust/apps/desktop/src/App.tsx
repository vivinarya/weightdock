import { useCallback, useEffect, useRef, useState } from "react";
import { RefreshCw, Settings, Terminal as TerminalIcon } from "lucide-react";
import { AirInfoPanel } from "./components/AirInfoPanel";
import { ExplorerPane } from "./components/ExplorerPane";
import { InspectorPane } from "./components/InspectorPane";
import { SettingsModal } from "./components/SettingsModal";
import { SetupView } from "./components/SetupView";
import { TerminalPane, type TerminalSession } from "./components/TerminalPane";
import { WeightdockMark } from "./components/WeightdockMark";
import { DEFAULT_POLICY_FALLBACK } from "./lib/explanations";
import {
  explainReport,
  getPolicy,
  getReport,
  getReportSarif,
  getSettings,
  listModelFiles,
  listModels,
  listReports,
  pullModel,
  readModelFile,
  runModelPrompt,
  saveSettings,
  startScan,
  subscribeScanEvents,
  type UserSettings,
} from "./lib/tauri";
import type {
  AuditReport,
  ExplainedReport,
  InspectorTab,
  ModelInfo,
  PolicyConfig,
  ReportSummary,
  TerminalLineEvent,
} from "./lib/types";
import { basename, cn, formatTimeShort, joinModelPath } from "./lib/utils";

type AppView = "setup" | "inspect";

function makeInitialSession(id: number): TerminalSession {
  return {
    id,
    label: id === 1 ? "Terminal" : `Terminal ${id}`,
    lines: [
      {
        ts: formatTimeShort(),
        stream: "info",
        text: "Weightdock ready. Type 'help' for commands.",
      },
    ],
  };
}

export function App() {
  const [view, setView] = useState<AppView>("setup");
  const [models, setModels] = useState<ModelInfo[]>([]);
  const [modelFiles, setModelFiles] = useState<Record<string, string[]>>({});
  const [reports, setReports] = useState<ReportSummary[]>([]);
  const [policy, setPolicy] = useState<PolicyConfig>(DEFAULT_POLICY_FALLBACK);

  const [selectedModelPath, setSelectedModelPath] = useState("");
  const [selectedBasePath, setSelectedBasePath] = useState("");
  const [runStage3, setRunStage3] = useState(false);
  const [runStage4, setRunStage4] = useState(false);
  const [device, setDevice] = useState("auto");
  const [maxNewTokens, setMaxNewTokens] = useState(48);

  const [activeReportName, setActiveReportName] = useState<string | null>(null);
  const [report, setReport] = useState<AuditReport | null>(null);
  const [explained, setExplained] = useState<ExplainedReport | null>(null);

  const [activeTab, setActiveTab] = useState<InspectorTab>("results");
  const [activeFileKey, setActiveFileKey] = useState<string | null>(null);
  const [fileViewer, setFileViewer] = useState<{
    title: string;
    path: string;
    content: string;
    loading: boolean;
    error: string | null;
  } | null>(null);

  const [scanning, setScanning] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [pulling, setPulling] = useState(false);
  const [pullStatus, setPullStatus] = useState<{ ok: boolean; text: string } | null>(null);
  const [runningPrompt, setRunningPrompt] = useState(false);
  const [promptResponse, setPromptResponse] = useState<string | null>(null);
  const [promptError, setPromptError] = useState<string | null>(null);
  const [terminalOpen, setTerminalOpen] = useState(false);

  const [settings, setSettings] = useState<UserSettings | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [isFirstRun, setIsFirstRun] = useState(false);

  const [sessions, setSessions] = useState<TerminalSession[]>(() => [makeInitialSession(1)]);
  const [activeSessionId, setActiveSessionId] = useState(1);
  const nextSessionIdRef = useRef(2);
  const activeSessionRef = useRef(1);
  activeSessionRef.current = activeSessionId;

  const appendTerminal = useCallback((line: TerminalLineEvent, sessionId?: number) => {
    const targetId = sessionId ?? activeSessionRef.current;
    setSessions((prev) =>
      prev.map((s) =>
        s.id === targetId ? { ...s, lines: [...s.lines.slice(-399), line] } : s,
      ),
    );
  }, []);

  const loadReportByName = useCallback(
    async (name: string) => {
      try {
        const rep = await getReport(name);
        const exp = await explainReport(rep);
        setActiveReportName(name);
        setReport(rep);
        setExplained(exp);
        setActiveTab("results");
        setView("inspect");
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        appendTerminal({ ts: formatTimeShort(), stream: "error", text: `Could not open report: ${msg}` });
      }
    },
    [appendTerminal],
  );

  const refreshWorkspace = useCallback(async () => {
    setRefreshing(true);
    const t0 = Date.now();
    try {
      const [mRes, rRes, pRes] = await Promise.all([listModels(), listReports(), getPolicy()]);
      setModels(mRes.items);
      setReports(rRes);
      setPolicy(pRes);

      setSelectedModelPath((prev) => {
        if (prev && mRes.items.some((m) => m.path === prev)) return prev;
        const instruct = mRes.items.find((m) => /instruct/i.test(m.name));
        return instruct?.path ?? mRes.items[0]?.path ?? "";
      });
      setSelectedBasePath((prev) => {
        if (prev && mRes.items.some((m) => m.path === prev)) return prev;
        const base = mRes.items.find((m) => !/instruct/i.test(m.name));
        return base?.path ?? "";
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      appendTerminal({ ts: formatTimeShort(), stream: "error", text: `Workspace refresh failed: ${msg}` });
    } finally {
      const wait = Math.max(0, 450 - (Date.now() - t0));
      setTimeout(() => setRefreshing(false), wait);
    }
  }, [appendTerminal]);

  useEffect(() => {
    void getSettings()
      .then((s) => {
        setSettings(s);
        if (!s.setup_completed) {
          setIsFirstRun(true);
          setSettingsOpen(true);
        }
      })
      .catch(() => {});
    void refreshWorkspace();
  }, [refreshWorkspace]);

  useEffect(() => {
    let cleanup: (() => void) | undefined;
    void subscribeScanEvents({
      onProgress: () => {},
      onTerminalLine: (ev) => appendTerminal(ev),
      onComplete: (ev) => {
        setScanning(false);
        if (ev.ok && ev.report) {
          setReport(ev.report);
          setActiveReportName(ev.report_name);
          setScanError(null);
          setActiveTab("results");
          setView("inspect");
          void explainReport(ev.report).then(setExplained);
          void listReports().then((res) => setReports(res));
        } else {
          setScanError(ev.error ?? "Scan failed");
        }
      },
      onPullComplete: (ev) => {
        setPulling(false);
        if (ev.ok) {
          setPullStatus({ ok: true, text: `Downloaded ${ev.repo_id}` });
          void refreshWorkspace().then(() => {
            if (ev.path) setSelectedModelPath(ev.path);
          });
        } else {
          setPullStatus({ ok: false, text: ev.error ?? "Download failed" });
        }
      },
      onRunComplete: (ev) => {
        setRunningPrompt(false);
        if (ev.ok) {
          setPromptError(null);
          setPromptResponse(ev.response ?? "");
        } else {
          setPromptError(ev.error ?? "Model run failed");
        }
      },
    }).then((fn) => {
      cleanup = fn;
    });
    return () => {
      cleanup?.();
    };
  }, [appendTerminal, refreshWorkspace]);

  const handleExpandModel = useCallback(
    async (modelPath: string) => {
      if (modelFiles[modelPath]) return;
      try {
        const res = await listModelFiles(modelPath);
        setModelFiles((prev) => ({ ...prev, [modelPath]: res }));
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        appendTerminal({ ts: formatTimeShort(), stream: "error", text: `List files failed: ${msg}` });
      }
    },
    [modelFiles, appendTerminal],
  );

  const handleSelectModelFile = useCallback(async (modelPath: string, relFile: string) => {
    const fullPath = joinModelPath(modelPath, relFile);
    setActiveFileKey(fullPath);
    setActiveTab("file");
    setView("inspect");
    setFileViewer({
      title: `${basename(modelPath)}/${relFile}`,
      path: fullPath,
      content: "",
      loading: true,
      error: null,
    });
    try {
      const content = await readModelFile(fullPath);
      setFileViewer({
        title: `${basename(modelPath)}/${relFile}`,
        path: fullPath,
        content,
        loading: false,
        error: null,
      });
    } catch (err) {
      setFileViewer({
        title: `${basename(modelPath)}/${relFile}`,
        path: fullPath,
        content: "",
        loading: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }, []);

  const handlePullModel = useCallback(
    async (repoId: string) => {
      setPulling(true);
      setPullStatus(null);
      setTerminalOpen(true);
      try {
        await pullModel(repoId);
      } catch (err) {
        setPulling(false);
        const msg = err instanceof Error ? err.message : String(err);
        setPullStatus({ ok: false, text: msg });
        appendTerminal({ ts: formatTimeShort(), stream: "error", text: msg });
      }
    },
    [appendTerminal],
  );

  const handleRunModelPrompt = useCallback(
    async (opts: { modelPath: string; prompt: string; maxNewTokens: number }) => {
      if (!opts.modelPath || !opts.prompt.trim() || runningPrompt) return;
      setRunningPrompt(true);
      setPromptError(null);
      setPromptResponse(null);
      setTerminalOpen(true);
      try {
        await runModelPrompt({
          model_path: opts.modelPath,
          prompt: opts.prompt,
          max_new_tokens: opts.maxNewTokens,
          device,
        });
      } catch (err) {
        setRunningPrompt(false);
        const msg = err instanceof Error ? err.message : String(err);
        setPromptError(msg);
        appendTerminal({ ts: formatTimeShort(), stream: "error", text: msg });
      }
    },
    [device, runningPrompt, appendTerminal],
  );

  const handleStartScan = useCallback(async () => {
    if (!selectedModelPath || scanning) return;
    setScanning(true);
    setScanError(null);
    setTerminalOpen(true);
    try {
      await startScan({
        model_path: selectedModelPath,
        base_path: selectedBasePath || null,
        run_stage3: runStage3,
        run_stage4: runStage4,
        device,
        max_new_tokens: maxNewTokens,
      });
    } catch (err) {
      setScanning(false);
      const msg = err instanceof Error ? err.message : String(err);
      setScanError(msg);
      appendTerminal({ ts: formatTimeShort(), stream: "error", text: msg });
    }
  }, [
    selectedModelPath,
    selectedBasePath,
    runStage3,
    runStage4,
    device,
    maxNewTokens,
    scanning,
    appendTerminal,
  ]);

  const handleSaveSettings = useCallback(
    async (next: UserSettings) => {
      const saved = await saveSettings(next);
      setSettings(saved);
      setIsFirstRun(false);
      setSettingsOpen(false);
      appendTerminal({
        ts: formatTimeShort(),
        stream: "ok",
        text: `Saved settings (models: ${saved.models_dir}, reports: ${saved.reports_dir})`,
      });
      await refreshWorkspace();
    },
    [appendTerminal, refreshWorkspace],
  );

  const triggerDownload = useCallback((filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }, []);

  const handleDownloadJson = useCallback(() => {
    if (!report) return;
    const baseName = activeReportName
      ? activeReportName.replace(/\.json$/i, "")
      : `${basename(report.model_path)}_report`;
    const filename = `${baseName}.json`;
    triggerDownload(filename, JSON.stringify(report, null, 2), "application/json");
    appendTerminal({
      ts: formatTimeShort(),
      stream: "ok",
      text: `Downloaded JSON report: ${filename}`,
    });
  }, [report, activeReportName, triggerDownload, appendTerminal]);

  const handleDownloadSarif = useCallback(async () => {
    if (!report) return;
    try {
      const reportKey = activeReportName;
      if (!reportKey) {
        appendTerminal({
          ts: formatTimeShort(),
          stream: "warn",
          text: "Save or select a report from the list to export SARIF.",
        });
        return;
      }
      const sarif = await getReportSarif(reportKey);
      const filename = `${reportKey.replace(/\.(json|sarif)$/i, "")}.sarif`;
      triggerDownload(filename, sarif, "application/sarif+json");
      appendTerminal({
        ts: formatTimeShort(),
        stream: "ok",
        text: `Downloaded SARIF report: ${filename}`,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      appendTerminal({
        ts: formatTimeShort(),
        stream: "error",
        text: `SARIF export failed: ${msg}`,
      });
    }
  }, [report, activeReportName, triggerDownload, appendTerminal]);

  const handleNewSession = useCallback(() => {
    const id = nextSessionIdRef.current++;
    setSessions((prev) => [...prev, makeInitialSession(id)]);
    setActiveSessionId(id);
  }, []);

  const handleTerminalCommand = useCallback(
    (raw: string) => {
      const cmd = raw.trim();
      appendTerminal({ ts: formatTimeShort(), stream: "cmd", text: cmd });
      const lower = cmd.toLowerCase();
      if (lower === "clear") {
        setSessions((prev) =>
          prev.map((s) => (s.id === activeSessionRef.current ? { ...s, lines: [] } : s)),
        );
      } else if (lower === "help") {
        appendTerminal({
          ts: formatTimeShort(),
          stream: "info",
          text: "Commands: help | models | reports | scan | clear",
        });
      } else if (lower === "models") {
        appendTerminal({
          ts: formatTimeShort(),
          stream: "ok",
          text: models.length
            ? models.map((m) => `${m.name} (${m.size_mb.toFixed(1)} MB)`).join("  ·  ")
            : "No local models found.",
        });
      } else if (lower === "reports") {
        appendTerminal({
          ts: formatTimeShort(),
          stream: "ok",
          text: reports.length
            ? reports.map((r) => `${r.name} [${r.passed ? "PASS" : "FAIL"}]`).join("\n")
            : "No saved reports yet.",
        });
      } else if (lower === "scan") {
        void handleStartScan();
      } else {
        appendTerminal({
          ts: formatTimeShort(),
          stream: "warn",
          text: `Unknown command '${cmd}'. Type 'help' for available commands.`,
        });
      }
    },
    [appendTerminal, models, reports, handleStartScan],
  );

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-canvas text-ink-primary">
      {/* Minimal Air-style top bar (no fake status pills) */}
      <header className="flex h-11 shrink-0 items-center justify-between border-b hairline bg-pane px-4">
        <div className="flex items-center gap-2.5 min-w-0">
          <WeightdockMark className="h-5 w-5 shrink-0" />
          <span className="text-[13.5px] font-semibold tracking-[-0.015em] text-ink-primary">
            Weightdock
          </span>
          {view === "inspect" && report && (
            <>
              <span className="text-ink-muted">/</span>
              <span className="truncate font-mono text-[12px] text-ink-secondary">
                {basename(report.model_path)}
              </span>
            </>
          )}
        </div>

        {/* Clean flow switcher */}
        <nav aria-label="Workspace view" className="flex items-center gap-1 rounded-lg border hairline bg-canvas p-0.5">
          <button
            type="button"
            onClick={() => setView("setup")}
            className={cn(
              "rounded-md px-3 py-1 text-[12px] font-medium transition-colors cursor-pointer",
              view === "setup"
                ? "bg-card text-ink-primary"
                : "text-ink-muted hover:text-ink-secondary",
            )}
          >
            Setup &amp; Pull
          </button>
          <button
            type="button"
            onClick={() => setView("inspect")}
            className={cn(
              "rounded-md px-3 py-1 text-[12px] font-medium transition-colors cursor-pointer",
              view === "inspect"
                ? "bg-card text-ink-primary"
                : "text-ink-muted hover:text-ink-secondary",
            )}
          >
            Inspect
          </button>
        </nav>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => {
              setIsFirstRun(false);
              setSettingsOpen(true);
            }}
            className={cn(
              "press-scale inline-flex h-7 items-center gap-1.5 rounded-md border hairline px-2 text-[11.5px] transition-colors cursor-pointer",
              settingsOpen
                ? "bg-card text-ink-primary"
                : "bg-transparent text-ink-secondary hover:bg-card hover:text-ink-primary",
            )}
            title="Workspace settings"
          >
            <Settings className="h-3.5 w-3.5" strokeWidth={1.5} />
            <span className="hidden sm:inline">Settings</span>
          </button>
          <button
            type="button"
            onClick={() => setTerminalOpen((v) => !v)}
            className={cn(
              "press-scale inline-flex h-7 items-center gap-1.5 rounded-md border hairline px-2 text-[11.5px] transition-colors cursor-pointer",
              terminalOpen
                ? "bg-card text-ink-primary"
                : "bg-transparent text-ink-secondary hover:bg-card hover:text-ink-primary",
            )}
            title="Toggle terminal"
          >
            <TerminalIcon className="h-3.5 w-3.5" strokeWidth={1.5} />
            <span className="hidden sm:inline">Terminal</span>
          </button>
          <button
            type="button"
            onClick={() => void refreshWorkspace()}
            disabled={refreshing}
            className="press-scale inline-flex h-7 w-7 items-center justify-center rounded-md border hairline bg-transparent text-ink-secondary hover:bg-card hover:text-ink-primary transition-colors cursor-pointer disabled:opacity-60"
            title="Refresh workspace"
            aria-label="Refresh workspace"
          >
            <RefreshCw className={cn("h-3.5 w-3.5", refreshing && "animate-spin")} strokeWidth={1.5} />
          </button>
        </div>
      </header>

      {/* Main area */}
      <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
        {view === "setup" ? (
          <SetupView
            models={models}
            reports={reports}
            selectedModelPath={selectedModelPath}
            selectedBasePath={selectedBasePath}
            runStage3={runStage3}
            runStage4={runStage4}
            device={device}
            maxNewTokens={maxNewTokens}
            scanning={scanning}
            pulling={pulling}
            pullStatus={pullStatus}
            scanError={scanError}
            onChangeModelPath={setSelectedModelPath}
            onChangeBasePath={setSelectedBasePath}
            onChangeRunStage3={setRunStage3}
            onChangeRunStage4={setRunStage4}
            onChangeDevice={setDevice}
            onChangeMaxNewTokens={setMaxNewTokens}
            onPullModel={(repo) => void handlePullModel(repo)}
            runningPrompt={runningPrompt}
            promptResponse={promptResponse}
            promptError={promptError}
            onRunModelPrompt={(opts) => void handleRunModelPrompt(opts)}
            onStartScan={() => void handleStartScan()}
            onOpenReport={(name) => void loadReportByName(name)}
          />
        ) : (
          <main className="flex min-h-0 flex-1 overflow-hidden">
            <ExplorerPane
              models={models}
              modelFiles={modelFiles}
              reports={reports}
              activeFilePath={activeFileKey}
              activeReportName={activeReportName}
              onExpandModel={(path) => void handleExpandModel(path)}
              onSelectModelFile={(modelPath, relFile) =>
                void handleSelectModelFile(modelPath, relFile)
              }
              onSelectReport={(name) => void loadReportByName(name)}
            />

            <InspectorPane
              activeTab={activeTab}
              onTabChange={setActiveTab}
              report={report}
              explained={explained}
              policy={policy}
              onDownloadJson={handleDownloadJson}
              onDownloadSarif={() => void handleDownloadSarif()}
              fileViewer={fileViewer}
            />

            <AirInfoPanel
              report={report}
              explained={explained}
              policy={policy}
              onJumpTab={setActiveTab}
              onNewScan={() => setView("setup")}
            />
          </main>
        )}

        {/* Collapsible bottom Terminal drawer */}
        {terminalOpen && (
          <TerminalPane
            sessions={sessions}
            activeSessionId={activeSessionId}
            onSelectSession={setActiveSessionId}
            onNewSession={handleNewSession}
            onRunCommand={handleTerminalCommand}
          />
        )}
      </div>

      {settings && (
        <SettingsModal
          open={settingsOpen}
          isFirstRun={isFirstRun}
          initialSettings={settings}
          onSave={handleSaveSettings}
          onClose={() => setSettingsOpen(false)}
        />
      )}
    </div>
  );
}

export default App;
