import { useEffect, useRef, useState } from "react";
import { Plus, Terminal } from "lucide-react";
import type { TerminalLineEvent } from "../lib/types";
import { cn } from "../lib/utils";

export interface TerminalSession {
  id: number;
  label: string;
  lines: TerminalLineEvent[];
}

interface TerminalPaneProps {
  sessions: TerminalSession[];
  activeSessionId: number;
  onSelectSession: (id: number) => void;
  onNewSession: () => void;
  onRunCommand: (command: string) => void;
}

function streamColor(stream: string): string {
  switch (stream) {
    case "cmd":
      return "text-cyan-edge";
    case "ok":
      return "text-pass";
    case "warn":
      return "text-warn";
    case "error":
      return "text-fail";
    case "stage":
      return "text-info";
    case "user":
      return "text-ink-primary";
    default:
      return "text-ink-secondary";
  }
}

export function TerminalPane({
  sessions,
  activeSessionId,
  onSelectSession,
  onNewSession,
  onRunCommand,
}: TerminalPaneProps) {
  const [input, setInput] = useState("");
  const endRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const activeSession = sessions.find((s) => s.id === activeSessionId) ?? sessions[0];

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "auto" });
  }, [activeSession?.lines.length, activeSessionId]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cmd = input.trim();
    if (!cmd) return;
    setInput("");
    onRunCommand(cmd);
  };

  return (
    <section
      aria-label="Integrated terminal"
      className="flex h-[185px] shrink-0 flex-col border-t hairline bg-canvas"
      onClick={() => inputRef.current?.focus()}
    >
      {/* Terminal header */}
      <div className="flex h-8 shrink-0 items-center justify-between border-b hairline bg-pane px-2">
        <div className="flex items-center gap-1 overflow-x-auto">
          {sessions.map((s) => {
            const active = s.id === activeSession?.id;
            return (
              <button
                key={s.id}
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  onSelectSession(s.id);
                }}
                className={cn(
                  "inline-flex h-6 items-center gap-1.5 rounded px-2 text-[11px] font-medium transition-colors",
                  active
                    ? "bg-card text-ink-primary"
                    : "text-ink-muted hover:text-ink-secondary",
                )}
              >
                <Terminal className="h-3 w-3" strokeWidth={1.5} />
                <span>{s.label}</span>
              </button>
            );
          })}
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onNewSession();
            }}
            className="press-scale inline-flex h-6 items-center gap-1 rounded px-2 text-[11px] text-ink-muted hover:bg-card hover:text-ink-primary"
            title="Start a new terminal session"
          >
            <Plus className="h-3 w-3" strokeWidth={1.5} />
            <span>New</span>
          </button>
        </div>

        <span className="hidden pr-2 font-mono text-[10px] text-ink-muted sm:inline">
          help · models · scan · reports · clear
        </span>
      </div>

      {/* Output stream */}
      <div className="min-h-0 flex-1 overflow-y-auto px-3 py-2 font-mono text-[11.5px] leading-relaxed">
        {activeSession?.lines.map((line, i) => (
          <div key={i} className="flex gap-2.5 whitespace-pre-wrap break-words">
            <span className="shrink-0 select-none text-ink-muted tabular-nums">
              {line.ts}
            </span>
            <span className={cn("min-w-0 flex-1", streamColor(line.stream))}>
              {line.stream === "cmd" ? `$ ${line.text}` : line.text}
            </span>
          </div>
        ))}
        <div ref={endRef} />
      </div>

      {/* Interactive prompt */}
      <form
        onSubmit={handleSubmit}
        className="flex h-8 shrink-0 items-center gap-2 border-t hairline px-3 font-mono text-[11.5px]"
      >
        <span className="shrink-0 select-none text-cyan-edge">~/weightdock &gt;</span>
        <input
          ref={inputRef}
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Type help, models, scan, or clear"
          aria-label="Terminal command input"
          className="h-full min-w-0 flex-1 bg-transparent text-ink-primary placeholder:text-ink-muted focus:outline-none"
          autoComplete="off"
          spellCheck={false}
        />
      </form>
    </section>
  );
}
