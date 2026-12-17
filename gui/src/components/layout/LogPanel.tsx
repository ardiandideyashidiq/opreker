import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import {
  Check,
  Copy,
  Loader2,
  PanelRightClose,
  Square,
  Terminal,
  Trash2,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import type { CommandOutput } from "@/lib/tauri";
import { cn } from "@/lib/utils";

export interface ProgressStats {
  percent?: number;
  filesDone?: number;
  filesTotal?: number;
  speedMbps?: number;
  currentStage?: string;
}

const ANSI_RE = /\x1b\[([0-9;]*)m/g;

function stripAnsi(input: string): string {
  return input.replace(ANSI_RE, "");
}

function renderAnsi(input: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  let lastIndex = 0;
  let colorClass = "";
  let key = 0;

  for (const match of input.matchAll(ANSI_RE)) {
    const idx = match.index ?? 0;
    if (idx > lastIndex) {
      const chunk = input.slice(lastIndex, idx);
      nodes.push(
        colorClass ? (
          <span key={key++} className={colorClass}>
            {chunk}
          </span>
        ) : (
          chunk
        )
      );
    }
    const codes = (match[1] || "0").split(";").map((c) => parseInt(c, 10) || 0);
    for (const code of codes) {
      if (code === 0) colorClass = "";
      else if (code === 31 || code === 91) colorClass = "text-destructive";
      else if (code === 32 || code === 92) colorClass = "text-success";
      else if (code === 33 || code === 93) colorClass = "text-warning";
      else if (code === 34 || code === 94 || code === 36 || code === 96) {
        colorClass = "text-info";
      }
    }
    lastIndex = idx + match[0].length;
  }

  if (lastIndex < input.length) {
    const chunk = input.slice(lastIndex);
    nodes.push(
      colorClass ? (
        <span key={key++} className={colorClass}>
          {chunk}
        </span>
      ) : (
        chunk
      )
    );
  }
  return nodes;
}

interface LogPanelProps {
  open: boolean;
  overlayMode?: boolean;
  onClose: () => void;
  busy: boolean;
  activeJob: string | null;
  elapsedSec: number;
  progressStats: ProgressStats;
  liveLines: string[];
  onCancelJob: () => void;
  output: CommandOutput | null;
  onClear: () => void;
}

export function LogPanel({
  open,
  overlayMode = false,
  onClose,
  busy,
  activeJob,
  elapsedSec,
  progressStats,
  liveLines,
  onCancelJob,
  output,
  onClear,
}: LogPanelProps) {
  const [copied, setCopied] = useState(false);
  const preRef = useRef<HTMLPreElement | null>(null);
  const stickToBottomRef = useRef(true);

  const completedRaw = useMemo(() => {
    if (!output) return "";
    const parts: string[] = [];
    if (output.stdout.trim()) parts.push(output.stdout);
    if (output.stderr.trim()) parts.push(`[stderr]\n${output.stderr}`);
    return parts.join("\n\n") || "(completed with no output)";
  }, [output]);

  const renderedCompleted = useMemo(
    () => (completedRaw ? renderAnsi(completedRaw) : null),
    [completedRaw]
  );

  // Instant scroll only when user is already near the bottom (no smooth-scroll thrashing)
  useEffect(() => {
    const el = preRef.current;
    if (!open || !el || !stickToBottomRef.current) return;
    el.scrollTop = el.scrollHeight;
  }, [liveLines.length, completedRaw, open]);

  useEffect(() => {
    if (!open || !overlayMode) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, overlayMode, onClose]);

  if (!open) return null;

  const computedPercent =
    progressStats.percent !== undefined
      ? progressStats.percent
      : progressStats.filesDone !== undefined &&
          progressStats.filesTotal !== undefined &&
          progressStats.filesTotal > 0
        ? Math.min(
            100,
            Math.round((progressStats.filesDone / progressStats.filesTotal) * 100)
          )
        : undefined;

  const hasContent = (busy && liveLines.length > 0) || Boolean(completedRaw);

  async function handleCopy() {
    const raw = busy && liveLines.length > 0 ? liveLines.join("\n") : completedRaw;
    if (!raw) return;
    const prefix = output && !busy ? `$ ${output.command}\n` : "";
    try {
      await navigator.clipboard.writeText(`${prefix}${stripAnsi(raw)}`.trim());
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // ignore clipboard errors
    }
  }

  const panel = (
    <aside
      aria-label="Live Log Panel"
      className={cn(
        "flex h-full w-[360px] max-w-[92vw] shrink-0 flex-col border-l border-border bg-card text-card-foreground",
        overlayMode && "fixed inset-y-0 right-0 z-50 shadow-2xl"
      )}
    >
      {/* Header */}
      <div className="flex h-13 shrink-0 items-center justify-between gap-2 border-b border-border px-3.5">
        <div className="flex items-center gap-2 min-w-0">
          <Terminal className="h-4 w-4 shrink-0 text-primary" />
          <span className="text-xs font-semibold tracking-tight">Live Logs</span>
          {busy ? (
            <Badge variant="default" className="text-[10px]">
              Running
            </Badge>
          ) : output ? (
            <Badge
              variant={output.ok ? "success" : "destructive"}
              className="text-[10px]"
            >
              {output.ok ? "OK" : `Exit ${output.exit_code}`}
            </Badge>
          ) : null}
        </div>

        <div className="flex items-center gap-1">
          {hasContent && (
            <>
              <Button
                variant="ghost"
                size="icon-sm"
                className="text-muted-foreground hover:text-foreground"
                onClick={() => void handleCopy()}
                aria-label="Copy logs"
                title={copied ? "Copied" : "Copy logs"}
              >
                {copied ? (
                  <Check className="h-3.5 w-3.5 text-success" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
              </Button>
              {!busy && (
                <Button
                  variant="ghost"
                  size="icon-sm"
                  className="text-muted-foreground hover:text-foreground"
                  onClick={onClear}
                  aria-label="Clear logs"
                  title="Clear logs"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </Button>
              )}
            </>
          )}
          <Button
            variant="ghost"
            size="icon-sm"
            className="text-muted-foreground hover:text-foreground"
            onClick={onClose}
            aria-label="Collapse log panel"
            title="Collapse log panel (Ctrl+L)"
          >
            <PanelRightClose className="h-4 w-4" />
          </Button>
        </div>
      </div>

      {/* Active Job Strip */}
      {busy && activeJob && (
        <div className="shrink-0 border-b border-border bg-primary/5 p-3 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-primary" />
              <span className="truncate text-xs font-medium">{activeJob}</span>
            </div>
            <Button
              variant="outline"
              size="xs"
              className="gap-1"
              onClick={onCancelJob}
            >
              <Square className="h-2.5 w-2.5 fill-current" />
              Cancel
            </Button>
          </div>
          <Progress
            value={computedPercent}
            indeterminate={computedPercent === undefined}
          />
          <div className="flex items-center justify-between font-mono text-[10px] text-muted-foreground tabular-nums">
            <span className="truncate max-w-[180px]">
              {progressStats.currentStage || "Processing…"}
            </span>
            <span>
              {computedPercent !== undefined ? `${computedPercent}% · ` : ""}
              {progressStats.speedMbps && progressStats.speedMbps > 0
                ? `${progressStats.speedMbps.toFixed(1)} MB/s · `
                : ""}
              {elapsedSec}s
            </span>
          </div>
        </div>
      )}

      {/* Command Banner + Log Body */}
      <div className="flex min-h-0 flex-1 flex-col p-3">
        {!hasContent ? (
          <div className="flex flex-1 flex-col items-center justify-center text-center text-xs text-muted-foreground px-4">
            <Terminal className="mb-2 h-6 w-6 opacity-35" />
            <p className="font-medium text-foreground/80">Log Output</p>
            <p className="mt-1 text-[11px] opacity-75">
              Unpack, repack, patch, and device logs stream here in real time.
            </p>
          </div>
        ) : (
          <div className="flex min-h-0 flex-1 flex-col gap-2">
            {output && !busy && (
              <div className="shrink-0 rounded-md border border-border bg-muted/40 px-2.5 py-1.5 font-mono text-[11px] text-muted-foreground break-all">
                $ {output.command}
              </div>
            )}
            <pre
              ref={preRef}
              onScroll={(e) => {
                const el = e.currentTarget;
                stickToBottomRef.current =
                  el.scrollHeight - el.scrollTop - el.clientHeight < 40;
              }}
              className="min-h-0 flex-1 overflow-auto rounded-lg border border-border bg-background p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-words"
            >
              {busy && liveLines.length > 0
                ? liveLines.map((line, i) => (
                    <div key={i}>{line}</div>
                  ))
                : renderedCompleted}
            </pre>
          </div>
        )}
      </div>
    </aside>
  );

  if (overlayMode) {
    return (
      <>
        <div
          aria-hidden="true"
          onClick={onClose}
          className="fixed inset-0 z-40 bg-overlay backdrop-blur-[2px]"
        />
        {panel}
      </>
    );
  }

  return panel;
}
