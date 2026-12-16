import { type ReactNode, useEffect, useMemo, useState } from "react";
import { Check, Copy, Terminal, Trash2, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { CommandOutput } from "@/lib/tauri";
import { cn } from "@/lib/utils";

const ANSI_RE = /\x1b\[([0-9;]*)m/g;

function stripAnsi(input: string): string {
  return input.replace(ANSI_RE, "");
}

function renderAnsi(input: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  let lastIndex = 0;
  let bold = false;
  let dim = false;
  let italic = false;
  let colorClass = "";
  let key = 0;

  for (const match of input.matchAll(ANSI_RE)) {
    const idx = match.index ?? 0;
    if (idx > lastIndex) {
      const chunk = input.slice(lastIndex, idx);
      const cls = cn(
        bold && "font-semibold",
        dim && "opacity-55",
        italic && "italic",
        colorClass
      );
      nodes.push(
        cls ? (
          <span key={key++} className={cls}>
            {chunk}
          </span>
        ) : (
          chunk
        )
      );
    }

    const codes = (match[1] || "0").split(";").map((c) => parseInt(c, 10) || 0);
    for (const code of codes) {
      if (code === 0) {
        bold = false;
        dim = false;
        italic = false;
        colorClass = "";
      } else if (code === 1) {
        bold = true;
      } else if (code === 2) {
        dim = true;
      } else if (code === 3) {
        italic = true;
      } else if (code === 31 || code === 91) {
        colorClass = "text-red-500 dark:text-red-400";
      } else if (code === 32 || code === 92) {
        colorClass = "text-emerald-600 dark:text-emerald-400";
      } else if (code === 33 || code === 93) {
        colorClass = "text-amber-600 dark:text-amber-400";
      } else if (code === 34 || code === 94) {
        colorClass = "text-blue-600 dark:text-blue-400";
      } else if (code === 35 || code === 95) {
        colorClass = "text-purple-600 dark:text-purple-400";
      } else if (code === 36 || code === 96) {
        colorClass = "text-cyan-600 dark:text-cyan-400";
      }
    }

    lastIndex = idx + match[0].length;
  }

  if (lastIndex < input.length) {
    const chunk = input.slice(lastIndex);
    const cls = cn(
      bold && "font-semibold",
      dim && "opacity-55",
      italic && "italic",
      colorClass
    );
    nodes.push(
      cls ? (
        <span key={key++} className={cls}>
          {chunk}
        </span>
      ) : (
        chunk
      )
    );
  }

  return nodes;
}

interface OutputSidebarProps {
  open: boolean;
  onClose: () => void;
  output: CommandOutput | null;
  onClear: () => void;
}

export function OutputSidebar({
  open,
  onClose,
  output,
  onClear,
}: OutputSidebarProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  const rawLog = output ? output.stdout || output.stderr || "(no output)" : "";
  const renderedLog = useMemo(() => renderAnsi(rawLog), [rawLog]);

  async function handleCopy() {
    if (!output) return;
    const text = `$ ${output.command}\n${stripAnsi(rawLog)}`.trim();
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // ignore clipboard errors
    }
  }

  return (
    <>
      {/* Blur Backdrop Overlay */}
      <div
        aria-hidden={!open}
        onClick={onClose}
        className={cn(
          "fixed inset-0 z-40 bg-black/50 backdrop-blur-[2px] transition-opacity duration-200 ease-out",
          open ? "opacity-100" : "pointer-events-none opacity-0"
        )}
      />

      {/* Right Slide-in Sidebar */}
      <aside
        aria-label="Output Logs"
        aria-hidden={!open}
        className={cn(
          "fixed inset-y-0 right-0 z-50 flex w-[460px] max-w-[92vw] flex-col border-l border-border bg-card text-card-foreground shadow-2xl transition-transform duration-200 ease-out",
          open ? "translate-x-0" : "pointer-events-none translate-x-full"
        )}
      >
      <div className="flex h-13 shrink-0 items-center justify-between gap-2 border-b border-border px-4">
        <div className="flex min-w-0 items-center gap-2">
          <Terminal className="h-4 w-4 shrink-0 text-muted-foreground" />
          <span className="text-sm font-semibold tracking-tight">Logs</span>
        </div>

        <div className="flex items-center gap-1">
          {output && (
            <>
              <Button
                variant="ghost"
                size="icon"
                className="h-8 w-8 text-muted-foreground hover:text-foreground"
                onClick={handleCopy}
                aria-label="Copy logs"
                title={copied ? "Copied" : "Copy logs"}
              >
                {copied ? (
                  <Check className="h-4 w-4 text-emerald-500" />
                ) : (
                  <Copy className="h-4 w-4" />
                )}
              </Button>
              <Button
                variant="ghost"
                size="icon"
                className="h-8 w-8 text-muted-foreground hover:text-foreground"
                onClick={onClear}
                aria-label="Clear logs"
                title="Clear logs"
              >
                <Trash2 className="h-4 w-4" />
              </Button>
            </>
          )}
          <Button
            variant="ghost"
            size="icon"
            className="h-8 w-8 text-muted-foreground hover:text-foreground"
            onClick={onClose}
            aria-label="Close logs"
            title="Close logs"
          >
            <X className="h-4 w-4" />
          </Button>
        </div>
      </div>

      <div className="flex min-h-0 flex-1 flex-col p-4">
        {!output ? (
          <div className="flex flex-1 flex-col items-center justify-center text-center text-xs text-muted-foreground">
            <Terminal className="mb-2.5 h-6 w-6 opacity-40" />
            <p>No command output yet.</p>
            <p className="mt-1 opacity-75">
              Run any action to stream logs here.
            </p>
          </div>
        ) : (
          <div className="flex min-h-0 flex-1 flex-col gap-3">
            <div className="shrink-0 rounded-md bg-muted/50 px-3 py-2 font-mono text-[11px] text-muted-foreground break-all">
              $ {output.command}
            </div>
            <pre className="min-h-0 flex-1 overflow-auto rounded-lg border border-border bg-background p-3.5 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words">
              {renderedLog}
            </pre>
          </div>
        )}
      </div>
      </aside>
    </>
  );
}
