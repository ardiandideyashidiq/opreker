import { Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";

export interface ProgressStats {
  percent?: number;
  filesDone?: number;
  filesTotal?: number;
  speedMbps?: number;
  currentStage?: string;
}

interface ProgressModalProps {
  open: boolean;
  label: string;
  elapsedSec: number;
  stats?: ProgressStats;
  onCancel?: () => void;
}

export function ProgressModal({
  open,
  label,
  elapsedSec,
  stats,
  onCancel,
}: ProgressModalProps) {
  if (!open) return null;

  const computedPercent =
    stats?.percent !== undefined
      ? stats.percent
      : stats?.filesDone !== undefined &&
          stats?.filesTotal !== undefined &&
          stats.filesTotal > 0
        ? Math.min(100, Math.round((stats.filesDone / stats.filesTotal) * 100))
        : undefined;

  const filesText =
    stats?.filesDone !== undefined && stats?.filesTotal !== undefined
      ? `${stats.filesDone.toLocaleString()} / ${stats.filesTotal.toLocaleString()}`
      : stats?.filesDone !== undefined
        ? `${stats.filesDone.toLocaleString()}`
        : "—";

  const speedText =
    stats?.speedMbps !== undefined && stats.speedMbps > 0
      ? `${stats.speedMbps.toFixed(1)} MB/s`
      : "—";

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-busy="true"
      aria-label={label || "Operation in progress"}
    >
      <div className="fixed inset-0 bg-black/55 backdrop-blur-[2px]" />
      <div className="relative z-10 w-full max-w-md rounded-xl border border-border bg-card p-6 text-card-foreground shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-muted">
              <Loader2 className="h-4 w-4 animate-spin text-foreground" />
            </div>
            <div className="min-w-0">
              <h2 className="truncate text-sm font-semibold tracking-tight">
                {label || "Working…"}
              </h2>
              <p className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
                {stats?.currentStage || "Running opreker…"}
              </p>
            </div>
          </div>
          {computedPercent !== undefined && (
            <span className="shrink-0 font-mono text-xs font-medium text-foreground tabular-nums">
              {computedPercent}%
            </span>
          )}
        </div>

        <div className="mt-5">
          <Progress
            value={computedPercent}
            indeterminate={computedPercent === undefined}
          />
        </div>

        <div className="mt-4 grid grid-cols-3 gap-2 rounded-lg border border-border bg-muted/30 p-3">
          <div>
            <div className="text-[11px] text-muted-foreground">Files</div>
            <div className="mt-0.5 font-mono text-xs font-medium tabular-nums">
              {filesText}
            </div>
          </div>
          <div>
            <div className="text-[11px] text-muted-foreground">Speed</div>
            <div className="mt-0.5 font-mono text-xs font-medium tabular-nums">
              {speedText}
            </div>
          </div>
          <div>
            <div className="text-[11px] text-muted-foreground">Elapsed</div>
            <div className="mt-0.5 font-mono text-xs font-medium tabular-nums">
              {elapsedSec}s
            </div>
          </div>
        </div>

        {onCancel && (
          <div className="mt-4 flex justify-end">
            <Button variant="outline" onClick={onCancel}>
              Cancel
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}
