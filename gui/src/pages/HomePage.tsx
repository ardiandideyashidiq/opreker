import {
  ArrowRight,
  CheckCircle2,
  FolderOpen,
  FolderPlus,
  Layers,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  formatBytes,
  openInFileManager,
  type ProjectScan,
  type ProjectSummary,
  type WorkspaceStats,
} from "@/lib/project";
import { isTauriRuntime } from "@/lib/tauri";

interface HomePageProps {
  projects: ProjectSummary[];
  activeProject: ProjectScan | null;
  stats: WorkspaceStats;
  busy: boolean;
  onSelectProject: (name: string) => void | Promise<void>;
  onOpenNewProject: () => void;
  onGoToProject: (mode?: "unpack" | "repack" | "output") => void;
  onGoToTools: () => void;
}

function formatRomInfo(romInfo: unknown): { key: string; value: string }[] {
  if (!romInfo || typeof romInfo !== "object") return [];
  return Object.entries(romInfo as Record<string, unknown>)
    .filter(([, v]) => v !== null && v !== undefined && String(v).trim() !== "")
    .slice(0, 6)
    .map(([k, v]) => ({
      key: k.replace(/_/g, " "),
      value: typeof v === "object" ? JSON.stringify(v) : String(v),
    }));
}

export function HomePage({
  projects,
  activeProject,
  stats,
  busy,
  onSelectProject,
  onOpenNewProject,
  onGoToProject,
  onGoToTools,
}: HomePageProps) {
  const originCount = activeProject?.origin.length ?? 0;
  const workCount = activeProject?.work.length ?? 0;
  const outCount = activeProject?.out.length ?? 0;
  const romEntries = formatRomInfo(activeProject?.metadata?.rom_info);

  return (
    <div className="space-y-5">
      {/* Active Project Header */}
      <Card>
        <CardContent className="pt-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="min-w-0 space-y-1">
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight">
                  {activeProject ? activeProject.name : "opreker Kitchen"}
                </h1>
                {activeProject?.metadata?.active_slot && (
                  <Badge variant="secondary">
                    slot {activeProject.metadata.active_slot}
                  </Badge>
                )}
              </div>
              <p className="truncate font-mono text-xs text-muted-foreground">
                {activeProject
                  ? activeProject.project_dir
                  : "Pure-Rust Android firmware workbench — unpack, modify, lossless-repack, patch, and flash."}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {activeProject ? (
                <>
                  <Button
                    variant="outline"
                    onClick={() => void openInFileManager(activeProject.project_dir)}
                    disabled={busy || !isTauriRuntime()}
                    className="gap-1.5"
                  >
                    <FolderOpen className="h-4 w-4" />
                    <span>Open Folder</span>
                  </Button>
                  <Button onClick={() => onGoToProject()} className="gap-1.5">
                    <span>Open Workbench</span>
                    <ArrowRight className="h-4 w-4" />
                  </Button>
                </>
              ) : (
                <Button
                  onClick={onOpenNewProject}
                  disabled={busy}
                  className="gap-1.5"
                >
                  <FolderPlus className="h-4 w-4" />
                  <span>New Project</span>
                </Button>
              )}
            </div>
          </div>

          {!isTauriRuntime() && (
            <div className="mt-4 flex items-center gap-2 rounded-lg border border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
              <Layers className="h-3.5 w-3.5 shrink-0" />
              <span>
                Browser preview mode — launch with{" "}
                <code className="font-mono text-foreground">bun run tauri dev</code>{" "}
                for local firmware &amp; device operations.
              </span>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Compact Workspace Metrics Strip */}
      <div className="grid grid-cols-2 divide-y divide-border rounded-xl border border-border bg-card lg:grid-cols-4 lg:divide-x lg:divide-y-0">
        <div className="px-4 py-3">
          <div className="text-[11px] text-muted-foreground">Projects</div>
          <div className="mt-1 font-mono text-base font-semibold tabular-nums">
            {projects.length}
          </div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[11px] text-muted-foreground">Project Size</div>
          <div className="mt-1 font-mono text-base font-semibold tabular-nums">
            {formatBytes(stats.project_size_bytes)}
          </div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[11px] text-muted-foreground">Disk Free</div>
          <div className="mt-1 font-mono text-base font-semibold tabular-nums">
            {formatBytes(stats.free_bytes)}
          </div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[11px] text-muted-foreground">Pipeline</div>
          <div className="mt-1 font-mono text-xs font-medium tabular-nums">
            {originCount} origin · {workCount} work · {outCount} out
          </div>
        </div>
      </div>

      {/* Work Partitions + ROM/Project Metadata + Quick Switch */}
      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0 pb-3">
            <CardTitle className="text-sm">Unpacked Targets (work/)</CardTitle>
            {activeProject && (
              <Button
                variant="ghost"
                size="xs"
                onClick={() => onGoToProject("repack")}
              >
                Go to Repack →
              </Button>
            )}
          </CardHeader>
          <CardContent className="space-y-4">
            {!activeProject || workCount === 0 ? (
              <div className="rounded-lg border border-dashed border-border py-8 text-center text-xs text-muted-foreground">
                {activeProject
                  ? "No unpacked partitions in work/ yet. Import & unpack firmware in Project."
                  : "Create or select a project to inspect unpacked partitions."}
              </div>
            ) : (
              <div className="flex flex-wrap gap-2">
                {activeProject.work.map((w) => {
                  const clean =
                    w.status?.lossless_passthrough ?? w.lossless_passthrough;
                  return (
                    <button
                      key={w.path}
                      type="button"
                      onClick={() => onGoToProject("repack")}
                      className="inline-flex min-h-7 items-center gap-1.5 rounded-md border border-border bg-muted/30 px-2.5 py-1 font-mono text-xs hover:border-primary/50 hover:bg-muted/60 cursor-pointer"
                    >
                      <span>{w.name}</span>
                      {clean === true && (
                        <CheckCircle2 className="h-3 w-3 text-success" />
                      )}
                      {clean === false && (
                        <span
                          className="h-2 w-2 rounded-full bg-warning"
                          title="Modified"
                        />
                      )}
                    </button>
                  );
                })}
              </div>
            )}

            {activeProject?.metadata && (
              <div className="border-t border-border pt-3 space-y-1.5 text-xs">
                <div className="text-[11px] font-medium text-muted-foreground">
                  Project Metadata
                </div>
                <div className="grid grid-cols-2 gap-x-4 gap-y-1 font-mono text-[11px]">
                  {activeProject.metadata.super_size ? (
                    <>
                      <span className="text-muted-foreground">Super size</span>
                      <span className="tabular-nums">
                        {formatBytes(activeProject.metadata.super_size)}
                      </span>
                    </>
                  ) : null}
                  {activeProject.metadata.updated_at && (
                    <>
                      <span className="text-muted-foreground">Updated</span>
                      <span className="truncate">
                        {activeProject.metadata.updated_at.replace("T", " ").replace("Z", "")}
                      </span>
                    </>
                  )}
                  {romEntries.map((entry) => (
                    <div key={entry.key} className="contents">
                      <span className="text-muted-foreground capitalize">
                        {entry.key}
                      </span>
                      <span className="truncate">{entry.value}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0 pb-3">
            <CardTitle className="text-sm">Projects &amp; Quick Jump</CardTitle>
            <Button variant="ghost" size="xs" onClick={onGoToTools}>
              Tools &amp; Patch →
            </Button>
          </CardHeader>
          <CardContent>
            {projects.length === 0 ? (
              <div className="rounded-lg border border-dashed border-border py-8 text-center text-xs text-muted-foreground">
                No projects found yet. Click <strong>New Project</strong> to start.
              </div>
            ) : (
              <div className="divide-y divide-border rounded-lg border border-border">
                {projects.slice(0, 6).map((p) => {
                  const isCurrent = p.name === activeProject?.name;
                  return (
                    <div
                      key={p.name}
                      className="flex items-center justify-between px-3 py-2"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="truncate font-mono text-xs font-medium">
                          {p.name}
                        </span>
                        {isCurrent && (
                          <Badge variant="default" className="text-[10px]">
                            Active
                          </Badge>
                        )}
                      </div>
                      <Button
                        size="xs"
                        variant={isCurrent ? "secondary" : "outline"}
                        disabled={busy}
                        onClick={() => {
                          if (!isCurrent) void onSelectProject(p.name);
                          onGoToProject();
                        }}
                      >
                        {isCurrent ? "Open" : "Switch"}
                      </Button>
                    </div>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
