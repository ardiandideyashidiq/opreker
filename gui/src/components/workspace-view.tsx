import { useState } from "react";
import {
  Activity,
  AlertTriangle,
  Archive,
  CheckCircle2,
  FileSearch,
  FolderArchive,
  FolderCog,
  FolderOpen,
  FolderPlus,
  Layers,
  Package,
  RefreshCw,
  Trash2,
  Upload,
  Wrench,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, type SelectOption } from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tooltip } from "@/components/ui/tooltip";
import {
  formatBytes,
  type OriginFile,
  type OutputFile,
  type ProjectScan,
  type ProjectSummary,
  type WorkTarget,
} from "@/lib/project";
import { isTauriRuntime, pickFile } from "@/lib/tauri";
import { cn } from "@/lib/utils";

type WorkspaceTab = "origin" | "work" | "out";

export interface WorkspaceViewProps {
  projects: ProjectSummary[];
  activeProject: ProjectScan | null;
  projectsRoot: string;
  resolvedProjectsRoot: string;
  loading: boolean;
  busy: boolean;
  error: string | null;
  onSelectProject: (name: string) => void | Promise<void>;
  onCreateProject: (name: string) => void | Promise<void>;
  onDeleteProject: (name: string) => void | Promise<void>;
  onChangeProjectsRoot: (root: string) => void | Promise<void>;
  onRefresh: () => void | Promise<void>;
  onImportFirmware: (sourcePath: string) => void | Promise<void>;
  onInspectFile: (path: string) => void;
  onUnpackOrigin: (file: OriginFile) => void;
  onRepackWork: (target: WorkTarget) => void;
  onPatchWork: (target: WorkTarget) => void;
  onCheckStatus: (target: WorkTarget) => void;
  createDialogOpen?: boolean;
  onCreateDialogOpenChange?: (open: boolean) => void;
}

function getWorkTargetStatus(target: WorkTarget): {
  label: string;
  variant: "success" | "warning" | "secondary";
} {
  if (target.status) {
    return target.status.lossless_passthrough
      ? { label: "Lossless", variant: "success" }
      : { label: "Modified", variant: "warning" };
  }
  if (typeof target.lossless_passthrough === "boolean") {
    return target.lossless_passthrough
      ? { label: "Lossless", variant: "success" }
      : { label: "Modified", variant: "warning" };
  }
  if (target.has_baseline === false) {
    return { label: "No Baseline", variant: "secondary" };
  }
  return { label: "Unchecked", variant: "secondary" };
}

export function WorkspaceView({
  projects,
  activeProject,
  projectsRoot,
  resolvedProjectsRoot,
  loading,
  busy,
  error,
  onSelectProject,
  onCreateProject,
  onDeleteProject,
  onChangeProjectsRoot,
  onRefresh,
  onImportFirmware,
  onInspectFile,
  onUnpackOrigin,
  onRepackWork,
  onPatchWork,
  onCheckStatus,
  createDialogOpen,
  onCreateDialogOpenChange,
}: WorkspaceViewProps) {
  const [tab, setTab] = useState<WorkspaceTab>("origin");
  const [internalNewOpen, setInternalNewOpen] = useState(false);
  const [newProjectName, setNewProjectName] = useState("");
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [rootDialogOpen, setRootDialogOpen] = useState(false);
  const [rootDraft, setRootDraft] = useState(projectsRoot);
  const [dropActive, setDropActive] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const isNewOpen = createDialogOpen ?? internalNewOpen;
  const setNewOpen = onCreateDialogOpenChange ?? setInternalNewOpen;

  const projectOptions: SelectOption[] = projects.map((p) => ({
    value: p.name,
    label: p.name,
    description: p.active_slot ? `slot ${p.active_slot}` : undefined,
  }));

  const originCount = activeProject?.origin.length ?? 0;
  const workCount = activeProject?.work.length ?? 0;
  const outCount = activeProject?.out.length ?? 0;

  async function handleBrowseImport() {
    setLocalError(null);
    const picked = await pickFile({
      title: "Import firmware image or archive to origin/",
    });
    if (picked) {
      await onImportFirmware(picked);
    }
  }

  async function handleCreateSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = newProjectName.trim();
    if (!trimmed) {
      setLocalError("Project name cannot be empty.");
      return;
    }
    if (!/^[a-zA-Z0-9._-]+$/.test(trimmed)) {
      setLocalError("Use letters, numbers, dots, underscores, or hyphens only.");
      return;
    }
    setLocalError(null);
    setNewOpen(false);
    setNewProjectName("");
    await onCreateProject(trimmed);
  }

  async function handleBrowseProjectsRoot() {
    const picked = await pickFile({
      directory: true,
      title: "Select workspace projects directory",
    });
    if (picked) {
      setRootDraft(picked);
    }
  }

  async function handleRootSubmit(e: React.FormEvent) {
    e.preventDefault();
    setRootDialogOpen(false);
    await onChangeProjectsRoot(rootDraft);
  }

  function handleDrop(e: React.DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setDropActive(false);
    setLocalError(null);
    const file = e.dataTransfer.files?.[0] as (File & { path?: string }) | undefined;
    if (!file) return;
    if (file.path) {
      void onImportFirmware(file.path);
    } else {
      setLocalError(
        "Drag-and-drop path unavailable in browser mode. Use Import Firmware to pick a file."
      );
    }
  }

  const displayError = localError || error;

  return (
    <div className="space-y-4">
      {/* Top Project Bar */}
      <Card>
        <CardContent className="pt-4">
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="min-w-[220px] flex-1 sm:max-w-xs">
              <Select
                ariaLabel="Active project"
                value={activeProject?.name ?? ""}
                onValueChange={(val) => void onSelectProject(val)}
                options={projectOptions}
                placeholder={
                  projects.length === 0 ? "No projects yet" : "Select a project…"
                }
                disabled={busy || loading || projects.length === 0}
              />
            </div>

            <Tooltip content="Create a new isolated project workspace">
              <Button
                variant="default"
                onClick={() => {
                  setLocalError(null);
                  setNewOpen(true);
                }}
                disabled={busy}
                className="gap-2"
              >
                <FolderPlus className="h-4 w-4" />
                <span>New Project</span>
              </Button>
            </Tooltip>

            <Tooltip content="Copy firmware image or archive non-destructively into origin/">
              <Button
                variant="outline"
                onClick={() => void handleBrowseImport()}
                disabled={busy || !activeProject}
                className="gap-2"
              >
                <Upload className="h-4 w-4" />
                <span>Import Firmware</span>
              </Button>
            </Tooltip>

            <Tooltip content="Rescan origin/, work/, and out/ directories">
              <Button
                variant="outline"
                size="icon"
                aria-label="Refresh project"
                onClick={() => void onRefresh()}
                disabled={busy || loading}
              >
                <RefreshCw className={cn("h-4 w-4", loading && "animate-spin")} />
              </Button>
            </Tooltip>

            <Tooltip
              content={`Workspace directory: ${projectsRoot || resolvedProjectsRoot || "default"}`}
            >
              <Button
                variant="outline"
                size="icon"
                aria-label="Customize workspace directory"
                onClick={() => {
                  setRootDraft(projectsRoot || resolvedProjectsRoot);
                  setRootDialogOpen(true);
                }}
                disabled={busy || loading}
              >
                <FolderCog className="h-4 w-4" />
              </Button>
            </Tooltip>

            <Tooltip content="Delete active project workspace">
              <Button
                variant="outline"
                size="icon"
                aria-label="Delete project"
                onClick={() => setDeleteOpen(true)}
                disabled={busy || !activeProject}
                className="text-muted-foreground hover:border-destructive/50 hover:text-destructive"
              >
                <Trash2 className="h-4 w-4" />
              </Button>
            </Tooltip>

            {activeProject && (
              <div className="ml-auto hidden items-center gap-2 lg:flex">
                <Badge variant="outline" className="max-w-[320px] truncate">
                  {activeProject.project_dir}
                </Badge>
                {activeProject.metadata?.active_slot && (
                  <Badge variant="secondary">
                    slot {activeProject.metadata.active_slot}
                  </Badge>
                )}
              </div>
            )}
          </div>

          {!isTauriRuntime() && (
            <div className="mt-3 flex items-center gap-2 rounded-md border border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
              <Layers className="h-3.5 w-3.5 shrink-0" />
              <span>
                Browser preview mode — launch with{" "}
                <code className="font-mono text-foreground">bun run tauri dev</code>{" "}
                to manage local project workspaces.
              </span>
            </div>
          )}

          {displayError && (
            <div className="mt-3 flex items-center gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
              <span className="truncate">{displayError}</span>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Empty State when no project is active */}
      {!activeProject ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-14 text-center">
            <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-lg border border-border bg-muted/40 text-muted-foreground">
              <FolderOpen className="h-5 w-5" />
            </div>
            <div className="text-sm font-medium text-foreground">
              No Active Project
            </div>
            <p className="mt-1 max-w-md text-xs text-muted-foreground">
              Create a project to organize source firmware in{" "}
              <code className="font-mono text-foreground">origin/</code>, unpacked
              targets in <code className="font-mono text-foreground">work/</code>,
              and repacked artifacts in{" "}
              <code className="font-mono text-foreground">out/</code>.
            </p>
            <Button
              className="mt-4 gap-2"
              onClick={() => {
                setLocalError(null);
                setNewOpen(true);
              }}
              disabled={busy}
            >
              <FolderPlus className="h-4 w-4" />
              <span>New Project</span>
            </Button>
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader className="pb-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <CardTitle>{activeProject.name}</CardTitle>
                <Badge variant="secondary">
                  {originCount + workCount + outCount} items
                </Badge>
              </div>

              {/* 3-Tab Segmented Switcher */}
              <div
                className="inline-flex h-10 items-center rounded-md border border-border bg-muted/40 p-1"
                role="tablist"
                aria-label="Workspace sections"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={tab === "origin"}
                  onClick={() => setTab("origin")}
                  className={cn(
                    "inline-flex h-8 items-center gap-2 rounded-sm px-3 text-xs font-medium transition-colors cursor-pointer",
                    tab === "origin"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground"
                  )}
                >
                  <Archive className="h-3.5 w-3.5" />
                  <span>Origin</span>
                  <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                    {originCount}
                  </Badge>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={tab === "work"}
                  onClick={() => setTab("work")}
                  className={cn(
                    "inline-flex h-8 items-center gap-2 rounded-sm px-3 text-xs font-medium transition-colors cursor-pointer",
                    tab === "work"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground"
                  )}
                >
                  <FolderArchive className="h-3.5 w-3.5" />
                  <span>Work</span>
                  <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                    {workCount}
                  </Badge>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={tab === "out"}
                  onClick={() => setTab("out")}
                  className={cn(
                    "inline-flex h-8 items-center gap-2 rounded-sm px-3 text-xs font-medium transition-colors cursor-pointer",
                    tab === "out"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground"
                  )}
                >
                  <Package className="h-3.5 w-3.5" />
                  <span>Output</span>
                  <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                    {outCount}
                  </Badge>
                </button>
              </div>
            </div>
          </CardHeader>

          <CardContent className="space-y-4">
            {/* ORIGIN TAB */}
            {tab === "origin" && (
              <>
                <div
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDropActive(true);
                  }}
                  onDragLeave={() => setDropActive(false)}
                  onDrop={handleDrop}
                  onClick={() => void handleBrowseImport()}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      void handleBrowseImport();
                    }
                  }}
                  className={cn(
                    "flex cursor-pointer items-center justify-between gap-4 rounded-lg border border-dashed px-4 py-3.5 transition-colors",
                    dropActive
                      ? "border-primary bg-primary/10 text-foreground"
                      : "border-border bg-muted/20 text-muted-foreground hover:border-border/80 hover:bg-muted/40"
                  )}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <Upload className="h-4 w-4 shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-foreground">
                        Drop firmware image or archive, or click to import
                      </div>
                      <div className="truncate font-mono text-[11px] text-muted-foreground">
                        Copies non-destructively into {activeProject.origin_dir}
                      </div>
                    </div>
                  </div>
                  <Badge variant="outline" className="shrink-0">
                    origin/
                  </Badge>
                </div>

                {originCount === 0 ? (
                  <div className="rounded-lg border border-border bg-muted/20 py-10 text-center text-xs text-muted-foreground">
                    No firmware files in <code className="font-mono">origin/</code> yet.
                  </div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Name</TableHead>
                        <TableHead className="w-32">Size</TableHead>
                        <TableHead className="w-56 text-right">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {activeProject.origin.map((file: OriginFile) => (
                        <TableRow key={file.path}>
                          <TableCell className="font-mono text-xs font-medium text-foreground">
                            {file.name}
                          </TableCell>
                          <TableCell className="font-mono text-xs text-muted-foreground">
                            {formatBytes(file.size)}
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="inline-flex items-center justify-end gap-2">
                              <Tooltip content="Inspect image headers and partitions">
                                <Button
                                  variant="outline"
                                  size="sm"
                                  onClick={() => onInspectFile(file.path)}
                                  disabled={busy}
                                  className="h-8 gap-1.5 text-xs"
                                >
                                  <FileSearch className="h-3.5 w-3.5" />
                                  <span>Inspect</span>
                                </Button>
                              </Tooltip>
                              <Tooltip content="Unpack image into work/">
                                <Button
                                  variant="default"
                                  size="sm"
                                  onClick={() => onUnpackOrigin(file)}
                                  disabled={busy}
                                  className="h-8 gap-1.5 text-xs"
                                >
                                  <FolderArchive className="h-3.5 w-3.5" />
                                  <span>Unpack → work/</span>
                                </Button>
                              </Tooltip>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </>
            )}

            {/* WORK TAB */}
            {tab === "work" && (
              <>
                {workCount === 0 ? (
                  <div className="rounded-lg border border-border bg-muted/20 py-10 text-center text-xs text-muted-foreground">
                    No unpacked targets in <code className="font-mono">work/</code> yet.
                    Unpack a file from <code className="font-mono">Origin</code> to begin.
                  </div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Name</TableHead>
                        <TableHead className="w-32">Format</TableHead>
                        <TableHead className="w-28">Size</TableHead>
                        <TableHead className="w-32">Status</TableHead>
                        <TableHead className="w-72 text-right">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {activeProject.work.map((target: WorkTarget) => {
                        const status = getWorkTargetStatus(target);
                        const formatLabel =
                          target.format ||
                          target.mode ||
                          target.status?.mode ||
                          "workspace";
                        return (
                          <TableRow key={target.path}>
                            <TableCell className="font-mono text-xs font-medium text-foreground">
                              {target.name}
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline">{formatLabel}</Badge>
                            </TableCell>
                            <TableCell className="font-mono text-xs text-muted-foreground">
                              {formatBytes(target.size)}
                            </TableCell>
                            <TableCell>
                              <Badge variant={status.variant}>
                                {status.variant === "success" && (
                                  <CheckCircle2 className="h-3 w-3" />
                                )}
                                {status.label}
                              </Badge>
                            </TableCell>
                            <TableCell className="text-right">
                              <div className="inline-flex items-center justify-end gap-2">
                                <Tooltip content="Repack target into out/">
                                  <Button
                                    variant="default"
                                    size="sm"
                                    onClick={() => onRepackWork(target)}
                                    disabled={busy}
                                    className="h-8 gap-1.5 text-xs"
                                  >
                                    <Package className="h-3.5 w-3.5" />
                                    <span>Repack → out/</span>
                                  </Button>
                                </Tooltip>
                                <Tooltip content="Open in Patching view">
                                  <Button
                                    variant="outline"
                                    size="sm"
                                    onClick={() => onPatchWork(target)}
                                    disabled={busy}
                                    className="h-8 gap-1.5 text-xs"
                                  >
                                    <Wrench className="h-3.5 w-3.5" />
                                    <span>Patch</span>
                                  </Button>
                                </Tooltip>
                                <Tooltip content="Check baseline lossless status">
                                  <Button
                                    variant="outline"
                                    size="sm"
                                    onClick={() => onCheckStatus(target)}
                                    disabled={busy}
                                    className="h-8 gap-1.5 text-xs"
                                  >
                                    <Activity className="h-3.5 w-3.5" />
                                    <span>Status</span>
                                  </Button>
                                </Tooltip>
                              </div>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                )}
              </>
            )}

            {/* OUTPUT TAB */}
            {tab === "out" && (
              <>
                {outCount === 0 ? (
                  <div className="rounded-lg border border-border bg-muted/20 py-10 text-center text-xs text-muted-foreground">
                    No repacked or patched artifacts in{" "}
                    <code className="font-mono">out/</code> yet.
                  </div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Name</TableHead>
                        <TableHead className="w-32">Size</TableHead>
                        <TableHead className="w-36 text-right">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {activeProject.out.map((file: OutputFile) => (
                        <TableRow key={file.path}>
                          <TableCell className="font-mono text-xs font-medium text-foreground">
                            {file.name}
                          </TableCell>
                          <TableCell className="font-mono text-xs text-muted-foreground">
                            {formatBytes(file.size)}
                          </TableCell>
                          <TableCell className="text-right">
                            <Tooltip content="Inspect output artifact">
                              <Button
                                variant="outline"
                                size="sm"
                                onClick={() => onInspectFile(file.path)}
                                disabled={busy}
                                className="h-8 gap-1.5 text-xs"
                              >
                                <FileSearch className="h-3.5 w-3.5" />
                                <span>Inspect</span>
                              </Button>
                            </Tooltip>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </>
            )}
          </CardContent>
        </Card>
      )}

      {/* New Project Dialog */}
      <Dialog open={isNewOpen} onOpenChange={setNewOpen}>
        <form onSubmit={(e) => void handleCreateSubmit(e)}>
          <DialogHeader>
            <DialogTitle>New Project Workspace</DialogTitle>
            <DialogDescription>
              Creates an isolated directory with{" "}
              <code className="font-mono">origin/</code>,{" "}
              <code className="font-mono">work/</code>,{" "}
              <code className="font-mono">out/</code>, and{" "}
              <code className="font-mono">logs/</code>.
            </DialogDescription>
          </DialogHeader>
          <div className="mt-4 space-y-2">
            <Input
              autoFocus
              value={newProjectName}
              onChange={(e) => setNewProjectName(e.target.value)}
              placeholder="e.g. pixel_ap3a_15"
              aria-label="Project name"
            />
            <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
              <span className="truncate font-mono">
                Location: {projectsRoot || resolvedProjectsRoot || "default"}
              </span>
              <button
                type="button"
                className="shrink-0 text-foreground underline underline-offset-2 hover:opacity-80 cursor-pointer"
                onClick={() => {
                  setNewOpen(false);
                  setRootDraft(projectsRoot || resolvedProjectsRoot);
                  setRootDialogOpen(true);
                }}
              >
                Change
              </button>
            </div>
          </div>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setNewOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={!newProjectName.trim() || busy}>
              Create Project
            </Button>
          </DialogFooter>
        </form>
      </Dialog>

      {/* Workspace Root Directory Dialog */}
      <Dialog open={rootDialogOpen} onOpenChange={setRootDialogOpen}>
        <form onSubmit={(e) => void handleRootSubmit(e)}>
          <DialogHeader>
            <DialogTitle>Workspace Directory</DialogTitle>
            <DialogDescription>
              Choose where project folders (<code className="font-mono">origin/</code>,{" "}
              <code className="font-mono">work/</code>, <code className="font-mono">out/</code>,{" "}
              <code className="font-mono">logs/</code>) are stored.
            </DialogDescription>
          </DialogHeader>
          <div className="mt-4 flex items-center gap-2">
            <Input
              autoFocus
              value={rootDraft}
              onChange={(e) => setRootDraft(e.target.value)}
              placeholder="Leave empty for system default"
              aria-label="Workspace directory path"
            />
            <Button
              type="button"
              variant="outline"
              onClick={() => void handleBrowseProjectsRoot()}
              disabled={busy}
            >
              Browse…
            </Button>
          </div>
          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                setRootDialogOpen(false);
                void onChangeProjectsRoot("");
              }}
              disabled={busy}
            >
              Use Default
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={() => setRootDialogOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={busy}>
              Save
            </Button>
          </DialogFooter>
        </form>
      </Dialog>

      {/* Delete Project Confirmation Dialog */}
      <Dialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <DialogHeader>
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-destructive" />
            <DialogTitle>Delete Project</DialogTitle>
          </div>
          <DialogDescription>
            Permanently delete project{" "}
            <code className="font-mono text-foreground">
              {activeProject?.name}
            </code>{" "}
            and all files in <code className="font-mono">origin/</code>,{" "}
            <code className="font-mono">work/</code>, and{" "}
            <code className="font-mono">out/</code>?
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={() => setDeleteOpen(false)}>
            Cancel
          </Button>
          <Button
            variant="destructive"
            onClick={() => {
              const name = activeProject?.name;
              setDeleteOpen(false);
              if (name) void onDeleteProject(name);
            }}
          >
            Delete Project
          </Button>
        </DialogFooter>
      </Dialog>
    </div>
  );
}
