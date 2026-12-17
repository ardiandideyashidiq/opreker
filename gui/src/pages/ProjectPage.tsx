import { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  Activity,
  Archive,
  CheckCircle2,
  FileSearch,
  FolderArchive,
  FolderOpen,
  FolderPlus,
  MoreHorizontal,
  Package,
  Pencil,
  Play,
  RefreshCw,
  Search,
  Smartphone,
  Trash2,
  Upload,
  Wrench,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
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
  detectOriginBadge,
  formatBytes,
  openInFileManager,
  type OriginFile,
  type OutputFile,
  type ProjectScan,
  type ProjectSummary,
  type WorkTarget,
} from "@/lib/project";
import { pickFile } from "@/lib/tauri";
import { cn } from "@/lib/utils";

export type ProjectMode = "unpack" | "repack" | "output";

const PROJECT_MODES: ProjectMode[] = ["unpack", "repack", "output"];

interface ProjectPageProps {
  projects: ProjectSummary[];
  activeProject: ProjectScan | null;
  mode: ProjectMode;
  onModeChange: (m: ProjectMode) => void;
  loading: boolean;
  busy: boolean;
  onSelectProject: (name: string) => void | Promise<void>;
  onOpenNewProject: () => void;
  onOpenRenameProject: () => void;
  onOpenDeleteProject: () => void;
  onRefresh: () => void | Promise<void>;
  onImportFirmware: (path: string) => void | Promise<void>;
  onInspectFile: (
    name: string,
    path: string,
    canUnpack?: boolean,
    originFile?: OriginFile
  ) => void;
  onUnpackSelected: (files: OriginFile[]) => void;
  onRepackSelected: (targets: WorkTarget[]) => void;
  onCheckStatus: (target: WorkTarget) => void;
  onDeleteItem: (name: string, path: string) => void;
  onFlashOutput: (file: OutputFile) => void;
  onOpenToolById: (toolId: string) => void;
}

const QUICK_UTILITIES = [
  { id: "convert", label: "Format Convert" },
  { id: "merge-super", label: "Merge Super" },
  { id: "merge-qcom", label: "Merge Qcom" },
  { id: "trim-raw", label: "Trim Raw" },
  { id: "resize-ext4", label: "Resize Ext4" },
  { id: "avb-make-vbmeta", label: "Make VBMeta" },
];

export function ProjectPage({
  projects,
  activeProject,
  mode,
  onModeChange,
  loading,
  busy,
  onSelectProject,
  onOpenNewProject,
  onOpenRenameProject,
  onOpenDeleteProject,
  onRefresh,
  onImportFirmware,
  onInspectFile,
  onUnpackSelected,
  onRepackSelected,
  onCheckStatus,
  onDeleteItem,
  onFlashOutput,
  onOpenToolById,
}: ProjectPageProps) {
  const [search, setSearch] = useState("");
  const [selectedOrigin, setSelectedOrigin] = useState<Record<string, boolean>>({});
  const [selectedWork, setSelectedWork] = useState<Record<string, boolean>>({});
  const [dropActive, setDropActive] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const menuTriggerRef = useRef<HTMLButtonElement | null>(null);
  const panelIdPrefix = useId();

  useEffect(() => {
    if (!menuOpen) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        e.preventDefault();
        setMenuOpen(false);
        menuTriggerRef.current?.focus();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [menuOpen]);

  const projectOptions: SelectOption[] = projects.map((p) => ({
    value: p.name,
    label: p.name,
    description: p.active_slot ? `slot ${p.active_slot}` : undefined,
  }));

  const originFiles = useMemo(() => {
    const list = activeProject?.origin ?? [];
    const q = search.trim().toLowerCase();
    return q ? list.filter((f) => f.name.toLowerCase().includes(q)) : list;
  }, [activeProject, search]);

  const workTargets = useMemo(() => {
    const list = activeProject?.work ?? [];
    const q = search.trim().toLowerCase();
    return q ? list.filter((w) => w.name.toLowerCase().includes(q)) : list;
  }, [activeProject, search]);

  const outputFiles = useMemo(() => {
    const list = activeProject?.out ?? [];
    const q = search.trim().toLowerCase();
    return q ? list.filter((f) => f.name.toLowerCase().includes(q)) : list;
  }, [activeProject, search]);

  const checkedOriginFiles = useMemo(
    () => originFiles.filter((f) => selectedOrigin[f.path]),
    [originFiles, selectedOrigin]
  );

  const checkedWorkTargets = useMemo(
    () => workTargets.filter((w) => selectedWork[w.path]),
    [workTargets, selectedWork]
  );

  const allOriginChecked =
    originFiles.length > 0 && checkedOriginFiles.length === originFiles.length;
  const someOriginChecked =
    checkedOriginFiles.length > 0 && !allOriginChecked;

  const allWorkChecked =
    workTargets.length > 0 && checkedWorkTargets.length === workTargets.length;
  const someWorkChecked = checkedWorkTargets.length > 0 && !allWorkChecked;

  function toggleAllOrigin(next: boolean) {
    const map: Record<string, boolean> = { ...selectedOrigin };
    for (const f of originFiles) map[f.path] = next;
    setSelectedOrigin(map);
  }

  function toggleAllWork(next: boolean) {
    const map: Record<string, boolean> = { ...selectedWork };
    for (const w of workTargets) map[w.path] = next;
    setSelectedWork(map);
  }

  async function handleBrowseImport() {
    const picked = await pickFile({
      title: "Import ROM archive or firmware image into origin/",
    });
    if (picked) {
      await onImportFirmware(picked);
    }
  }

  function handleDrop(e: React.DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setDropActive(false);
    if (!activeProject) return;
    const file = e.dataTransfer.files?.[0] as (File & { path?: string }) | undefined;
    if (file?.path) {
      void onImportFirmware(file.path);
    }
  }

  const openFolderLabel =
    mode === "unpack"
      ? "Open origin/"
      : mode === "repack"
        ? "Open work/"
        : "Open out/";

  function handleOpenCurrentFolder() {
    if (!activeProject) return;
    const dir =
      mode === "unpack"
        ? activeProject.origin_dir
        : mode === "repack"
          ? activeProject.work_dir
          : activeProject.out_dir;
    void openInFileManager(dir);
  }

  function handleTabKeyDown(e: React.KeyboardEvent, idx: number) {
    if (e.key === "ArrowRight") {
      e.preventDefault();
      onModeChange(PROJECT_MODES[(idx + 1) % PROJECT_MODES.length]);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      onModeChange(
        PROJECT_MODES[(idx - 1 + PROJECT_MODES.length) % PROJECT_MODES.length]
      );
    }
  }

  return (
    <div
      className="relative space-y-4"
      onDragOver={(e) => {
        e.preventDefault();
        if (activeProject) setDropActive(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setDropActive(false);
      }}
      onDrop={handleDrop}
    >
      {/* Full-pane Drag & Drop Overlay */}
      {dropActive && (
        <div
          onDragLeave={() => setDropActive(false)}
          className="fixed inset-0 z-50 flex items-center justify-center bg-overlay backdrop-blur-sm"
        >
          <div className="flex flex-col items-center gap-3 rounded-2xl border-2 border-dashed border-primary bg-card px-12 py-10 shadow-2xl">
            <Upload className="h-10 w-10 text-primary" />
            <div className="text-base font-semibold">
              Drop ROM or Firmware Image Here
            </div>
            <div className="font-mono text-xs text-muted-foreground">
              Copies non-destructively into {activeProject?.name}/origin/
            </div>
          </div>
        </div>
      )}

      {/* Top Project Bar */}
      <Card>
        <CardContent className="pt-4">
          <div className="flex flex-wrap items-center gap-2">
            <div className="min-w-[200px] flex-1 sm:max-w-xs">
              <Select
                ariaLabel="Active project"
                value={activeProject?.name ?? ""}
                onValueChange={(val) => void onSelectProject(val)}
                options={projectOptions}
                placeholder={
                  projects.length === 0 ? "No projects yet" : "Select project…"
                }
                disabled={busy || loading || projects.length === 0}
              />
            </div>

            <Button
              variant="outline"
              onClick={handleOpenCurrentFolder}
              disabled={busy || !activeProject}
              className="gap-1.5"
            >
              <FolderOpen className="h-4 w-4" />
              <span>{openFolderLabel}</span>
            </Button>

            <Button
              variant="outline"
              onClick={() => void handleBrowseImport()}
              disabled={busy || !activeProject}
              className="gap-1.5"
            >
              <Upload className="h-4 w-4" />
              <span>Import ROM</span>
            </Button>

            <Tooltip content="Rescan origin/, work/, and out/">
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

            <Button
              variant="default"
              onClick={onOpenNewProject}
              disabled={busy}
              className="gap-1.5"
            >
              <FolderPlus className="h-4 w-4" />
              <span>New</span>
            </Button>

            {/* More Menu (...) */}
            <div className="relative">
              <Button
                ref={menuTriggerRef}
                variant="outline"
                size="icon"
                aria-label="Project actions"
                aria-haspopup="menu"
                aria-expanded={menuOpen}
                onClick={() => setMenuOpen((o) => !o)}
                disabled={busy}
              >
                <MoreHorizontal className="h-4 w-4" />
              </Button>
              {menuOpen && (
                <>
                  <div
                    className="fixed inset-0 z-30"
                    onClick={() => setMenuOpen(false)}
                  />
                  <div
                    role="menu"
                    aria-label="Project actions"
                    className="absolute right-0 z-40 mt-1.5 w-44 rounded-lg border border-border bg-popover p-1 shadow-xl"
                  >
                    <button
                      type="button"
                      role="menuitem"
                      disabled={!activeProject}
                      onClick={() => {
                        setMenuOpen(false);
                        onOpenRenameProject();
                      }}
                      className="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-xs hover:bg-accent disabled:opacity-40 cursor-pointer"
                    >
                      <Pencil className="h-3.5 w-3.5" />
                      <span>Rename Project</span>
                    </button>
                    <button
                      type="button"
                      role="menuitem"
                      disabled={!activeProject}
                      onClick={() => {
                        setMenuOpen(false);
                        onOpenDeleteProject();
                      }}
                      className="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-xs text-destructive hover:bg-destructive/10 disabled:opacity-40 cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      <span>Delete Project</span>
                    </button>
                  </div>
                </>
              )}
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Main Workbench Card */}
      {!activeProject ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-16 text-center">
            <FolderOpen className="mb-3 h-8 w-8 text-muted-foreground/60" />
            <div className="text-sm font-semibold">No Active Project</div>
            <p className="mt-1 max-w-md text-xs text-muted-foreground">
              Create a project to import ROM images into{" "}
              <code className="font-mono text-foreground">origin/</code>, edit in{" "}
              <code className="font-mono text-foreground">work/</code>, and repack
              losslessly into <code className="font-mono text-foreground">out/</code>.
            </p>
            <Button className="mt-4 gap-1.5" onClick={onOpenNewProject}>
              <FolderPlus className="h-4 w-4" />
              <span>Create First Project</span>
            </Button>
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader className="pb-3 space-y-3">
            {/* Mode Switcher + Search + Execute */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              {/* Segmented Mode Switcher */}
              <div
                className="inline-flex h-9 items-center rounded-lg border border-border bg-muted/40 p-1"
                role="tablist"
                aria-label="Project workbench mode"
              >
                <button
                  type="button"
                  role="tab"
                  id={`${panelIdPrefix}-tab-unpack`}
                  aria-selected={mode === "unpack"}
                  aria-controls={`${panelIdPrefix}-panel-unpack`}
                  onClick={() => onModeChange("unpack")}
                  onKeyDown={(e) => handleTabKeyDown(e, 0)}
                  className={cn(
                    "inline-flex h-7 items-center gap-1.5 rounded-md px-3 text-xs font-medium transition-colors cursor-pointer",
                    mode === "unpack"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground"
                  )}
                >
                  <Archive className="h-3.5 w-3.5" />
                  <span>Unpack</span>
                  <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                    {activeProject.origin.length}
                  </Badge>
                </button>
                <button
                  type="button"
                  role="tab"
                  id={`${panelIdPrefix}-tab-repack`}
                  aria-selected={mode === "repack"}
                  aria-controls={`${panelIdPrefix}-panel-repack`}
                  onClick={() => onModeChange("repack")}
                  onKeyDown={(e) => handleTabKeyDown(e, 1)}
                  className={cn(
                    "inline-flex h-7 items-center gap-1.5 rounded-md px-3 text-xs font-medium transition-colors cursor-pointer",
                    mode === "repack"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground"
                  )}
                >
                  <FolderArchive className="h-3.5 w-3.5" />
                  <span>Repack</span>
                  <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                    {activeProject.work.length}
                  </Badge>
                </button>
                <button
                  type="button"
                  role="tab"
                  id={`${panelIdPrefix}-tab-output`}
                  aria-selected={mode === "output"}
                  aria-controls={`${panelIdPrefix}-panel-output`}
                  onClick={() => onModeChange("output")}
                  onKeyDown={(e) => handleTabKeyDown(e, 2)}
                  className={cn(
                    "inline-flex h-7 items-center gap-1.5 rounded-md px-3 text-xs font-medium transition-colors cursor-pointer",
                    mode === "output"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground"
                  )}
                >
                  <Package className="h-3.5 w-3.5" />
                  <span>Output</span>
                  <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                    {activeProject.out.length}
                  </Badge>
                </button>
              </div>

              <div className="flex flex-1 items-center justify-end gap-2 min-w-[220px]">
                <div className="relative w-full max-w-xs">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
                  <Input
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Filter partitions or files…"
                    aria-label="Filter partitions or files"
                    className="h-8 pl-8 text-xs"
                  />
                </div>

                {mode === "unpack" && (
                  <Button
                    size="sm"
                    disabled={busy || checkedOriginFiles.length === 0}
                    onClick={() => onUnpackSelected(checkedOriginFiles)}
                    className="gap-1.5 shrink-0"
                  >
                    <Play className="h-3.5 w-3.5" />
                    <span>
                      Execute Unpack
                      {checkedOriginFiles.length > 0
                        ? ` (${checkedOriginFiles.length})`
                        : ""}
                    </span>
                  </Button>
                )}

                {mode === "repack" && (
                  <Button
                    size="sm"
                    disabled={busy || checkedWorkTargets.length === 0}
                    onClick={() => onRepackSelected(checkedWorkTargets)}
                    className="gap-1.5 shrink-0"
                  >
                    <Package className="h-3.5 w-3.5" />
                    <span>
                      Execute Repack
                      {checkedWorkTargets.length > 0
                        ? ` (${checkedWorkTargets.length})`
                        : ""}
                    </span>
                  </Button>
                )}
              </div>
            </div>
          </CardHeader>

          <CardContent className="space-y-4">
            {/* UNPACK MODE TABPANEL */}
            {mode === "unpack" && (
              <div
                role="tabpanel"
                id={`${panelIdPrefix}-panel-unpack`}
                aria-labelledby={`${panelIdPrefix}-tab-unpack`}
              >
                {originFiles.length === 0 ? (
                  <button
                    type="button"
                    onClick={() => void handleBrowseImport()}
                    className="flex w-full cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed border-border bg-muted/20 py-12 text-center hover:bg-muted/35 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    <Upload className="mb-2.5 h-6 w-6 text-muted-foreground" />
                    <div className="text-xs font-medium">
                      {activeProject.origin.length === 0
                        ? "Drop ROM zip / super.img / payload.bin / boot.img here, or click to import"
                        : "No matching files in origin/"}
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-muted-foreground">
                      {activeProject.origin_dir}
                    </div>
                  </button>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-10">
                          <Checkbox
                            checked={allOriginChecked}
                            indeterminate={someOriginChecked}
                            onCheckedChange={toggleAllOrigin}
                            ariaLabel="Select all origin files"
                          />
                        </TableHead>
                        <TableHead>Name</TableHead>
                        <TableHead className="w-28">Format</TableHead>
                        <TableHead className="w-28">Size</TableHead>
                        <TableHead className="w-60 text-right">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {originFiles.map((file) => {
                        const fmt = detectOriginBadge(file.name);
                        const checked = Boolean(selectedOrigin[file.path]);
                        return (
                          <TableRow key={file.path}>
                            <TableCell>
                              <Checkbox
                                checked={checked}
                                onCheckedChange={(c) =>
                                  setSelectedOrigin((prev) => ({
                                    ...prev,
                                    [file.path]: c,
                                  }))
                                }
                                ariaLabel={`Select ${file.name}`}
                              />
                            </TableCell>
                            <TableCell className="font-mono text-xs font-medium">
                              {file.name}
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline">{fmt.label}</Badge>
                            </TableCell>
                            <TableCell className="font-mono text-xs text-muted-foreground tabular-nums">
                              {formatBytes(file.size)}
                            </TableCell>
                            <TableCell className="text-right">
                              <div className="inline-flex items-center gap-1.5">
                                <Button
                                  variant="outline"
                                  size="xs"
                                  className="gap-1"
                                  disabled={busy}
                                  onClick={() =>
                                    onInspectFile(file.name, file.path, true, file)
                                  }
                                >
                                  <FileSearch className="h-3 w-3" />
                                  <span>Details</span>
                                </Button>
                                <Button
                                  variant="secondary"
                                  size="xs"
                                  className="gap-1"
                                  disabled={busy}
                                  onClick={() => onUnpackSelected([file])}
                                >
                                  <FolderArchive className="h-3 w-3" />
                                  <span>Unpack</span>
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon-sm"
                                  className="text-muted-foreground hover:text-destructive"
                                  disabled={busy}
                                  aria-label={`Delete ${file.name}`}
                                  onClick={() => onDeleteItem(file.name, file.path)}
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                )}
              </div>
            )}

            {/* REPACK MODE TABPANEL */}
            {mode === "repack" && (
              <div
                role="tabpanel"
                id={`${panelIdPrefix}-panel-repack`}
                aria-labelledby={`${panelIdPrefix}-tab-repack`}
              >
                {workTargets.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-border bg-muted/20 py-12 text-center text-xs text-muted-foreground">
                    No unpacked targets in <code className="font-mono">work/</code>{" "}
                    yet. Switch to <strong>Unpack</strong> to extract an image first.
                  </div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-10">
                          <Checkbox
                            checked={allWorkChecked}
                            indeterminate={someWorkChecked}
                            onCheckedChange={toggleAllWork}
                            ariaLabel="Select all work targets"
                          />
                        </TableHead>
                        <TableHead>Target</TableHead>
                        <TableHead className="w-32">Format</TableHead>
                        <TableHead className="w-28">Status</TableHead>
                        <TableHead className="w-64 text-right">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {workTargets.map((target) => {
                        const checked = Boolean(selectedWork[target.path]);
                        const clean =
                          target.status?.lossless_passthrough ??
                          target.lossless_passthrough;
                        const fmtLabel =
                          target.format ||
                          target.mode ||
                          target.status?.mode ||
                          "workspace";
                        return (
                          <TableRow key={target.path}>
                            <TableCell>
                              <Checkbox
                                checked={checked}
                                onCheckedChange={(c) =>
                                  setSelectedWork((prev) => ({
                                    ...prev,
                                    [target.path]: c,
                                  }))
                                }
                                ariaLabel={`Select ${target.name}`}
                              />
                            </TableCell>
                            <TableCell className="font-mono text-xs font-medium">
                              {target.name}
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline">{fmtLabel}</Badge>
                            </TableCell>
                            <TableCell>
                              {clean === true ? (
                                <Badge variant="success">
                                  <CheckCircle2 className="h-3 w-3" />
                                  Lossless
                                </Badge>
                              ) : clean === false ? (
                                <Badge variant="warning">Modified</Badge>
                              ) : (
                                <Badge variant="secondary">Unchecked</Badge>
                              )}
                            </TableCell>
                            <TableCell className="text-right">
                              <div className="inline-flex items-center gap-1.5">
                                <Button
                                  variant="outline"
                                  size="xs"
                                  className="gap-1"
                                  disabled={busy}
                                  onClick={() =>
                                    void openInFileManager(target.path)
                                  }
                                >
                                  <FolderOpen className="h-3 w-3" />
                                  <span>Edit</span>
                                </Button>
                                <Button
                                  variant="outline"
                                  size="xs"
                                  className="gap-1"
                                  disabled={busy}
                                  onClick={() => onCheckStatus(target)}
                                >
                                  <Activity className="h-3 w-3" />
                                  <span>Status</span>
                                </Button>
                                <Button
                                  variant="secondary"
                                  size="xs"
                                  className="gap-1"
                                  disabled={busy}
                                  onClick={() => onRepackSelected([target])}
                                >
                                  <Package className="h-3 w-3" />
                                  <span>Pack</span>
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon-sm"
                                  className="text-muted-foreground hover:text-destructive"
                                  disabled={busy}
                                  aria-label={`Delete ${target.name}`}
                                  onClick={() =>
                                    onDeleteItem(target.name, target.path)
                                  }
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                )}
              </div>
            )}

            {/* OUTPUT MODE TABPANEL */}
            {mode === "output" && (
              <div
                role="tabpanel"
                id={`${panelIdPrefix}-panel-output`}
                aria-labelledby={`${panelIdPrefix}-tab-output`}
              >
                {outputFiles.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-border bg-muted/20 py-12 text-center text-xs text-muted-foreground">
                    No repacked or patched artifacts in{" "}
                    <code className="font-mono">out/</code> yet.
                  </div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Artifact</TableHead>
                        <TableHead className="w-28">Type</TableHead>
                        <TableHead className="w-28">Size</TableHead>
                        <TableHead className="w-60 text-right">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {outputFiles.map((file) => {
                        const fmt = detectOriginBadge(file.name);
                        return (
                          <TableRow key={file.path}>
                            <TableCell className="font-mono text-xs font-medium">
                              {file.name}
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline">{fmt.label}</Badge>
                            </TableCell>
                            <TableCell className="font-mono text-xs text-muted-foreground tabular-nums">
                              {formatBytes(file.size)}
                            </TableCell>
                            <TableCell className="text-right">
                              <div className="inline-flex items-center gap-1.5">
                                <Button
                                  variant="outline"
                                  size="xs"
                                  className="gap-1"
                                  disabled={busy}
                                  onClick={() =>
                                    onInspectFile(file.name, file.path, false)
                                  }
                                >
                                  <FileSearch className="h-3 w-3" />
                                  <span>Details</span>
                                </Button>
                                <Button
                                  variant="secondary"
                                  size="xs"
                                  className="gap-1"
                                  disabled={busy}
                                  onClick={() => onFlashOutput(file)}
                                >
                                  <Smartphone className="h-3 w-3" />
                                  <span>Flash</span>
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon-sm"
                                  className="text-muted-foreground hover:text-destructive"
                                  disabled={busy}
                                  aria-label={`Delete ${file.name}`}
                                  onClick={() => onDeleteItem(file.name, file.path)}
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                )}
              </div>
            )}

            {/* Utilities Strip */}
            <div className="flex flex-wrap items-center gap-2 border-t border-border pt-3">
              <span className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground mr-1">
                <Wrench className="h-3 w-3" />
                Utilities:
              </span>
              {QUICK_UTILITIES.map((u) => (
                <Button
                  key={u.id}
                  variant="outline"
                  size="xs"
                  disabled={busy}
                  onClick={() => onOpenToolById(u.id)}
                >
                  {u.label}
                </Button>
              ))}
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
