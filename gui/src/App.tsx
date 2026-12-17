import { useCallback, useEffect, useMemo, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  FolderPlus,
  Moon,
  RefreshCw,
  Sun,
  Terminal,
} from "lucide-react";
import { CommandPalette, type PaletteAction } from "@/components/command-palette";
import { LogPanel, type ProgressStats } from "@/components/layout/LogPanel";
import {
  BOTTOM_NAV,
  PRIMARY_NAV,
  type SectionId,
  Sidebar,
} from "@/components/layout/Sidebar";
import { InspectModal } from "@/components/modals/InspectModal";
import {
  PackSettingsModal,
  type PackSettingsValue,
} from "@/components/modals/PackSettingsModal";
import {
  ConfirmActionModal,
  type ConfirmActionState,
  DeleteProjectModal,
  NewProjectModal,
  RenameProjectModal,
} from "@/components/modals/ProjectModals";
import { ToolRunnerModal } from "@/components/modals/ToolRunnerModal";
import { ToastContainer, type ToastItem, type ToastKind } from "@/components/ui/toast";
import {
  deleteProject,
  deleteProjectItem,
  fileStem,
  getWorkspaceStats,
  importToOrigin,
  initProject,
  listProjects,
  openProject,
  type OriginFile,
  type OutputFile,
  type ProjectScan,
  type ProjectSummary,
  renameProject,
  scanProject,
  type WorkspaceStats,
  type WorkTarget,
} from "@/lib/project";
import {
  type AppSettings,
  DEFAULT_SETTINGS,
  loadSettings,
  saveSettings,
} from "@/lib/settings";
import {
  type CommandOutput,
  isTauriRuntime,
  runTauriCommand,
} from "@/lib/tauri";
import { TOOLS, type ToolDefinition } from "@/lib/tools";
import { AboutPage } from "@/pages/AboutPage";
import { DeviceTriagePage } from "@/pages/DeviceTriagePage";
import { HomePage } from "@/pages/HomePage";
import { type ProjectMode, ProjectPage } from "@/pages/ProjectPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { ToolsPage } from "@/pages/ToolsPage";

export default function App() {
  const [settings, setSettings] = useState<AppSettings>(() => loadSettings());
  const [section, setSection] = useState<SectionId>("home");
  const [projectMode, setProjectMode] = useState<ProjectMode>("unpack");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(
    () => typeof window !== "undefined" && window.innerWidth < 960
  );
  const [narrowViewport, setNarrowViewport] = useState(
    () => typeof window !== "undefined" && window.innerWidth < 1180
  );

  // Job & log state
  const [busy, setBusy] = useState(false);
  const [activeJob, setActiveJob] = useState<string | null>(null);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [progressStats, setProgressStats] = useState<ProgressStats>({});
  const [liveLines, setLiveLines] = useState<string[]>([]);
  const [output, setOutput] = useState<CommandOutput | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  // Project state
  const [resolvedProjectsRoot, setResolvedProjectsRoot] = useState("");
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [activeProject, setActiveProject] = useState<ProjectScan | null>(null);
  const [projectLoading, setProjectLoading] = useState(false);
  const [workspaceStats, setWorkspaceStats] = useState<WorkspaceStats>({
    free_bytes: null,
    total_bytes: null,
    project_size_bytes: null,
  });

  // Modals & cross-page handoffs
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [newProjectOpen, setNewProjectOpen] = useState(false);
  const [renameProjectOpen, setRenameProjectOpen] = useState(false);
  const [deleteProjectOpen, setDeleteProjectOpen] = useState(false);
  const [confirmState, setConfirmState] = useState<ConfirmActionState | null>(null);
  const [activeTool, setActiveTool] = useState<ToolDefinition | null>(null);
  const [packModalTargets, setPackModalTargets] = useState<WorkTarget[] | null>(
    null
  );
  const [inspectState, setInspectState] = useState<{
    open: boolean;
    name: string;
    path: string;
    loading: boolean;
    output: CommandOutput | null;
    originFile?: OriginFile;
  }>({ open: false, name: "", path: "", loading: false, output: null });
  const [preselectedFlashFile, setPreselectedFlashFile] = useState<string | null>(
    null
  );

  const pushToast = useCallback(
    (kind: ToastKind, title: string, message?: string) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-3), { id, kind, title, message }]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4500);
    },
    []
  );

  const updateSettings = useCallback((patch: Partial<AppSettings>) => {
    setSettings((prev) => {
      const next = { ...prev, ...patch };
      saveSettings(next);
      return next;
    });
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", settings.theme === "dark");
  }, [settings.theme]);

  const refreshStats = useCallback(
    async (root?: string, projectDir?: string) => {
      if (!isTauriRuntime()) return;
      try {
        const s = await getWorkspaceStats(root || undefined, projectDir);
        setWorkspaceStats(s);
      } catch {
        // non-fatal
      }
    },
    []
  );

  const refreshProjects = useCallback(
    async (targetName?: string, rootOverride?: string) => {
      if (!isTauriRuntime()) return;
      const effectiveRoot =
        rootOverride !== undefined
          ? rootOverride || undefined
          : settings.projectsRoot || undefined;
      setProjectLoading(true);
      try {
        const listRes = await listProjects(effectiveRoot);
        if (listRes.root) setResolvedProjectsRoot(listRes.root);
        setProjects(listRes.projects);
        const chosen =
          targetName ??
          activeProject?.name ??
          listRes.last_project ??
          listRes.projects[0]?.name;
        if (chosen && listRes.projects.some((p) => p.name === chosen)) {
          const scan = await scanProject(chosen, effectiveRoot);
          setActiveProject(scan);
          void refreshStats(effectiveRoot, scan?.project_dir);
        } else {
          setActiveProject(null);
          void refreshStats(effectiveRoot, undefined);
        }
      } catch (err) {
        pushToast(
          "error",
          "Failed to scan projects",
          err instanceof Error ? err.message : String(err)
        );
      } finally {
        setProjectLoading(false);
      }
    },
    [activeProject?.name, pushToast, refreshStats, settings.projectsRoot]
  );

  useEffect(() => {
    if (!isTauriRuntime()) return;
    void refreshProjects(undefined, settings.projectsRoot);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [settings.projectsRoot]);

  // Responsive viewport listener
  useEffect(() => {
    const onResize = () => {
      if (window.innerWidth < 960) setSidebarCollapsed(true);
      setNarrowViewport(window.innerWidth < 1180);
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  // Elapsed timer while busy
  useEffect(() => {
    if (!busy) {
      setElapsedSec(0);
      setProgressStats({});
      return;
    }
    const id = window.setInterval(() => setElapsedSec((s) => s + 1), 1000);
    return () => window.clearInterval(id);
  }, [busy]);

  // Live progress listener
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let unlisten: (() => void) | undefined;
    let totalBytesSeen = 0;

    void listen<{ line: string; elapsed_ms: number }>(
      "opreker:progress",
      (event) => {
        const clean = event.payload.line.replace(/\x1b\[[0-9;]*m/g, "").trim();
        if (!clean) return;
        const elapsedSecNow = event.payload.elapsed_ms / 1000;
        const stageLine = clean.replace(
          /^\d{4}-\d{2}-\d{2}T[\d:.]+Z\s+(?:INFO|WARN|ERROR|DEBUG|TRACE)\s+/i,
          ""
        );
        setLiveLines((prev) => [...prev.slice(-150), stageLine]);

        setProgressStats((prev) => {
          const next: ProgressStats = { ...prev, currentStage: stageLine };
          const vb = clean.match(/\bvirtual_bytes=(\d+)/i);
          if (vb) totalBytesSeen = Number(vb[1]);

          const doneTotal = clean.match(/\bdone=(\d+)\s+total=(\d+)/i);
          const ratio = clean.match(/\b(\d+)\s*\/\s*(\d+)\b/);
          if (doneTotal) {
            next.filesDone = Number(doneTotal[1]);
            next.filesTotal = Number(doneTotal[2]);
          } else if (ratio) {
            next.filesDone = Number(ratio[1]);
            next.filesTotal = Number(ratio[2]);
          }

          const speedMatch = clean.match(/([\d.]+)\s*MB\/s/i);
          if (speedMatch) {
            next.speedMbps = Number(speedMatch[1]);
          } else if (
            totalBytesSeen > 0 &&
            next.filesDone !== undefined &&
            next.filesTotal !== undefined &&
            next.filesTotal > 0 &&
            elapsedSecNow >= 0.2
          ) {
            const est = totalBytesSeen * (next.filesDone / next.filesTotal);
            next.speedMbps = est / (1024 * 1024) / elapsedSecNow;
          }

          const pct = clean.match(/\b(\d{1,3})%/);
          if (pct) next.percent = Math.min(100, Number(pct[1]));
          return next;
        });
      }
    ).then((fn) => {
      unlisten = fn;
    });

    return () => unlisten?.();
  }, []);

  // Global keyboard shortcuts
  useEffect(() => {
    const allNav = [...PRIMARY_NAV, ...BOTTOM_NAV];
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((o) => !o);
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "l") {
        e.preventDefault();
        updateSettings({ logPanelOpen: !settings.logPanelOpen });
        return;
      }
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.isContentEditable)
      ) {
        return;
      }
      const match = allNav.find((item) => item.shortcut === e.key);
      if (match) {
        e.preventDefault();
        setSection(match.id);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [settings.logPanelOpen, updateSettings]);

  const execute = useCallback(
    async (
      cmd: string,
      args: Record<string, unknown> | undefined,
      jobLabel: string,
      onResult?: (res: CommandOutput) => void
    ): Promise<CommandOutput> => {
      setBusy(true);
      setActiveJob(jobLabel);
      setLiveLines([]);
      try {
        const res = await runTauriCommand(cmd, args);
        setOutput(res);
        onResult?.(res);
        if (res.ok) {
          pushToast("success", jobLabel.replace(/…$/, " complete"));
        } else {
          pushToast(
            "error",
            `${jobLabel.replace(/…$/, "")} failed`,
            res.stderr.trim() || `Exit code ${res.exit_code}`
          );
          updateSettings({ logPanelOpen: true });
        }
        return res;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const failOut: CommandOutput = {
          ok: false,
          exit_code: -1,
          stdout: "",
          stderr: msg,
          command: cmd,
        };
        setOutput(failOut);
        pushToast("error", "Operation error", msg);
        return failOut;
      } finally {
        setBusy(false);
        setActiveJob(null);
      }
    },
    [pushToast, updateSettings]
  );

  // Project handlers
  async function handleSelectProject(name: string) {
    setProjectLoading(true);
    try {
      const root = settings.projectsRoot || undefined;
      const scan = await openProject(name, root);
      setActiveProject(scan);
      void refreshStats(root, scan?.project_dir);
    } catch (err) {
      pushToast(
        "error",
        "Failed to open project",
        err instanceof Error ? err.message : String(err)
      );
    } finally {
      setProjectLoading(false);
    }
  }

  async function handleCreateProject(name: string) {
    setProjectLoading(true);
    try {
      const root = settings.projectsRoot || undefined;
      const scan = await initProject(name, root);
      const listRes = await listProjects(root);
      setProjects(listRes.projects);
      setActiveProject(scan);
      setSection("project");
      setProjectMode("unpack");
      void refreshStats(root, scan?.project_dir);
      pushToast("success", `Project "${name}" created`);
    } catch (err) {
      pushToast(
        "error",
        "Create project failed",
        err instanceof Error ? err.message : String(err)
      );
    } finally {
      setProjectLoading(false);
    }
  }

  async function handleRenameProject(newName: string) {
    if (!activeProject) return;
    setProjectLoading(true);
    try {
      const root = settings.projectsRoot || undefined;
      const scan = await renameProject(activeProject.name, newName, root);
      const listRes = await listProjects(root);
      setProjects(listRes.projects);
      setActiveProject(scan);
      void refreshStats(root, scan?.project_dir);
      pushToast("success", `Renamed to "${newName}"`);
    } catch (err) {
      pushToast(
        "error",
        "Rename failed",
        err instanceof Error ? err.message : String(err)
      );
    } finally {
      setProjectLoading(false);
    }
  }

  async function handleDeleteProject() {
    if (!activeProject) return;
    const oldName = activeProject.name;
    setProjectLoading(true);
    try {
      const root = settings.projectsRoot || undefined;
      await deleteProject(oldName, root);
      pushToast("success", `Deleted "${oldName}"`);
      await refreshProjects(undefined, settings.projectsRoot);
    } catch (err) {
      pushToast(
        "error",
        "Delete failed",
        err instanceof Error ? err.message : String(err)
      );
    } finally {
      setProjectLoading(false);
    }
  }

  async function handleImportFirmware(sourcePath: string) {
    if (!activeProject) return;
    const fileName = sourcePath.split(/[\\/]/).pop() || sourcePath;
    setBusy(true);
    setActiveJob(`Importing ${fileName}…`);
    setLiveLines([]);
    try {
      await importToOrigin(activeProject.origin_dir, sourcePath);
      await refreshProjects(activeProject.name);
      pushToast("success", `Imported ${fileName}`, "Saved to origin/");
    } catch (err) {
      pushToast(
        "error",
        "Import failed",
        err instanceof Error ? err.message : String(err)
      );
    } finally {
      setBusy(false);
      setActiveJob(null);
    }
  }

  async function handleInspectFile(
    name: string,
    path: string,
    canUnpack?: boolean,
    originFile?: OriginFile
  ) {
    setInspectState({
      open: true,
      name,
      path,
      loading: true,
      output: null,
      originFile: canUnpack ? originFile : undefined,
    });
    const res = await runTauriCommand("inspect_image", { path });
    setInspectState((prev) => ({ ...prev, loading: false, output: res }));
  }

  async function handleUnpackBatch(files: OriginFile[]) {
    if (!activeProject || files.length === 0) return;
    for (const file of files) {
      const outDir = `${activeProject.work_dir.replace(/[\\/]+$/, "")}/${fileStem(file.name)}`;
      const res = await execute("unpack_image", {
        path: file.path,
        outDir,
        noDeep: !settings.deepExtract,
      }, `Unpacking ${file.name}…`);
      if (!res.ok) break;
    }
    await refreshProjects(activeProject.name);
    setProjectMode("repack");
  }

  async function handleRepackBatch(
    targets: WorkTarget[],
    packOpts: PackSettingsValue
  ) {
    if (!activeProject || targets.length === 0) return;
    const sparseVal =
      packOpts.sparseMode === "sparse"
        ? true
        : packOpts.sparseMode === "raw"
          ? false
          : null;
    for (const target of targets) {
      const outPath = `${activeProject.out_dir.replace(/[\\/]+$/, "")}/${target.name}.img`;
      const res = await execute(
        "repack_workspace",
        {
          dir: target.path,
          outPath,
          compression: packOpts.compression,
          sparse: sparseVal,
          timestamp: packOpts.timestamp.trim()
            ? Number(packOpts.timestamp.trim())
            : null,
        },
        `Repacking ${target.name}…`
      );
      if (!res.ok) break;
    }
    await refreshProjects(activeProject.name);
    setProjectMode("output");
  }

  function handleDeleteItem(name: string, path: string) {
    if (!activeProject) return;
    setConfirmState({
      title: `Delete "${name}"`,
      description: `Permanently delete ${name} from disk?`,
      commandPreview: `rm -rf ${path}`,
      destructive: true,
      onConfirm: () => {
        void (async () => {
          try {
            await deleteProjectItem(path, activeProject.project_dir);
            pushToast("success", `Deleted ${name}`);
            await refreshProjects(activeProject.name);
          } catch (err) {
            pushToast(
              "error",
              "Delete failed",
              err instanceof Error ? err.message : String(err)
            );
          }
        })();
      },
    });
  }

  const paletteActions = useMemo<PaletteAction[]>(() => {
    const allNav = [...PRIMARY_NAV, ...BOTTOM_NAV];
    return [
      ...allNav.map((item) => ({
        id: `nav-${item.id}`,
        group: "Navigation" as const,
        label: item.label,
        hint: item.shortcut,
        icon: item.icon,
        run: () => setSection(item.id),
      })),
      {
        id: "new-project",
        group: "Workspace" as const,
        label: "New Project",
        icon: FolderPlus,
        run: () => setNewProjectOpen(true),
      },
      {
        id: "refresh-project",
        group: "Workspace" as const,
        label: "Refresh Active Project",
        icon: RefreshCw,
        run: () => void refreshProjects(activeProject?.name),
      },
      {
        id: "toggle-logs",
        group: "Workspace" as const,
        label: settings.logPanelOpen ? "Hide Live Logs" : "Show Live Logs",
        hint: "Ctrl+L",
        icon: Terminal,
        run: () => updateSettings({ logPanelOpen: !settings.logPanelOpen }),
      },
      {
        id: "toggle-theme",
        group: "Workspace" as const,
        label:
          settings.theme === "dark"
            ? "Switch to Light Mode"
            : "Switch to Dark Mode",
        icon: settings.theme === "dark" ? Sun : Moon,
        run: () =>
          updateSettings({
            theme: settings.theme === "dark" ? "light" : "dark",
          }),
      },
    ];
  }, [
    activeProject?.name,
    refreshProjects,
    settings.logPanelOpen,
    settings.theme,
    updateSettings,
  ]);

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-background text-foreground">
      {/* Left Navigation */}
      <Sidebar
        section={section}
        onSelectSection={setSection}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        activeProjectName={activeProject?.name}
        logsOpen={settings.logPanelOpen}
        onToggleLogs={() =>
          updateSettings({ logPanelOpen: !settings.logPanelOpen })
        }
        onOpenPalette={() => setPaletteOpen(true)}
        lastOutput={output}
        busy={busy}
      />

      {/* Main Content */}
      <main className="min-w-0 flex-1 overflow-y-auto p-5 sm:p-6">
        {section === "home" && (
          <HomePage
            projects={projects}
            activeProject={activeProject}
            stats={workspaceStats}
            busy={busy}
            onSelectProject={handleSelectProject}
            onOpenNewProject={() => setNewProjectOpen(true)}
            onGoToProject={(mode) => {
              if (mode) setProjectMode(mode);
              setSection("project");
            }}
            onGoToTools={() => setSection("tools")}
          />
        )}

        {section === "project" && (
          <ProjectPage
            projects={projects}
            activeProject={activeProject}
            mode={projectMode}
            onModeChange={setProjectMode}
            loading={projectLoading}
            busy={busy}
            onSelectProject={handleSelectProject}
            onOpenNewProject={() => setNewProjectOpen(true)}
            onOpenRenameProject={() => setRenameProjectOpen(true)}
            onOpenDeleteProject={() => setDeleteProjectOpen(true)}
            onRefresh={() => refreshProjects(activeProject?.name)}
            onImportFirmware={handleImportFirmware}
            onInspectFile={(name, path, canUnpack, file) =>
              void handleInspectFile(name, path, canUnpack, file)
            }
            onUnpackSelected={(files) => void handleUnpackBatch(files)}
            onRepackSelected={(targets) => setPackModalTargets(targets)}
            onCheckStatus={(target) =>
              void execute(
                "workspace_status",
                { dir: target.path },
                `Checking ${target.name} status…`,
                () => {
                  updateSettings({ logPanelOpen: true });
                  void refreshProjects(activeProject?.name);
                }
              )
            }
            onDeleteItem={handleDeleteItem}
            onFlashOutput={(file: OutputFile) => {
              setPreselectedFlashFile(file.path);
              setSection("device");
            }}
            onOpenToolById={(id) => {
              const found = TOOLS.find((t) => t.id === id);
              if (found) setActiveTool(found);
            }}
          />
        )}

        {section === "tools" && (
          <ToolsPage busy={busy} onSelectTool={setActiveTool} />
        )}

        {section === "device" && (
          <DeviceTriagePage
            activeProject={activeProject}
            busy={busy}
            preselectedFlashFile={preselectedFlashFile}
            onClearPreselectedFlashFile={() => setPreselectedFlashFile(null)}
            onRunCommand={(cmd, args, label, onRes) =>
              void execute(cmd, args, label, onRes)
            }
            onRequestConfirm={setConfirmState}
          />
        )}

        {section === "settings" && (
          <SettingsPage
            settings={settings}
            resolvedProjectsRoot={resolvedProjectsRoot}
            onUpdateSettings={updateSettings}
            onResetSettings={() => {
              saveSettings(DEFAULT_SETTINGS);
              setSettings(DEFAULT_SETTINGS);
              pushToast("info", "Settings reset to defaults");
            }}
          />
        )}

        {section === "about" && <AboutPage />}
      </main>

      {/* Right-Side Docked (or Overlay on narrow screens) Live Log Panel */}
      <LogPanel
        open={settings.logPanelOpen}
        overlayMode={narrowViewport}
        onClose={() => updateSettings({ logPanelOpen: false })}
        busy={busy}
        activeJob={activeJob}
        elapsedSec={elapsedSec}
        progressStats={progressStats}
        liveLines={liveLines}
        onCancelJob={() => void runTauriCommand("cancel_active_command")}
        output={output}
        onClear={() => {
          setOutput(null);
          setLiveLines([]);
        }}
      />

      {/* Modals */}
      <NewProjectModal
        open={newProjectOpen}
        onOpenChange={setNewProjectOpen}
        projectsRoot={settings.projectsRoot || resolvedProjectsRoot}
        busy={busy}
        onCreate={handleCreateProject}
      />

      <RenameProjectModal
        open={renameProjectOpen}
        onOpenChange={setRenameProjectOpen}
        currentName={activeProject?.name ?? ""}
        busy={busy}
        onRename={handleRenameProject}
      />

      <DeleteProjectModal
        open={deleteProjectOpen}
        onOpenChange={setDeleteProjectOpen}
        projectName={activeProject?.name ?? ""}
        busy={busy}
        onConfirm={handleDeleteProject}
      />

      <ConfirmActionModal
        state={confirmState}
        onClose={() => setConfirmState(null)}
      />

      <InspectModal
        open={inspectState.open}
        onOpenChange={(o) => setInspectState((prev) => ({ ...prev, open: o }))}
        fileName={inspectState.name}
        filePath={inspectState.path}
        loading={inspectState.loading}
        output={inspectState.output}
        onUnpack={
          inspectState.originFile
            ? () => void handleUnpackBatch([inspectState.originFile!])
            : undefined
        }
      />

      <PackSettingsModal
        open={packModalTargets !== null}
        onOpenChange={(o) => !o && setPackModalTargets(null)}
        targets={packModalTargets ?? []}
        outDir={activeProject?.out_dir ?? ""}
        defaultCompression={settings.defaultCompression}
        defaultSparseMode={settings.defaultSparseMode}
        onConfirmPack={(packOpts) => {
          const targets = packModalTargets ?? [];
          setPackModalTargets(null);
          void handleRepackBatch(targets, packOpts);
        }}
      />

      <ToolRunnerModal
        tool={activeTool}
        onClose={() => setActiveTool(null)}
        activeProject={activeProject}
        busy={busy}
        onRun={(tool, args) => {
          void execute(
            "run_opreker",
            { args },
            `Running ${tool.name}…`,
            () => {
              if (activeProject) void refreshProjects(activeProject.name);
            }
          );
        }}
      />

      <CommandPalette
        open={paletteOpen}
        onOpenChange={setPaletteOpen}
        actions={paletteActions}
      />

      <ToastContainer
        toasts={toasts}
        onDismiss={(id) =>
          setToasts((prev) => prev.filter((t) => t.id !== id))
        }
      />
    </div>
  );
}
