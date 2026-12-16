import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  FileSearch,
  FolderArchive,
  FolderOpen,
  FolderPlus,
  HardDrive,
  Info,
  Keyboard,
  Layers,
  Moon,
  Package,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  RefreshCw,
  Smartphone,
  Sun,
  Terminal,
  Upload,
  Wrench,
} from "lucide-react";
import { CommandPalette, type PaletteAction } from "@/components/command-palette";
import { OutputSidebar } from "@/components/output-sidebar";
import { ProgressModal, type ProgressStats } from "@/components/progress-modal";
import { WorkspaceView } from "@/components/workspace-view";
import { listen } from "@tauri-apps/api/event";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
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
  deleteProject,
  importToOrigin,
  initProject,
  listProjects,
  openProject,
  type OriginFile,
  type ProjectScan,
  type ProjectSummary,
  scanProject,
  type WorkTarget,
} from "@/lib/project";
import {
  type CommandOutput,
  isTauriRuntime,
  pickFile,
  runTauriCommand,
} from "@/lib/tauri";
import { cn } from "@/lib/utils";

type SectionId = "workspace" | "inspect" | "unpack" | "patch" | "device" | "triage";

interface PendingConfirm {
  title: string;
  description: string;
  commandPreview: string;
  cmd: string;
  args?: Record<string, unknown>;
  jobLabel: string;
}

const NAV_ITEMS: {
  id: SectionId;
  label: string;
  shortcut: string;
  icon: React.ComponentType<{ className?: string }>;
  description: string;
}[] = [
  {
    id: "workspace",
    label: "Workspace",
    shortcut: "1",
    icon: Layers,
    description: "Manage project workspaces, origin firmware, unpacked targets, and outputs",
  },
  {
    id: "inspect",
    label: "Inspect",
    shortcut: "2",
    icon: FileSearch,
    description: "Detect image formats, headers, partitions, and AVB metadata",
  },
  {
    id: "unpack",
    label: "Unpack & Repack",
    shortcut: "3",
    icon: FolderArchive,
    description: "Extract images and lossless-repack workspaces",
  },
  {
    id: "patch",
    label: "Patching",
    shortcut: "4",
    icon: Wrench,
    description: "Magisk, KernelSU, LK bootloader, fstab, SELinux, and ROM porting",
  },
  {
    id: "device",
    label: "Device",
    shortcut: "5",
    icon: Smartphone,
    description: "Pure-Rust ADB and Fastboot device controls",
  },
  {
    id: "triage",
    label: "Triage",
    shortcut: "6",
    icon: Activity,
    description: "Bootloop logcat, pstore, ELF dependencies, and DEX inspection",
  },
];

const PATCH_ACTIONS = [
  {
    id: "magisk-patch",
    label: "Magisk Patch",
    desc: "Patch boot/init_boot ramdisk for Magisk",
    flagHint: "boot.img",
    destructive: true,
  },
  {
    id: "ksu-patch",
    label: "KernelSU Patch",
    desc: "Patch boot image with KernelSU LKM/GKI",
    flagHint: "boot.img",
    destructive: true,
  },
  {
    id: "lk-patch",
    label: "LK Bootloader Patch",
    desc: "Patch MediaTek LK orange-state / unlock checks",
    flagHint: "lk.img",
    destructive: true,
  },
  {
    id: "patch-fstab",
    label: "Patch fstab",
    desc: "Remove avb / dm-verity / forceencrypt flags",
    flagHint: "fstab.qcom",
    destructive: true,
  },
  {
    id: "selinux-audit",
    label: "SELinux Audit",
    desc: "Check file_contexts and policy consistency",
    flagHint: "unpacked_dir",
    destructive: false,
  },
  {
    id: "detect-rom",
    label: "Detect ROM",
    desc: "Identify ROM flavor, SDK level, and build props",
    flagHint: "unpacked_dir",
    destructive: false,
  },
  {
    id: "merge-transsion",
    label: "Merge Transsion",
    desc: "Merge tr_* dynamic partitions into system/ and update build.prop + contexts",
    flagHint: "unpacked_dir",
    destructive: true,
  },
  {
    id: "vendor-64bit",
    label: "Vendor 64-bit Fix",
    desc: "Strip 32-bit OMX/zygote and switch vendor/odm props to 64-bit only",
    flagHint: "vendor_dir",
    destructive: true,
  },
  {
    id: "sepolicy-permissive",
    label: "SEPolicy Permissive",
    desc: "Inject typepermissive domains into *_sepolicy.cil and boot cmdline",
    flagHint: "unpacked_dir",
    destructive: true,
  },
  {
    id: "adb-on-boot",
    label: "ADB on Boot",
    desc: "Enable early ADB USB config in init.*.rc and debuggable build.prop",
    flagHint: "unpacked_dir",
    destructive: true,
  },
] as const;

const COMPRESSION_OPTIONS = [
  { value: "lz4", label: "lz4 (fast)" },
  { value: "lz4hc", label: "lz4hc (smaller)" },
  { value: "zstd", label: "zstd (compact)" },
] as const;

const TRIAGE_OPTIONS = [
  {
    value: "triage-logcat",
    label: "Logcat Triage",
    description: "Analyze Android logcat dumps for crashes and bootloops",
  },
  {
    value: "triage-pstore",
    label: "Pstore / Ramoops",
    description: "Inspect kernel panic and console-ramoops logs",
  },
  {
    value: "check-deps",
    label: "ELF Dependencies",
    description: "Audit shared library dependencies and missing symbols",
  },
  {
    value: "inspect-dex",
    label: "Inspect DEX",
    description: "Inspect Dalvik executable headers and class listings",
  },
] as const;

function InfoTip({
  content,
  side = "right",
}: {
  content: string;
  side?: "top" | "bottom" | "left" | "right";
}) {
  return (
    <Tooltip content={content} side={side}>
      <button
        type="button"
        aria-label={content}
        className="inline-flex h-5 w-5 items-center justify-center rounded-full text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring cursor-pointer"
      >
        <Info className="h-3.5 w-3.5" />
      </button>
    </Tooltip>
  );
}

function parseInspectRows(
  out: CommandOutput | null
): { key: string; value: string }[] {
  if (!out?.ok || !out.stdout.trim()) return [];
  try {
    const data = JSON.parse(out.stdout) as Record<string, unknown>;
    return Object.entries(data)
      .filter(([, v]) => v !== null && v !== undefined)
      .map(([k, v]) => ({
        key: k,
        value: typeof v === "object" ? JSON.stringify(v) : String(v),
      }));
  } catch {
    return [];
  }
}

function parseDeviceRows(
  out: CommandOutput | null,
  mode: "adb" | "fastboot"
): { serial: string; state: string; mode: string }[] {
  if (!out?.ok || !out.stdout.trim()) return [];
  return out.stdout
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.toLowerCase().startsWith("list of devices"))
    .map((line) => {
      const [serial, ...rest] = line.split(/\s+/);
      return {
        serial: serial || line,
        state: rest.join(" ") || "connected",
        mode: mode.toUpperCase(),
      };
    });
}

function parseStatusRows(
  out: CommandOutput | null
): { target: string; state: "lossless" | "modified" | "info"; detail: string }[] {
  if (!out?.ok || !out.stdout.trim()) return [];
  return out.stdout
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 40)
    .map((line) => {
      const lower = line.toLowerCase();
      const state =
        lower.includes("modified") || lower.includes("dirty") || lower.includes("changed")
          ? "modified"
          : lower.includes("clean") || lower.includes("unchanged") || lower.includes("lossless")
            ? "lossless"
            : "info";
      const [target, ...rest] = line.split(/[:\t]+/);
      return {
        target: target?.trim() || line,
        state,
        detail: rest.join(" ").trim() || line,
      };
    });
}

function parseTriageRows(
  out: CommandOutput | null
): { level: "error" | "warn" | "info"; line: string }[] {
  if (!out?.ok || !out.stdout.trim()) return [];
  return out.stdout
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 60)
    .map((line) => {
      const lower = line.toLowerCase();
      const level =
        lower.includes("fatal") || lower.includes("error") || lower.includes("panic") || lower.includes("missing")
          ? "error"
          : lower.includes("warn")
            ? "warn"
            : "info";
      return { level, line };
    });
}

function fileStem(fileName: string): string {
  const withoutGz = fileName.replace(/\.(img|bin|zip|tar|gz|xz|zst|br|new\.dat)$/i, "");
  return withoutGz || fileName;
}

export default function App() {
  const [section, setSection] = useState<SectionId>("workspace");
  const [dark, setDark] = useState(true);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(
    () => typeof window !== "undefined" && window.innerWidth < 820
  );
  const [busy, setBusy] = useState(false);
  const [activeJob, setActiveJob] = useState<string | null>(null);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [progressStats, setProgressStats] = useState<ProgressStats>({});
  const [output, setOutput] = useState<CommandOutput | null>(null);
  const [logsOpen, setLogsOpen] = useState(false);
  const [dragActive, setDragActive] = useState(false);

  // Dialog states
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [confirmState, setConfirmState] = useState<PendingConfirm | null>(null);
  const [newProjectDialogOpen, setNewProjectDialogOpen] = useState(false);

  // Project workspace state
  const [projectsRoot, setProjectsRoot] = useState<string>(
    () => (typeof localStorage !== "undefined" ? localStorage.getItem("opreker.projectsRoot") ?? "" : "")
  );
  const [resolvedProjectsRoot, setResolvedProjectsRoot] = useState<string>("");
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [activeProject, setActiveProject] = useState<ProjectScan | null>(null);
  const [projectLoading, setProjectLoading] = useState(false);
  const [projectError, setProjectError] = useState<string | null>(null);

  // Inspect state
  const [inspectPath, setInspectPath] = useState("");
  const [inspectOutput, setInspectOutput] = useState<CommandOutput | null>(null);

  // Unpack & Repack state
  const [unpackPath, setUnpackPath] = useState("");
  const [unpackOutDir, setUnpackOutDir] = useState("");
  const [noDeep, setNoDeep] = useState(false);
  const [repackDir, setRepackDir] = useState("");
  const [repackOut, setRepackOut] = useState("");
  const [compression, setCompression] = useState("lz4");
  const [repackTimestamp, setRepackTimestamp] = useState("");
  const [statusOutput, setStatusOutput] = useState<CommandOutput | null>(null);

  // Patching state
  const [selectedPatch, setSelectedPatch] = useState<string>("magisk-patch");
  const [patchTarget, setPatchTarget] = useState("");
  const [patchExtraArgs, setPatchExtraArgs] = useState("");

  // Device state
  const [deviceMode, setDeviceMode] = useState<"adb" | "fastboot">("adb");
  const [customDeviceCmd, setCustomDeviceCmd] = useState("devices");
  const [deviceOutput, setDeviceOutput] = useState<CommandOutput | null>(null);

  // Triage state
  const [triageTool, setTriageTool] = useState<
    "triage-logcat" | "triage-pstore" | "check-deps" | "inspect-dex"
  >("triage-logcat");
  const [triagePath, setTriagePath] = useState("");
  const [triageOutput, setTriageOutput] = useState<CommandOutput | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
  }, [dark]);

  function applyProjectPaths(scan: ProjectScan | null, force = false) {
    if (!scan) return;
    setUnpackOutDir((prev) => (force || !prev ? scan.work_dir : prev));
    setRepackOut((prev) => (force || !prev ? scan.out_dir : prev));
    if (scan.origin.length > 0) {
      setInspectPath((prev) => (force || !prev ? scan.origin[0].path : prev));
      setUnpackPath((prev) => (force || !prev ? scan.origin[0].path : prev));
    }
    if (scan.work.length > 0) {
      setRepackDir((prev) => (force || !prev ? scan.work[0].path : prev));
      setPatchTarget((prev) => (force || !prev ? scan.work[0].path : prev));
    }
    if (scan.logs_dir) {
      setTriagePath((prev) => (force || !prev ? scan.logs_dir ?? "" : prev));
    }
  }

  async function refreshProjects(
    targetName?: string,
    forceWire = false,
    rootOverride?: string | null
  ) {
    if (!isTauriRuntime()) return;
    const effectiveRoot =
      rootOverride !== undefined ? rootOverride || undefined : projectsRoot || undefined;
    setProjectLoading(true);
    setProjectError(null);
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
        applyProjectPaths(scan, forceWire);
      } else {
        setActiveProject(null);
      }
    } catch (err) {
      setProjectError(err instanceof Error ? err.message : String(err));
    } finally {
      setProjectLoading(false);
    }
  }

  useEffect(() => {
    if (!isTauriRuntime()) return;
    void refreshProjects(undefined, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const onResize = () => {
      if (window.innerWidth < 760) {
        setSidebarCollapsed(true);
      }
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  useEffect(() => {
    if (!busy) {
      setElapsedSec(0);
      setProgressStats({});
      return;
    }
    const id = window.setInterval(() => {
      setElapsedSec((s) => s + 1);
    }, 1000);
    return () => window.clearInterval(id);
  }, [busy]);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    let unlisten: (() => void) | undefined;
    let totalBytesSeen = 0;

    void listen<{ line: string; elapsed_ms: number }>("opreker:progress", (event) => {
      const clean = event.payload.line.replace(/\x1b\[[0-9;]*m/g, "").trim();
      if (!clean) return;
      const elapsedSecNow = event.payload.elapsed_ms / 1000;

      // Strip leading ISO timestamp + log level for a cleaner stage line
      const stageLine = clean.replace(
        /^\d{4}-\d{2}-\d{2}T[\d:.]+Z\s+(?:INFO|WARN|ERROR|DEBUG|TRACE)\s+/i,
        ""
      );

      setProgressStats((prev) => {
        const next: ProgressStats = { ...prev, currentStage: stageLine };

        // Capture total image size from image.indexed virtual_bytes=...
        const virtualBytesMatch = clean.match(/\bvirtual_bytes=(\d+)/i);
        if (virtualBytesMatch) {
          totalBytesSeen = Number(virtualBytesMatch[1]);
        }

        // Match "done=562 total=2813" (opreker partition.extract.progress)
        const doneTotal = clean.match(/\bdone=(\d+)\s+total=(\d+)/i);
        const ratio = clean.match(/\b(\d+)\s*\/\s*(\d+)\b/);
        if (doneTotal) {
          next.filesDone = Number(doneTotal[1]);
          next.filesTotal = Number(doneTotal[2]);
        } else if (ratio) {
          next.filesDone = Number(ratio[1]);
          next.filesTotal = Number(ratio[2]);
        } else {
          const countMatch = clean.match(/\b(?:files|entries|components|chunks)=(\d+)/i);
          if (countMatch) {
            next.filesDone = Number(countMatch[1]);
          }
        }

        // Match explicit "123.4 MB/s" or compute realistic throughput from done/total * virtual_bytes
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
          const estimatedBytes = totalBytesSeen * (next.filesDone / next.filesTotal);
          next.speedMbps = estimatedBytes / (1024 * 1024) / elapsedSecNow;
        }

        // Match explicit percentage "42%"
        const pctMatch = clean.match(/\b(\d{1,3})%/);
        if (pctMatch) {
          next.percent = Math.min(100, Number(pctMatch[1]));
        }

        return next;
      });
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, []);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((open) => !open);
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
      const match = NAV_ITEMS.find((item) => item.shortcut === e.key);
      if (match) {
        e.preventDefault();
        setSection(match.id);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  async function execute(
    cmd: string,
    args?: Record<string, unknown>,
    jobLabel?: string,
    onResult?: (res: CommandOutput) => void
  ) {
    setBusy(true);
    setActiveJob(jobLabel ?? `Running ${cmd}…`);
    try {
      const res = await runTauriCommand(cmd, args);
      setOutput(res);
      setLogsOpen(true);
      onResult?.(res);
    } catch (err) {
      setOutput({
        ok: false,
        exit_code: -1,
        stdout: "",
        stderr: err instanceof Error ? err.message : String(err),
        command: cmd,
      });
    } finally {
      setBusy(false);
      setActiveJob(null);
    }
  }

  async function browseInto(
    setter: (val: string) => void,
    directory = false,
    title = "Select firmware file"
  ) {
    const picked = await pickFile({ directory, title });
    if (picked) setter(picked);
  }

  const inspectRows = useMemo(() => parseInspectRows(inspectOutput), [inspectOutput]);
  const statusRows = useMemo(() => parseStatusRows(statusOutput), [statusOutput]);
  const deviceRows = useMemo(
    () => parseDeviceRows(deviceOutput, deviceMode),
    [deviceOutput, deviceMode]
  );
  const triageRows = useMemo(() => parseTriageRows(triageOutput), [triageOutput]);

  async function handleSelectProject(name: string) {
    setProjectLoading(true);
    setProjectError(null);
    try {
      const root = projectsRoot || undefined;
      const scan = await openProject(name, root);
      setActiveProject(scan);
      applyProjectPaths(scan, true);
    } catch (err) {
      setProjectError(err instanceof Error ? err.message : String(err));
    } finally {
      setProjectLoading(false);
    }
  }

  async function handleCreateProject(name: string) {
    setProjectLoading(true);
    setProjectError(null);
    try {
      const root = projectsRoot || undefined;
      const scan = await initProject(name, root);
      const listRes = await listProjects(root);
      if (listRes.root) setResolvedProjectsRoot(listRes.root);
      setProjects(listRes.projects);
      setActiveProject(scan);
      applyProjectPaths(scan, true);
    } catch (err) {
      setProjectError(err instanceof Error ? err.message : String(err));
    } finally {
      setProjectLoading(false);
    }
  }

  async function handleDeleteProject(name: string) {
    setProjectLoading(true);
    setProjectError(null);
    try {
      const root = projectsRoot || undefined;
      await deleteProject(name, root);
      const listRes = await listProjects(root);
      if (listRes.root) setResolvedProjectsRoot(listRes.root);
      setProjects(listRes.projects);
      const next = listRes.last_project ?? listRes.projects[0]?.name;
      if (next) {
        const scan = await scanProject(next, root);
        setActiveProject(scan);
        applyProjectPaths(scan, true);
      } else {
        setActiveProject(null);
      }
    } catch (err) {
      setProjectError(err instanceof Error ? err.message : String(err));
    } finally {
      setProjectLoading(false);
    }
  }

  async function handleChangeProjectsRoot(nextRoot: string) {
    const trimmed = nextRoot.trim();
    setProjectsRoot(trimmed);
    if (typeof localStorage !== "undefined") {
      if (trimmed) {
        localStorage.setItem("opreker.projectsRoot", trimmed);
      } else {
        localStorage.removeItem("opreker.projectsRoot");
      }
    }
    await refreshProjects(undefined, true, trimmed || null);
  }

  async function handleImportFirmware(sourcePath: string) {
    if (!activeProject) return;
    const fileName = sourcePath.split(/[\\/]/).pop() || sourcePath;
    setBusy(true);
    setActiveJob(`Importing ${fileName}…`);
    setProjectLoading(true);
    setProjectError(null);
    try {
      const root = projectsRoot || undefined;
      await importToOrigin(activeProject.origin_dir, sourcePath);
      const scan = await scanProject(activeProject.name, root);
      setActiveProject(scan);
      applyProjectPaths(scan, false);
    } catch (err) {
      setProjectError(err instanceof Error ? err.message : String(err));
    } finally {
      setProjectLoading(false);
      setBusy(false);
      setActiveJob(null);
    }
  }

  function handleInspectFromWorkspace(path: string) {
    setInspectPath(path);
    setSection("inspect");
    void execute(
      "inspect_image",
      { path },
      "Inspecting image…",
      setInspectOutput
    );
  }

  function handleUnpackFromWorkspace(file: OriginFile) {
    if (!activeProject) return;
    const outDir = `${activeProject.work_dir.replace(/[\\/]+$/, "")}/${fileStem(file.name)}`;
    setUnpackPath(file.path);
    setUnpackOutDir(outDir);
    setSection("unpack");
    void execute(
      "unpack_image",
      { path: file.path, outDir, noDeep },
      `Unpacking ${file.name}…`,
      () => {
        void refreshProjects(activeProject.name, false);
      }
    );
  }

  function handleRepackFromWorkspace(target: WorkTarget) {
    if (!activeProject) return;
    const outPath = `${activeProject.out_dir.replace(/[\\/]+$/, "")}/${target.name}.img`;
    setRepackDir(target.path);
    setRepackOut(outPath);
    setSection("unpack");
    void execute(
      "repack_workspace",
      {
        dir: target.path,
        out: outPath,
        compression,
        timestamp: repackTimestamp.trim() ? Number(repackTimestamp.trim()) : null,
      },
      `Repacking ${target.name}…`,
      () => {
        void refreshProjects(activeProject.name, false);
      }
    );
  }

  function handlePatchFromWorkspace(target: WorkTarget) {
    setPatchTarget(target.path);
    setSection("patch");
  }

  function handleCheckStatusFromWorkspace(target: WorkTarget) {
    setRepackDir(target.path);
    setSection("unpack");
    void execute(
      "workspace_status",
      { dir: target.path },
      `Checking status of ${target.name}…`,
      setStatusOutput
    );
  }

  const paletteActions = useMemo<PaletteAction[]>(() => {
    return [
      ...NAV_ITEMS.map((item) => ({
        id: `nav-${item.id}`,
        group: "Navigation" as const,
        label: item.label,
        hint: item.shortcut,
        icon: item.icon,
        run: () => setSection(item.id),
      })),
      {
        id: "workspace-new-project",
        group: "Workspace" as const,
        label: "New Project",
        hint: "Project",
        icon: FolderPlus,
        run: () => {
          setSection("workspace");
          setNewProjectDialogOpen(true);
        },
      },
      {
        id: "workspace-refresh",
        group: "Workspace" as const,
        label: "Refresh Active Project",
        hint: activeProject?.name ?? "Scan",
        icon: RefreshCw,
        run: () => {
          setSection("workspace");
          void refreshProjects(activeProject?.name);
        },
      },
      {
        id: "scan-adb",
        group: "Device" as const,
        label: "Scan ADB Devices",
        hint: "adb devices",
        icon: RefreshCw,
        run: () => {
          setSection("device");
          setDeviceMode("adb");
          void execute("list_devices", { mode: "adb" }, "Scanning ADB devices…", setDeviceOutput);
        },
      },
      {
        id: "scan-fastboot",
        group: "Device" as const,
        label: "Scan Fastboot Devices",
        hint: "fastboot devices",
        icon: RefreshCw,
        run: () => {
          setSection("device");
          setDeviceMode("fastboot");
          void execute(
            "list_devices",
            { mode: "fastboot" },
            "Scanning Fastboot devices…",
            setDeviceOutput
          );
        },
      },
      {
        id: "toggle-logs",
        group: "Workspace" as const,
        label: logsOpen ? "Close Logs Drawer" : "Open Logs Drawer",
        hint: "Logs",
        icon: Terminal,
        run: () => setLogsOpen((o) => !o),
      },
      {
        id: "toggle-theme",
        group: "Workspace" as const,
        label: dark ? "Switch to Light Mode" : "Switch to Dark Mode",
        hint: "Theme",
        icon: dark ? Sun : Moon,
        run: () => setDark((d) => !d),
      },
    ];
  }, [dark, logsOpen]);

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-background text-foreground">
      {/* Sidebar */}
      <aside
        className={cn(
          "flex shrink-0 flex-col border-r border-sidebar-border bg-sidebar text-sidebar-foreground transition-[width] duration-200 ease-out",
          sidebarCollapsed ? "w-16" : "w-60"
        )}
      >
        <div
          className={cn(
            "flex h-14 items-center border-b border-sidebar-border",
            sidebarCollapsed ? "justify-center px-2" : "justify-between px-4"
          )}
        >
          {!sidebarCollapsed && (
            <div className="min-w-0">
              <div className="truncate text-sm font-semibold tracking-tight">
                opreker
              </div>
              <div className="truncate text-[11px] text-muted-foreground">
                {activeProject ? activeProject.name : "Firmware Workbench"}
              </div>
            </div>
          )}
          <Tooltip
            content={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            side="right"
          >
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8 min-h-8 max-h-8 text-muted-foreground hover:text-sidebar-foreground"
              onClick={() => setSidebarCollapsed((c) => !c)}
              aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            >
              {sidebarCollapsed ? (
                <PanelLeftOpen className="h-4 w-4" />
              ) : (
                <PanelLeftClose className="h-4 w-4" />
              )}
            </Button>
          </Tooltip>
        </div>

        <nav
          className={cn(
            "flex-1 space-y-1.5",
            sidebarCollapsed ? "p-2" : "p-3"
          )}
          aria-label="Primary"
        >
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            const btn = (
              <button
                key={item.id}
                type="button"
                onClick={() => setSection(item.id)}
                className={cn(
                  "flex h-11 w-full items-center rounded-lg text-sm font-medium transition-colors duration-150 cursor-pointer",
                  sidebarCollapsed
                    ? "justify-center px-0"
                    : "justify-start px-3.5 py-2.5",
                  active
                    ? "bg-sidebar-accent text-sidebar-accent-foreground"
                    : "text-muted-foreground hover:bg-sidebar-accent/60 hover:text-sidebar-foreground"
                )}
              >
                <span className="flex items-center gap-3">
                  <Icon className="h-[18px] w-[18px] shrink-0" />
                  {!sidebarCollapsed && <span>{item.label}</span>}
                </span>
              </button>
            );
            return sidebarCollapsed ? (
              <Tooltip
                key={item.id}
                content={`${item.label} (${item.shortcut})`}
                side="right"
                triggerClassName="flex w-full"
              >
                {btn}
              </Tooltip>
            ) : (
              btn
            );
          })}
        </nav>

        <div
          className={cn(
            "border-t border-sidebar-border space-y-2",
            sidebarCollapsed ? "p-2 flex flex-col items-center" : "p-3"
          )}
        >
          <Tooltip
            content="Logs"
            side="right"
            triggerClassName={sidebarCollapsed ? "flex justify-center" : "flex w-full"}
          >
            <Button
              variant={logsOpen ? "secondary" : "ghost"}
              size={sidebarCollapsed ? "icon" : "default"}
              className={cn(
                sidebarCollapsed ? "relative" : "w-full justify-between px-3",
                logsOpen
                  ? "text-sidebar-accent-foreground"
                  : "text-muted-foreground hover:text-sidebar-foreground"
              )}
              onClick={() => setLogsOpen((o) => !o)}
              aria-label="Toggle Logs"
            >
              <span className="flex items-center gap-2">
                <Terminal className="h-4 w-4" />
                {!sidebarCollapsed && <span>Logs</span>}
              </span>
              {output && (
                <span
                  className={cn(
                    "h-2 w-2 rounded-full",
                    sidebarCollapsed && "absolute right-2 top-2",
                    output.ok ? "bg-emerald-500" : "bg-red-500"
                  )}
                />
              )}
            </Button>
          </Tooltip>

          <Tooltip
            content="Quick Actions (Ctrl+K)"
            side="right"
            triggerClassName={sidebarCollapsed ? "flex justify-center" : "flex w-full"}
          >
            <Button
              variant="outline"
              size={sidebarCollapsed ? "icon" : "default"}
              className={cn(
                "text-muted-foreground",
                !sidebarCollapsed && "w-full justify-between px-3"
              )}
              onClick={() => setPaletteOpen(true)}
              aria-label="Quick Actions"
            >
              <span className="flex items-center gap-2">
                <Keyboard className="h-4 w-4" />
                {!sidebarCollapsed && <span>Quick Actions</span>}
              </span>
              {!sidebarCollapsed && (
                <kbd className="rounded border border-border px-1.5 py-0.5 font-mono text-[10px]">
                  Ctrl+K
                </kbd>
              )}
            </Button>
          </Tooltip>

          <Tooltip
            content={dark ? "Light Mode" : "Dark Mode"}
            side="right"
            triggerClassName={sidebarCollapsed ? "flex justify-center" : "flex w-full"}
          >
            <Button
              variant="ghost"
              size={sidebarCollapsed ? "icon" : "default"}
              className={cn(
                "text-muted-foreground hover:text-sidebar-foreground",
                !sidebarCollapsed && "w-full justify-start gap-2 px-3"
              )}
              onClick={() => setDark((d) => !d)}
              aria-label="Toggle theme"
            >
              {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
              {!sidebarCollapsed && (
                <span>{dark ? "Light Mode" : "Dark Mode"}</span>
              )}
            </Button>
          </Tooltip>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Scrollable Workspace */}
        <main className="flex-1 overflow-y-auto p-4 sm:p-6">
          <div className="w-full space-y-6">
            {section === "workspace" && (
              <WorkspaceView
                projects={projects}
                activeProject={activeProject}
                projectsRoot={projectsRoot}
                resolvedProjectsRoot={resolvedProjectsRoot}
                loading={projectLoading}
                busy={busy}
                error={projectError}
                onSelectProject={handleSelectProject}
                onCreateProject={handleCreateProject}
                onDeleteProject={handleDeleteProject}
                onChangeProjectsRoot={handleChangeProjectsRoot}
                onRefresh={() => refreshProjects(activeProject?.name)}
                onImportFirmware={handleImportFirmware}
                onInspectFile={handleInspectFromWorkspace}
                onUnpackOrigin={handleUnpackFromWorkspace}
                onRepackWork={handleRepackFromWorkspace}
                onPatchWork={handlePatchFromWorkspace}
                onCheckStatus={handleCheckStatusFromWorkspace}
                createDialogOpen={newProjectDialogOpen}
                onCreateDialogOpenChange={setNewProjectDialogOpen}
              />
            )}

            {section === "inspect" && (
              <>
                <Card>
                  <CardHeader>
                    <div className="flex items-center gap-2">
                      <CardTitle>Image Inspector</CardTitle>
                      <InfoTip content="Inspect super.img, boot.img, vendor_boot.img, payload.bin, EROFS, EXT4, F2FS, sparse, KDZ, OFP, PAC, or OZIP files." />
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <div
                      onDragOver={(e) => {
                        e.preventDefault();
                        setDragActive(true);
                      }}
                      onDragLeave={() => setDragActive(false)}
                      onDrop={(e) => {
                        e.preventDefault();
                        setDragActive(false);
                        const file = e.dataTransfer.files?.[0];
                        if (file) setInspectPath(file.name);
                      }}
                      className={cn(
                        "flex flex-col items-center justify-center rounded-lg border border-dashed p-8 text-center transition-colors",
                        dragActive
                          ? "border-primary bg-accent/50"
                          : "border-border bg-muted/20"
                      )}
                    >
                      <Upload className="mb-3 h-7 w-7 text-muted-foreground" />
                      <p className="text-sm font-medium">
                        Drop an Android firmware image here
                      </p>
                      <p className="mt-1 text-xs text-muted-foreground">
                        Or choose a local file from disk to inspect its format and
                        headers
                      </p>
                      <Button
                        variant="secondary"
                        size="sm"
                        className="mt-4"
                        onClick={() => browseInto(setInspectPath)}
                      >
                        <FolderOpen className="h-4 w-4" />
                        Browse File
                      </Button>
                    </div>

                    <div className="flex flex-col gap-2 sm:flex-row">
                      <Input
                        value={inspectPath}
                        onChange={(e) => setInspectPath(e.target.value)}
                        placeholder="/path/to/super.img or boot.img"
                        className="font-mono text-xs"
                      />
                      <Button
                        disabled={busy || !inspectPath.trim()}
                        onClick={() =>
                          execute(
                            "inspect_image",
                            { path: inspectPath.trim() },
                            `Inspecting ${inspectPath.trim()}…`,
                            setInspectOutput
                          )
                        }
                      >
                        <FileSearch className="h-4 w-4" />
                        Inspect
                      </Button>
                    </div>
                  </CardContent>
                </Card>

                {inspectRows.length > 0 && (
                  <Card>
                    <CardHeader className="flex-row items-center justify-between space-y-0">
                      <div className="flex items-center gap-2">
                        <CardTitle>Detected Metadata</CardTitle>
                        <InfoTip content="Structured output from opreker inspect --json" />
                      </div>
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => {
                          setUnpackPath(inspectPath);
                          setSection("unpack");
                        }}
                      >
                        Send to Unpack
                        <ArrowRight className="h-3.5 w-3.5" />
                      </Button>
                    </CardHeader>
                    <CardContent>
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead className="w-48">Field</TableHead>
                            <TableHead>Value</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {inspectRows.map((row) => (
                            <TableRow key={row.key}>
                              <TableCell className="font-mono font-medium">
                                {row.key}
                              </TableCell>
                              <TableCell className="font-mono text-muted-foreground break-all tabular-nums">
                                {row.value}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </CardContent>
                  </Card>
                )}
              </>
            )}

            {section === "unpack" && (
              <>
                <div className="grid gap-6 xl:grid-cols-2">
                  <Card>
                    <CardHeader>
                      <div className="flex items-center gap-2">
                        <CardTitle>Unpack Firmware Image</CardTitle>
                        <InfoTip content="Auto-extracts nested ramdisk cpio, DTB/DTBO, ikconfig, and AVB metadata by default." />
                      </div>
                    </CardHeader>
                    <CardContent className="space-y-3">
                      <div className="space-y-1.5">
                        <label className="text-xs font-medium text-muted-foreground">
                          Source Image
                        </label>
                        <div className="flex gap-2">
                          <Input
                            value={unpackPath}
                            onChange={(e) => setUnpackPath(e.target.value)}
                            placeholder="/path/to/image.img"
                            className="font-mono text-xs"
                          />
                          <Button
                            variant="outline"
                            size="icon"
                            onClick={() => browseInto(setUnpackPath)}
                            aria-label="Browse source image"
                          >
                            <FolderOpen className="h-4 w-4" />
                          </Button>
                        </div>
                      </div>

                      <div className="space-y-1.5">
                        <label className="text-xs font-medium text-muted-foreground">
                          Output Directory (optional)
                        </label>
                        <div className="flex gap-2">
                          <Input
                            value={unpackOutDir}
                            onChange={(e) => setUnpackOutDir(e.target.value)}
                            placeholder="Defaults to <image>_unpacked"
                            className="font-mono text-xs"
                          />
                          <Button
                            variant="outline"
                            size="icon"
                            onClick={() =>
                              browseInto(
                                setUnpackOutDir,
                                true,
                                "Select output folder"
                              )
                            }
                            aria-label="Browse output directory"
                          >
                            <FolderOpen className="h-4 w-4" />
                          </Button>
                        </div>
                      </div>

                      <label className="flex items-center gap-2 pt-1 text-xs text-muted-foreground cursor-pointer">
                        <input
                          type="checkbox"
                          checked={noDeep}
                          onChange={(e) => setNoDeep(e.target.checked)}
                          className="h-4 w-4 rounded border border-input bg-background"
                        />
                        Skip deep nested extraction (--no-deep)
                      </label>

                      <Button
                        className="w-full"
                        disabled={busy || !unpackPath.trim()}
                        onClick={() =>
                          execute(
                            "unpack_image",
                            {
                              path: unpackPath.trim(),
                              outDir: unpackOutDir.trim() || null,
                              noDeep,
                            },
                            `Unpacking ${unpackPath.trim()}…`
                          )
                        }
                      >
                        <Package className="h-4 w-4" />
                        Unpack Image
                      </Button>
                    </CardContent>
                  </Card>

                  <Card>
                    <CardHeader>
                      <div className="flex items-center gap-2">
                        <CardTitle>Repack Workspace</CardTitle>
                        <InfoTip content="Lossless byte-identical passthrough for unmodified partitions; rebuilds only dirty targets." />
                      </div>
                    </CardHeader>
                    <CardContent className="space-y-3">
                      <div className="space-y-1.5">
                        <label className="text-xs font-medium text-muted-foreground">
                          Unpacked Workspace Directory
                        </label>
                        <div className="flex gap-2">
                          <Input
                            value={repackDir}
                            onChange={(e) => setRepackDir(e.target.value)}
                            placeholder="/path/to/boot_unpacked"
                            className="font-mono text-xs"
                          />
                          <Button
                            variant="outline"
                            size="icon"
                            onClick={() =>
                              browseInto(
                                setRepackDir,
                                true,
                                "Select unpacked workspace"
                              )
                            }
                            aria-label="Browse workspace directory"
                          >
                            <FolderOpen className="h-4 w-4" />
                          </Button>
                        </div>
                      </div>

                      <div className="grid grid-cols-2 gap-2">
                        <div className="space-y-1.5">
                          <label className="text-xs font-medium text-muted-foreground">
                            Output Path (optional)
                          </label>
                          <Input
                            value={repackOut}
                            onChange={(e) => setRepackOut(e.target.value)}
                            placeholder="repacked.img"
                            className="font-mono text-xs"
                          />
                        </div>
                        <div className="space-y-1.5">
                          <label className="text-xs font-medium text-muted-foreground">
                            EROFS Compression
                          </label>
                          <Select
                            value={compression}
                            onValueChange={setCompression}
                            options={COMPRESSION_OPTIONS}
                            ariaLabel="EROFS Compression"
                          />
                        </div>
                      </div>

                      <div className="space-y-1.5">
                        <label className="text-xs font-medium text-muted-foreground">
                          Timestamp (Unix, optional)
                        </label>
                        <Input
                          type="number"
                          inputMode="numeric"
                          value={repackTimestamp}
                          onChange={(e) => setRepackTimestamp(e.target.value)}
                          placeholder="e.g. 1760268600"
                          className="font-mono text-xs"
                        />
                      </div>

                      <div className="flex gap-2 pt-1">
                        <Button
                          variant="outline"
                          className="flex-1"
                          disabled={busy || !repackDir.trim()}
                          onClick={() =>
                            execute(
                              "workspace_status",
                              { dir: repackDir.trim() },
                              `Checking workspace status…`,
                              setStatusOutput
                            )
                          }
                        >
                          Check Status
                        </Button>
                        <Button
                          className="flex-1"
                          disabled={busy || !repackDir.trim()}
                          onClick={() =>
                            execute(
                              "repack_workspace",
                              {
                                dir: repackDir.trim(),
                                outPath: repackOut.trim() || null,
                                compression,
                                timestamp: repackTimestamp.trim()
                                  ? Number(repackTimestamp.trim())
                                  : null,
                              },
                              `Repacking ${repackDir.trim()}…`
                            )
                          }
                        >
                          <HardDrive className="h-4 w-4" />
                          Repack
                        </Button>
                      </div>
                    </CardContent>
                  </Card>
                </div>

                {statusRows.length > 0 && (
                  <Card>
                    <CardHeader>
                      <div className="flex items-center gap-2">
                        <CardTitle>Workspace Status</CardTitle>
                        <InfoTip
                          content={`Lossless passthrough vs. modified targets in ${repackDir}`}
                        />
                      </div>
                    </CardHeader>
                    <CardContent>
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>Target</TableHead>
                            <TableHead className="w-28">State</TableHead>
                            <TableHead>Details</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {statusRows.map((row, i) => (
                            <TableRow key={i}>
                              <TableCell className="font-mono font-medium">
                                {row.target}
                              </TableCell>
                              <TableCell>
                                <Badge
                                  variant={
                                    row.state === "lossless"
                                      ? "success"
                                      : row.state === "modified"
                                        ? "warning"
                                        : "secondary"
                                  }
                                >
                                  {row.state}
                                </Badge>
                              </TableCell>
                              <TableCell className="font-mono text-muted-foreground">
                                {row.detail}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </CardContent>
                  </Card>
                )}
              </>
            )}

            {section === "patch" && (
              <Card>
                <CardHeader>
                  <div className="flex items-center gap-2">
                    <CardTitle>ROM &amp; Bootloader Patchers</CardTitle>
                    <InfoTip content="Select a pure-Rust patcher, pick your target image or directory, and run." />
                  </div>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div className="space-y-1.5">
                      <label className="text-xs font-medium text-muted-foreground">
                        Patcher
                      </label>
                      <Select
                        value={selectedPatch}
                        onValueChange={setSelectedPatch}
                        options={PATCH_ACTIONS.map((p) => ({
                          value: p.id,
                          label: p.label,
                          description: p.desc,
                        }))}
                        ariaLabel="Select patcher"
                      />
                    </div>

                    <div className="space-y-1.5">
                      <label className="text-xs font-medium text-muted-foreground">
                        Target File or Directory
                      </label>
                      <div className="flex gap-2">
                        <Input
                          value={patchTarget}
                          onChange={(e) => setPatchTarget(e.target.value)}
                          placeholder={
                            PATCH_ACTIONS.find((p) => p.id === selectedPatch)
                              ?.flagHint
                          }
                          className="font-mono text-xs"
                        />
                        <Button
                          variant="outline"
                          size="icon"
                          onClick={() => browseInto(setPatchTarget)}
                          aria-label="Browse patch target"
                        >
                          <FolderOpen className="h-4 w-4" />
                        </Button>
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <label className="text-xs font-medium text-muted-foreground">
                        Additional Flags (optional)
                      </label>
                      <Input
                        value={patchExtraArgs}
                        onChange={(e) => setPatchExtraArgs(e.target.value)}
                        placeholder="--out patched.img"
                        className="font-mono text-xs"
                      />
                    </div>
                  </div>

                  <Button
                    disabled={busy || !patchTarget.trim()}
                    onClick={() => {
                      const extra = patchExtraArgs
                        .trim()
                        .split(/\s+/)
                        .filter(Boolean);
                      const args = [selectedPatch, patchTarget.trim(), ...extra];
                      const action = PATCH_ACTIONS.find(
                        (p) => p.id === selectedPatch
                      );
                      if (action?.destructive) {
                        setConfirmState({
                          title: `Confirm ${action.label}`,
                          description:
                            "This operation modifies firmware or bootloader data. Verify the target path before proceeding.",
                          commandPreview: `opreker ${args.join(" ")}`,
                          cmd: "run_opreker",
                          args: { args },
                          jobLabel: `Running ${selectedPatch}…`,
                        });
                      } else {
                        void execute(
                          "run_opreker",
                          { args },
                          `Running ${selectedPatch}…`
                        );
                      }
                    }}
                  >
                    <Play className="h-4 w-4" />
                    Run {selectedPatch}
                  </Button>
                </CardContent>
              </Card>
            )}

            {section === "device" && (
              <>
                <Card>
                  <CardHeader>
                    <div className="flex items-center justify-between gap-4">
                      <div className="flex items-center gap-2">
                        <CardTitle>
                          Live Device Transport (ADB &amp; Fastboot)
                        </CardTitle>
                        <InfoTip content="Communicate directly with USB-connected Android devices using opreker's pure-Rust transport." />
                      </div>
                      <div className="flex gap-1.5">
                        <Button
                          size="sm"
                          variant={deviceMode === "adb" ? "default" : "outline"}
                          onClick={() => setDeviceMode("adb")}
                        >
                          ADB
                        </Button>
                        <Button
                          size="sm"
                          variant={
                            deviceMode === "fastboot" ? "default" : "outline"
                          }
                          onClick={() => setDeviceMode("fastboot")}
                        >
                          Fastboot
                        </Button>
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <div className="flex flex-wrap gap-2">
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={busy}
                        onClick={() =>
                          execute(
                            "list_devices",
                            { mode: deviceMode },
                            `Scanning ${deviceMode.toUpperCase()} devices…`,
                            setDeviceOutput
                          )
                        }
                      >
                        <RefreshCw className="h-3.5 w-3.5" />
                        Scan {deviceMode.toUpperCase()} Devices
                      </Button>
                      {deviceMode === "adb" ? (
                        <>
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busy}
                            onClick={() =>
                              setConfirmState({
                                title: "Reboot to Bootloader",
                                description:
                                  "Your connected ADB device will reboot into Fastboot/Bootloader mode.",
                                commandPreview: "opreker adb reboot bootloader",
                                cmd: "run_opreker",
                                args: { args: ["adb", "reboot", "bootloader"] },
                                jobLabel: "Rebooting to bootloader…",
                              })
                            }
                          >
                            Reboot Bootloader
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busy}
                            onClick={() =>
                              setConfirmState({
                                title: "Reboot to Recovery",
                                description:
                                  "Your connected ADB device will reboot into Recovery mode.",
                                commandPreview: "opreker adb reboot recovery",
                                cmd: "run_opreker",
                                args: { args: ["adb", "reboot", "recovery"] },
                                jobLabel: "Rebooting to recovery…",
                              })
                            }
                          >
                            Reboot Recovery
                          </Button>
                        </>
                      ) : (
                        <>
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busy}
                            onClick={() =>
                              execute(
                                "run_opreker",
                                { args: ["fastboot", "getvar", "all"] },
                                "Reading fastboot variables…"
                              )
                            }
                          >
                            getvar all
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busy}
                            onClick={() =>
                              setConfirmState({
                                title: "Reboot System",
                                description:
                                  "Reboot the connected Fastboot device back into Android.",
                                commandPreview: "opreker fastboot reboot",
                                cmd: "run_opreker",
                                args: { args: ["fastboot", "reboot"] },
                                jobLabel: "Rebooting device…",
                              })
                            }
                          >
                            Reboot System
                          </Button>
                        </>
                      )}
                    </div>

                    <div className="flex gap-2">
                      <Input
                        value={customDeviceCmd}
                        onChange={(e) => setCustomDeviceCmd(e.target.value)}
                        placeholder={
                          deviceMode === "adb"
                            ? "shell getprop ro.build.fingerprint"
                            : "getvar current-slot"
                        }
                        className="font-mono text-xs"
                      />
                      <Button
                        disabled={busy || !customDeviceCmd.trim()}
                        onClick={() => {
                          const parts = customDeviceCmd
                            .trim()
                            .split(/\s+/)
                            .filter(Boolean);
                          const isFlash =
                            parts[0] === "flash" || parts[0] === "erase";
                          if (isFlash) {
                            setConfirmState({
                              title: `Confirm fastboot ${parts[0]}`,
                              description:
                                "Flashing or erasing partitions directly writes to device storage. Double-check the partition and image.",
                              commandPreview: `opreker ${deviceMode} ${parts.join(" ")}`,
                              cmd: "run_opreker",
                              args: { args: [deviceMode, ...parts] },
                              jobLabel: `Running ${deviceMode} ${parts[0]}…`,
                            });
                          } else {
                            void execute(
                              "run_opreker",
                              { args: [deviceMode, ...parts] },
                              `Running ${deviceMode} command…`
                            );
                          }
                        }}
                      >
                        <Play className="h-4 w-4" />
                        Run
                      </Button>
                    </div>
                  </CardContent>
                </Card>

                {deviceRows.length > 0 && (
                  <Card>
                    <CardHeader>
                      <CardTitle>Connected Devices</CardTitle>
                    </CardHeader>
                    <CardContent>
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>Serial</TableHead>
                            <TableHead className="w-28">Transport</TableHead>
                            <TableHead>State</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {deviceRows.map((d) => (
                            <TableRow key={d.serial}>
                              <TableCell className="font-mono font-medium">
                                {d.serial}
                              </TableCell>
                              <TableCell>
                                <Badge variant="secondary">{d.mode}</Badge>
                              </TableCell>
                              <TableCell>
                                <Badge variant="success">{d.state}</Badge>
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </CardContent>
                  </Card>
                )}
              </>
            )}

            {section === "triage" && (
              <>
                <Card>
                  <CardHeader>
                    <div className="flex items-center gap-2">
                      <CardTitle>Bootloop &amp; Binary Triage</CardTitle>
                      <InfoTip content="Analyze logcat dumps, kernel pstore/ramoops logs, ELF shared library dependencies, or DEX files." />
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <div className="flex flex-col gap-2 sm:flex-row">
                      <div className="w-full sm:w-64 shrink-0">
                        <Select
                          value={triageTool}
                          onValueChange={(val) =>
                            setTriageTool(
                              val as
                                | "triage-logcat"
                                | "triage-pstore"
                                | "check-deps"
                                | "inspect-dex"
                            )
                          }
                          options={TRIAGE_OPTIONS}
                          ariaLabel="Select triage tool"
                        />
                      </div>
                      <Input
                        value={triagePath}
                        onChange={(e) => setTriagePath(e.target.value)}
                        placeholder="/path/to/logcat.txt or console-ramoops"
                        className="font-mono text-xs"
                      />
                      <Button
                        variant="outline"
                        size="icon"
                        onClick={() => browseInto(setTriagePath)}
                        aria-label="Browse triage file"
                      >
                        <FolderOpen className="h-4 w-4" />
                      </Button>
                      <Button
                        disabled={busy || !triagePath.trim()}
                        onClick={() =>
                          triageTool === "triage-logcat"
                            ? execute(
                                "triage_logcat",
                                { path: triagePath.trim() },
                                "Triaging logcat…",
                                setTriageOutput
                              )
                            : execute(
                                "run_opreker",
                                { args: [triageTool, triagePath.trim()] },
                                `Running ${triageTool}…`,
                                setTriageOutput
                              )
                        }
                      >
                        <Activity className="h-4 w-4" />
                        Analyze
                      </Button>
                    </div>
                  </CardContent>
                </Card>

                {triageRows.length > 0 && (
                  <Card>
                    <CardHeader>
                      <CardTitle>Triage Findings</CardTitle>
                    </CardHeader>
                    <CardContent>
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead className="w-24">Level</TableHead>
                            <TableHead>Entry</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {triageRows.map((row, idx) => (
                            <TableRow key={idx}>
                              <TableCell>
                                <Badge
                                  variant={
                                    row.level === "error"
                                      ? "destructive"
                                      : row.level === "warn"
                                        ? "warning"
                                        : "secondary"
                                  }
                                >
                                  {row.level}
                                </Badge>
                              </TableCell>
                              <TableCell className="font-mono text-muted-foreground break-all">
                                {row.line}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </CardContent>
                  </Card>
                )}
              </>
            )}

          </div>
        </main>
      </div>

      {/* Right Slide-in Output Sidebar */}
      <OutputSidebar
        open={logsOpen}
        onClose={() => setLogsOpen(false)}
        output={output}
        onClear={() => setOutput(null)}
      />

      {/* Active Job Progress Modal */}
      <ProgressModal
        open={busy && activeJob !== null}
        label={activeJob ?? ""}
        elapsedSec={elapsedSec}
        stats={progressStats}
        onCancel={() => {
          void runTauriCommand("cancel_active_command");
        }}
      />

      {/* Confirmation Dialog */}
      <Dialog
        open={confirmState !== null}
        onOpenChange={(open) => {
          if (!open) setConfirmState(null);
        }}
      >
        {confirmState && (
          <>
            <DialogHeader>
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-amber-500" />
                <DialogTitle>{confirmState.title}</DialogTitle>
              </div>
              <DialogDescription>{confirmState.description}</DialogDescription>
            </DialogHeader>
            <div className="mt-4 rounded-md border border-border bg-muted/40 px-3 py-2 font-mono text-xs">
              $ {confirmState.commandPreview}
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setConfirmState(null)}>
                Cancel
              </Button>
              <Button
                variant="destructive"
                onClick={() => {
                  const next = confirmState;
                  setConfirmState(null);
                  void execute(next.cmd, next.args, next.jobLabel);
                }}
              >
                Confirm & Run
              </Button>
            </DialogFooter>
          </>
        )}
      </Dialog>

      {/* Quick Command Palette (Ctrl+K) */}
      <CommandPalette
        open={paletteOpen}
        onOpenChange={setPaletteOpen}
        actions={paletteActions}
      />
    </div>
  );
}
