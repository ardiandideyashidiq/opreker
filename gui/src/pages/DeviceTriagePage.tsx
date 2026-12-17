import { useEffect, useId, useMemo, useState } from "react";
import {
  Activity,
  ChevronDown,
  ChevronRight,
  FolderOpen,
  Play,
  RefreshCw,
  Smartphone,
  Upload,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type { ConfirmActionState } from "@/components/modals/ProjectModals";
import type { ProjectScan } from "@/lib/project";
import { type CommandOutput, pickFile } from "@/lib/tauri";
import { cn } from "@/lib/utils";

interface DeviceTriagePageProps {
  activeProject: ProjectScan | null;
  busy: boolean;
  preselectedFlashFile?: string | null;
  onClearPreselectedFlashFile?: () => void;
  onRunCommand: (
    cmd: string,
    args: Record<string, unknown> | undefined,
    jobLabel: string,
    onResult?: (res: CommandOutput) => void
  ) => void;
  onRequestConfirm: (state: ConfirmActionState) => void;
}

const PARTITION_PRESETS = [
  "boot",
  "init_boot",
  "vendor_boot",
  "recovery",
  "dtbo",
  "vbmeta",
  "super",
  "system",
  "vendor",
];

const TRIAGE_TOOLS = [
  {
    id: "triage-logcat",
    label: "Logcat Triage",
    placeholder: "/path/to/logcat.txt",
    isDir: false,
  },
  {
    id: "triage-pstore",
    label: "Pstore / Ramoops",
    placeholder: "/path/to/console-ramoops",
    isDir: false,
  },
  {
    id: "check-deps",
    label: "ELF Dependencies",
    placeholder: "/path/to/work/system",
    isDir: true,
  },
  {
    id: "inspect-dex",
    label: "Inspect DEX / APK",
    placeholder: "/path/to/classes.dex or app.apk",
    isDir: false,
  },
] as const;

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

function parseTriageRows(
  out: CommandOutput | null
): { level: "error" | "warn" | "info"; line: string }[] {
  if (!out?.ok || !out.stdout.trim()) return [];
  return out.stdout
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 120)
    .map((line) => {
      const lower = line.toLowerCase();
      const level =
        lower.includes("fatal") ||
        lower.includes("error") ||
        lower.includes("panic") ||
        lower.includes("missing") ||
        lower.includes("denied")
          ? "error"
          : lower.includes("warn")
            ? "warn"
            : "info";
      return { level, line };
    });
}

function inferPartitionFromPath(path: string): string {
  const name = path.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  for (const preset of PARTITION_PRESETS) {
    if (name.startsWith(preset)) return preset;
  }
  return "boot";
}

export function DeviceTriagePage({
  activeProject,
  busy,
  preselectedFlashFile,
  onClearPreselectedFlashFile,
  onRunCommand,
  onRequestConfirm,
}: DeviceTriagePageProps) {
  const [subTab, setSubTab] = useState<"device" | "triage">("device");
  const baseId = useId();

  // Device state
  const [deviceMode, setDeviceMode] = useState<"adb" | "fastboot">("adb");
  const [deviceOutput, setDeviceOutput] = useState<CommandOutput | null>(null);
  const [flashImage, setFlashImage] = useState("");
  const [flashPartition, setFlashPartition] = useState("boot");
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [customCmd, setCustomCmd] = useState("devices");

  // Triage state
  const [triageTool, setTriageTool] = useState<
    "triage-logcat" | "triage-pstore" | "check-deps" | "inspect-dex"
  >("triage-logcat");
  const [triagePath, setTriagePath] = useState(activeProject?.logs_dir ?? "");
  const [triageOutput, setTriageOutput] = useState<CommandOutput | null>(null);
  const [triageFilter, setTriageFilter] = useState<"all" | "error" | "warn">("all");

  useEffect(() => {
    if (preselectedFlashFile) {
      setSubTab("device");
      setDeviceMode("fastboot");
      setFlashImage(preselectedFlashFile);
      setFlashPartition(inferPartitionFromPath(preselectedFlashFile));
      onClearPreselectedFlashFile?.();
    }
  }, [preselectedFlashFile, onClearPreselectedFlashFile]);

  const deviceRows = useMemo(
    () => parseDeviceRows(deviceOutput, deviceMode),
    [deviceOutput, deviceMode]
  );

  const triageRows = useMemo(() => {
    const all = parseTriageRows(triageOutput);
    if (triageFilter === "all") return all;
    return all.filter((r) => r.level === triageFilter);
  }, [triageOutput, triageFilter]);

  const currentTriageMeta =
    TRIAGE_TOOLS.find((t) => t.id === triageTool) ?? TRIAGE_TOOLS[0];

  const outOptions = useMemo(
    () =>
      (activeProject?.out ?? []).map((f) => ({
        value: f.path,
        label: f.name,
      })),
    [activeProject]
  );

  return (
    <div className="space-y-5">
      {/* Top Segmented Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold tracking-tight">
            Device &amp; Bootloop Triage
          </h1>
          <p className="text-xs text-muted-foreground">
            Pure-Rust ADB/Fastboot flashing &amp; logcat/pstore/ELF crash triage.
          </p>
        </div>

        <div
          className="inline-flex h-9 items-center rounded-lg border border-border bg-muted/40 p-1"
          role="tablist"
          aria-label="Device and Triage views"
        >
          <button
            type="button"
            role="tab"
            id={`${baseId}-tab-device`}
            aria-selected={subTab === "device"}
            aria-controls={`${baseId}-panel-device`}
            onClick={() => setSubTab("device")}
            onKeyDown={(e) => {
              if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
                e.preventDefault();
                setSubTab("triage");
              }
            }}
            className={cn(
              "inline-flex h-7 items-center gap-1.5 rounded-md px-3 text-xs font-medium cursor-pointer",
              subTab === "device"
                ? "bg-background text-foreground shadow-xs"
                : "text-muted-foreground hover:text-foreground"
            )}
          >
            <Smartphone className="h-3.5 w-3.5" />
            <span>Device (ADB / Fastboot)</span>
          </button>
          <button
            type="button"
            role="tab"
            id={`${baseId}-tab-triage`}
            aria-selected={subTab === "triage"}
            aria-controls={`${baseId}-panel-triage`}
            onClick={() => setSubTab("triage")}
            onKeyDown={(e) => {
              if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
                e.preventDefault();
                setSubTab("device");
              }
            }}
            className={cn(
              "inline-flex h-7 items-center gap-1.5 rounded-md px-3 text-xs font-medium cursor-pointer",
              subTab === "triage"
                ? "bg-background text-foreground shadow-xs"
                : "text-muted-foreground hover:text-foreground"
            )}
          >
            <Activity className="h-3.5 w-3.5" />
            <span>Bootloop Triage</span>
          </button>
        </div>
      </div>

      {/* DEVICE SUB-TAB */}
      {subTab === "device" && (
        <div
          role="tabpanel"
          id={`${baseId}-panel-device`}
          aria-labelledby={`${baseId}-tab-device`}
          className="space-y-5"
        >
          <Card>
            <CardHeader className="flex-row items-center justify-between space-y-0 pb-3">
              <CardTitle className="text-sm">Connected Device &amp; Reboots</CardTitle>
              <div className="flex gap-1.5">
                <Button
                  size="sm"
                  variant={deviceMode === "adb" ? "default" : "outline"}
                  className="h-7 text-xs"
                  onClick={() => setDeviceMode("adb")}
                >
                  ADB
                </Button>
                <Button
                  size="sm"
                  variant={deviceMode === "fastboot" ? "default" : "outline"}
                  className="h-7 text-xs"
                  onClick={() => setDeviceMode("fastboot")}
                >
                  Fastboot
                </Button>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busy}
                  onClick={() =>
                    onRunCommand(
                      "list_devices",
                      { mode: deviceMode },
                      `Scanning ${deviceMode.toUpperCase()} devices…`,
                      setDeviceOutput
                    )
                  }
                  className="gap-1.5"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  <span>Scan {deviceMode.toUpperCase()}</span>
                </Button>

                {deviceMode === "adb" ? (
                  <>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busy}
                      onClick={() =>
                        onRequestConfirm({
                          title: "Reboot to Bootloader",
                          description: "Reboot connected ADB device to Fastboot mode.",
                          commandPreview: "opreker adb reboot bootloader",
                          onConfirm: () =>
                            onRunCommand(
                              "run_opreker",
                              { args: ["adb", "reboot", "bootloader"] },
                              "Rebooting to bootloader…"
                            ),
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
                        onRequestConfirm({
                          title: "Reboot to Recovery",
                          description: "Reboot connected ADB device to Recovery mode.",
                          commandPreview: "opreker adb reboot recovery",
                          onConfirm: () =>
                            onRunCommand(
                              "run_opreker",
                              { args: ["adb", "reboot", "recovery"] },
                              "Rebooting to recovery…"
                            ),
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
                        onRunCommand(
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
                        onRequestConfirm({
                          title: "Reboot System",
                          description: "Reboot Fastboot device into Android.",
                          commandPreview: "opreker fastboot reboot",
                          onConfirm: () =>
                            onRunCommand(
                              "run_opreker",
                              { args: ["fastboot", "reboot"] },
                              "Rebooting system…"
                            ),
                        })
                      }
                    >
                      Reboot System
                    </Button>
                  </>
                )}
              </div>

              {deviceRows.length > 0 && (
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
                        <TableCell className="font-mono text-xs font-medium">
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
              )}
            </CardContent>
          </Card>

          {/* Direct Flash from Project out/ */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-sm">
                Flash Image via Fastboot {activeProject ? `(${activeProject.name}/out/)` : ""}
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label
                    htmlFor={`${baseId}-flash-image`}
                    className="text-xs font-medium text-muted-foreground"
                  >
                    Image File
                  </label>
                  <div className="flex gap-2">
                    <Input
                      id={`${baseId}-flash-image`}
                      value={flashImage}
                      onChange={(e) => {
                        setFlashImage(e.target.value);
                        setFlashPartition(inferPartitionFromPath(e.target.value));
                      }}
                      placeholder="/path/to/out/boot.img"
                      className="font-mono text-xs"
                    />
                    <Button
                      type="button"
                      variant="outline"
                      size="icon"
                      onClick={async () => {
                        const p = await pickFile({ title: "Select image to flash" });
                        if (p) {
                          setFlashImage(p);
                          setFlashPartition(inferPartitionFromPath(p));
                        }
                      }}
                      aria-label="Browse image to flash"
                    >
                      <FolderOpen className="h-4 w-4" />
                    </Button>
                  </div>
                  {outOptions.length > 0 && (
                    <div className="flex flex-wrap gap-1 pt-0.5">
                      {outOptions.slice(0, 5).map((opt) => (
                        <button
                          key={opt.value}
                          type="button"
                          onClick={() => {
                            setFlashImage(opt.value);
                            setFlashPartition(inferPartitionFromPath(opt.value));
                          }}
                          className="min-h-6 rounded border border-border bg-muted/40 px-2 py-0.5 font-mono text-[11px] text-muted-foreground hover:border-primary/50 hover:text-foreground cursor-pointer"
                        >
                          {opt.label}
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor={`${baseId}-flash-part`}
                    className="text-xs font-medium text-muted-foreground"
                  >
                    Target Partition
                  </label>
                  <Input
                    id={`${baseId}-flash-part`}
                    value={flashPartition}
                    onChange={(e) => setFlashPartition(e.target.value)}
                    placeholder="boot, init_boot, super, vbmeta"
                    className="font-mono text-xs"
                  />
                  <div className="flex flex-wrap gap-1 pt-0.5">
                    {PARTITION_PRESETS.slice(0, 7).map((p) => (
                      <button
                        key={p}
                        type="button"
                        onClick={() => setFlashPartition(p)}
                        className={cn(
                          "min-h-6 rounded border px-2 py-0.5 font-mono text-[11px] cursor-pointer",
                          flashPartition === p
                            ? "border-primary bg-primary/10 text-primary"
                            : "border-border bg-muted/40 text-muted-foreground hover:text-foreground"
                        )}
                      >
                        {p}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 pt-1">
                <Button
                  disabled={busy || !flashImage.trim() || !flashPartition.trim()}
                  onClick={() =>
                    onRequestConfirm({
                      title: `Flash ${flashPartition.trim()}`,
                      description:
                        "Directly writes the selected image to device flash storage. Verify partition and image before proceeding.",
                      commandPreview: `opreker fastboot flash ${flashPartition.trim()} ${flashImage.trim()}`,
                      destructive: true,
                      onConfirm: () =>
                        onRunCommand(
                          "run_opreker",
                          {
                            args: [
                              "fastboot",
                              "flash",
                              flashPartition.trim(),
                              flashImage.trim(),
                            ],
                          },
                          `Flashing ${flashPartition.trim()}…`
                        ),
                    })
                  }
                  className="gap-1.5"
                >
                  <Upload className="h-3.5 w-3.5" />
                  <span>Flash Partition</span>
                </Button>

                <Button
                  variant="outline"
                  disabled={busy || !flashImage.trim()}
                  onClick={() =>
                    onRequestConfirm({
                      title: "Temporary Fastboot Boot",
                      description:
                        "Temporarily boot this image without flashing it to storage.",
                      commandPreview: `opreker fastboot boot ${flashImage.trim()}`,
                      onConfirm: () =>
                        onRunCommand(
                          "run_opreker",
                          { args: ["fastboot", "boot", flashImage.trim()] },
                          "Booting image…"
                        ),
                    })
                  }
                >
                  Temporary Boot
                </Button>
              </div>
            </CardContent>
          </Card>

          {/* Collapsible Advanced Raw Command */}
          <Card>
            <CardContent className="pt-4">
              <button
                type="button"
                onClick={() => setAdvancedOpen((o) => !o)}
                className="flex w-full items-center justify-between text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer"
              >
                <span>Advanced Raw ADB / Fastboot Command</span>
                {advancedOpen ? (
                  <ChevronDown className="h-4 w-4" />
                ) : (
                  <ChevronRight className="h-4 w-4" />
                )}
              </button>
              {advancedOpen && (
                <div className="mt-3 flex gap-2">
                  <Input
                    value={customCmd}
                    onChange={(e) => setCustomCmd(e.target.value)}
                    placeholder={
                      deviceMode === "adb"
                        ? "shell getprop ro.build.fingerprint"
                        : "getvar current-slot"
                    }
                    className="font-mono text-xs"
                  />
                  <Button
                    disabled={busy || !customCmd.trim()}
                    onClick={() => {
                      const parts = customCmd.trim().split(/\s+/).filter(Boolean);
                      const isMutating =
                        parts[0] === "flash" || parts[0] === "erase";
                      if (isMutating) {
                        onRequestConfirm({
                          title: `Confirm ${deviceMode} ${parts[0]}`,
                          description: "This modifies device storage.",
                          commandPreview: `opreker ${deviceMode} ${parts.join(" ")}`,
                          destructive: true,
                          onConfirm: () =>
                            onRunCommand(
                              "run_opreker",
                              { args: [deviceMode, ...parts] },
                              `Running ${deviceMode} ${parts[0]}…`
                            ),
                        });
                      } else {
                        onRunCommand(
                          "run_opreker",
                          { args: [deviceMode, ...parts] },
                          `Running ${deviceMode} command…`
                        );
                      }
                    }}
                    className="gap-1.5"
                  >
                    <Play className="h-3.5 w-3.5" />
                    <span>Run</span>
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      {/* TRIAGE SUB-TAB */}
      {subTab === "triage" && (
        <div
          role="tabpanel"
          id={`${baseId}-panel-triage`}
          aria-labelledby={`${baseId}-tab-triage`}
          className="space-y-4"
        >
          <Card>
            <CardContent className="pt-4 space-y-4">
              <div className="flex flex-wrap gap-1.5">
                {TRIAGE_TOOLS.map((t) => (
                  <Button
                    key={t.id}
                    size="sm"
                    variant={triageTool === t.id ? "default" : "outline"}
                    className="h-7 text-xs"
                    onClick={() => setTriageTool(t.id)}
                  >
                    {t.label}
                  </Button>
                ))}
              </div>

              <div className="flex flex-col gap-2 sm:flex-row">
                <Input
                  value={triagePath}
                  onChange={(e) => setTriagePath(e.target.value)}
                  placeholder={currentTriageMeta.placeholder}
                  className="font-mono text-xs"
                />
                <Button
                  type="button"
                  variant="outline"
                  size="icon"
                  onClick={async () => {
                    const p = await pickFile({
                      directory: currentTriageMeta.isDir,
                      title: `Select target for ${currentTriageMeta.label}`,
                    });
                    if (p) setTriagePath(p);
                  }}
                  aria-label="Browse triage target"
                >
                  <FolderOpen className="h-4 w-4" />
                </Button>
                <Button
                  disabled={busy || !triagePath.trim()}
                  onClick={() =>
                    triageTool === "triage-logcat"
                      ? onRunCommand(
                          "triage_logcat",
                          { path: triagePath.trim() },
                          "Triaging logcat…",
                          setTriageOutput
                        )
                      : onRunCommand(
                          "run_opreker",
                          { args: [triageTool, triagePath.trim()] },
                          `Running ${triageTool}…`,
                          setTriageOutput
                        )
                  }
                  className="gap-1.5 shrink-0"
                >
                  <Activity className="h-3.5 w-3.5" />
                  <span>Analyze</span>
                </Button>
              </div>
            </CardContent>
          </Card>

          {triageOutput && (
            <Card>
              <CardHeader className="flex-row items-center justify-between space-y-0 pb-3">
                <CardTitle className="text-sm">Findings</CardTitle>
                <div className="flex gap-1">
                  {(["all", "error", "warn"] as const).map((lvl) => (
                    <Button
                      key={lvl}
                      size="sm"
                      variant={triageFilter === lvl ? "secondary" : "ghost"}
                      className="h-6 px-2 text-[11px] capitalize"
                      onClick={() => setTriageFilter(lvl)}
                    >
                      {lvl}
                    </Button>
                  ))}
                </div>
              </CardHeader>
              <CardContent>
                {triageRows.length === 0 ? (
                  <div className="py-6 text-center text-xs text-muted-foreground">
                    No matching lines for this filter.
                  </div>
                ) : (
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
                          <TableCell className="font-mono text-xs text-muted-foreground break-all">
                            {row.line}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          )}
        </div>
      )}
    </div>
  );
}
