import { invoke } from "@tauri-apps/api/core";
import { type CommandOutput, isTauriRuntime, runTauriCommand } from "@/lib/tauri";

export interface PartitionStatus {
  name: string;
  state: "clean" | "modified" | "missing" | string;
  format?: string | null;
  kind?: string | null;
  details?: string | null;
}

export interface WorkspaceStatusJson {
  target: string;
  mode: string;
  lossless_passthrough: boolean;
  partitions: PartitionStatus[];
}

export interface OriginFile {
  name: string;
  path: string;
  size: number;
}

export interface OutputFile {
  name: string;
  path: string;
  size: number;
}

export interface WorkTarget {
  name: string;
  path: string;
  size?: number | null;
  mode?: string | null;
  format?: string | null;
  lossless_passthrough?: boolean | null;
  has_baseline?: boolean;
  status?: WorkspaceStatusJson | null;
}

export interface ProjectSummary {
  name: string;
  path?: string;
  created_at?: string;
  updated_at?: string;
  rom_info?: unknown;
  super_size?: number | null;
  active_slot?: string | null;
}

export interface ProjectListResponse {
  root?: string;
  last_project: string | null;
  recent_projects?: string[];
  projects: ProjectSummary[];
}

export interface ProjectScan {
  name: string;
  root?: string;
  project_dir: string;
  origin_dir: string;
  work_dir: string;
  out_dir: string;
  logs_dir?: string;
  metadata?: ProjectSummary;
  origin: OriginFile[];
  work: WorkTarget[];
  out: OutputFile[];
}

export interface WorkspaceStats {
  free_bytes: number | null;
  total_bytes: number | null;
  project_size_bytes: number | null;
}

export function fileStem(fileName: string): string {
  const withoutExt = fileName.replace(
    /\.(img|bin|zip|tar|gz|xz|zst|br|new\.dat|kdz|ofp|pac|ozip)$/i,
    ""
  );
  return withoutExt || fileName;
}

export function detectOriginBadge(fileName: string): {
  label: string;
  category: "container" | "boot" | "ota" | "image" | "archive";
} {
  const lower = fileName.toLowerCase();
  if (lower.endsWith(".new.dat.br") || lower.endsWith(".new.dat.xz")) {
    return { label: "sdat.br", category: "ota" };
  }
  if (lower.endsWith(".new.dat")) {
    return { label: "sdat", category: "ota" };
  }
  if (lower === "payload.bin" || lower.endsWith("_payload.bin")) {
    return { label: "payload", category: "ota" };
  }
  if (lower.startsWith("super") && lower.endsWith(".img")) {
    return { label: "super", category: "container" };
  }
  if (
    lower.includes("boot") &&
    lower.endsWith(".img")
  ) {
    return { label: "boot", category: "boot" };
  }
  if (lower.includes("vbmeta") && lower.endsWith(".img")) {
    return { label: "vbmeta", category: "boot" };
  }
  if (lower.includes("dtbo") && lower.endsWith(".img")) {
    return { label: "dtbo", category: "boot" };
  }
  if (lower.endsWith(".zip") || lower.endsWith(".tar") || lower.endsWith(".gz")) {
    return { label: "zip/arc", category: "archive" };
  }
  if (
    lower.endsWith(".kdz") ||
    lower.endsWith(".ofp") ||
    lower.endsWith(".pac") ||
    lower.endsWith(".ozip")
  ) {
    return { label: lower.split(".").pop() || "oem", category: "container" };
  }
  if (lower.endsWith(".img")) {
    return { label: "img", category: "image" };
  }
  return { label: "file", category: "image" };
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes) || bytes < 0) {
    return "—";
  }
  if (bytes === 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = bytes;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  return unitIdx === 0 ? `${value} B` : `${value.toFixed(value >= 100 ? 1 : 2)} ${units[unitIdx]}`;
}

function parseJsonStdout<T>(res: CommandOutput, context: string): T {
  if (!res.ok) {
    throw new Error(res.stderr.trim() || res.stdout.trim() || `${context} failed (exit ${res.exit_code})`);
  }
  const raw = res.stdout.trim();
  if (!raw) {
    throw new Error(`${context} returned empty output`);
  }
  return JSON.parse(raw) as T;
}

function normalizeProjectList(raw: unknown): ProjectListResponse {
  if (!raw || typeof raw !== "object") {
    return { last_project: null, recent_projects: [], projects: [] };
  }
  const obj = raw as Record<string, unknown>;
  const rawProjects = Array.isArray(obj.projects) ? obj.projects : [];
  const projects: ProjectSummary[] = rawProjects
    .map((item): ProjectSummary | null => {
      if (typeof item === "string") {
        return { name: item };
      }
      if (item && typeof item === "object") {
        const rec = item as Record<string, unknown>;
        if (typeof rec.name === "string") {
          return {
            name: rec.name,
            path: typeof rec.path === "string" ? rec.path : undefined,
            created_at: typeof rec.created_at === "string" ? rec.created_at : undefined,
            updated_at: typeof rec.updated_at === "string" ? rec.updated_at : undefined,
            rom_info: rec.rom_info,
            super_size: typeof rec.super_size === "number" ? rec.super_size : null,
            active_slot: typeof rec.active_slot === "string" ? rec.active_slot : null,
          };
        }
      }
      return null;
    })
    .filter((p): p is ProjectSummary => p !== null);

  return {
    root: typeof obj.root === "string" ? obj.root : undefined,
    last_project: typeof obj.last_project === "string" ? obj.last_project : null,
    recent_projects: Array.isArray(obj.recent_projects)
      ? obj.recent_projects.filter((x): x is string => typeof x === "string")
      : [],
    projects,
  };
}

function normalizeProjectScan(raw: unknown): ProjectScan | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  const metaObj =
    obj.project && typeof obj.project === "object"
      ? (obj.project as Record<string, unknown>)
      : obj.metadata && typeof obj.metadata === "object"
        ? (obj.metadata as Record<string, unknown>)
        : undefined;
  const name =
    typeof obj.name === "string"
      ? obj.name
      : metaObj && typeof metaObj.name === "string"
        ? metaObj.name
        : "";
  if (!name) return null;

  const projectDir =
    typeof obj.project_dir === "string"
      ? obj.project_dir
      : typeof obj.path === "string"
        ? obj.path
        : "";

  const joinSub = (sub: string) => (projectDir ? `${projectDir.replace(/[\\/]+$/, "")}/${sub}` : sub);

  const normalizeFileList = (arr: unknown): OriginFile[] =>
    Array.isArray(arr)
      ? arr
          .filter((x): x is Record<string, unknown> => Boolean(x && typeof x === "object"))
          .map((e) => ({
            name: typeof e.name === "string" ? e.name : "",
            path: typeof e.path === "string" ? e.path : "",
            size:
              typeof e.size === "number"
                ? e.size
                : typeof e.size_bytes === "number"
                  ? e.size_bytes
                  : 0,
          }))
      : [];

  const normalizeWorkList = (arr: unknown): WorkTarget[] =>
    Array.isArray(arr)
      ? arr
          .filter((x): x is Record<string, unknown> => Boolean(x && typeof x === "object"))
          .map((e) => ({
            name: typeof e.name === "string" ? e.name : "",
            path: typeof e.path === "string" ? e.path : "",
            size: typeof e.size === "number" ? e.size : null,
            mode: typeof e.mode === "string" ? e.mode : null,
            format:
              typeof e.format === "string"
                ? e.format
                : typeof e.detected_format === "string"
                  ? e.detected_format
                  : null,
            lossless_passthrough:
              typeof e.lossless_passthrough === "boolean" ? e.lossless_passthrough : null,
            has_baseline: typeof e.has_baseline === "boolean" ? e.has_baseline : undefined,
            status:
              e.status && typeof e.status === "object"
                ? (e.status as WorkspaceStatusJson)
                : null,
          }))
      : [];

  return {
    name,
    root: typeof obj.root === "string" ? obj.root : undefined,
    project_dir: projectDir,
    origin_dir: typeof obj.origin_dir === "string" ? obj.origin_dir : joinSub("origin"),
    work_dir: typeof obj.work_dir === "string" ? obj.work_dir : joinSub("work"),
    out_dir: typeof obj.out_dir === "string" ? obj.out_dir : joinSub("out"),
    logs_dir: typeof obj.logs_dir === "string" ? obj.logs_dir : joinSub("logs"),
    metadata: metaObj ? (metaObj as unknown as ProjectSummary) : undefined,
    origin: normalizeFileList(obj.origin),
    work: normalizeWorkList(obj.work),
    out: normalizeFileList(obj.out),
  };
}

export async function listProjects(root?: string): Promise<ProjectListResponse> {
  if (!isTauriRuntime()) {
    return { last_project: null, recent_projects: [], projects: [] };
  }
  const res = await runTauriCommand("project_list", root ? { root } : {});
  const parsed = parseJsonStdout<unknown>(res, "project_list");
  return normalizeProjectList(parsed);
}

export async function initProject(name: string, root?: string): Promise<ProjectScan | null> {
  if (!isTauriRuntime()) {
    throw new Error("Project creation requires the Tauri desktop runtime.");
  }
  const res = await runTauriCommand("project_init", {
    name: name.trim(),
    ...(root ? { root } : {}),
  });
  const parsed = parseJsonStdout<unknown>(res, "project_init");
  return normalizeProjectScan(parsed) ?? (await scanProject(name.trim(), root));
}

export async function openProject(name: string, root?: string): Promise<ProjectScan | null> {
  if (!isTauriRuntime()) {
    return null;
  }
  const res = await runTauriCommand("project_open", {
    name,
    ...(root ? { root } : {}),
  });
  const parsed = parseJsonStdout<unknown>(res, "project_open");
  return normalizeProjectScan(parsed) ?? (await scanProject(name, root));
}

export async function scanProject(name?: string, root?: string): Promise<ProjectScan | null> {
  if (!isTauriRuntime()) {
    return null;
  }
  const res = await runTauriCommand("project_scan", {
    ...(name ? { name } : {}),
    ...(root ? { root } : {}),
  });
  const parsed = parseJsonStdout<unknown>(res, "project_scan");
  return normalizeProjectScan(parsed);
}

export async function deleteProject(name: string, root?: string): Promise<void> {
  if (!isTauriRuntime()) {
    throw new Error("Project deletion requires the Tauri desktop runtime.");
  }
  const res = await runTauriCommand("project_delete", {
    name,
    ...(root ? { root } : {}),
  });
  if (!res.ok) {
    throw new Error(res.stderr.trim() || res.stdout.trim() || "Failed to delete project");
  }
}

export async function getWorkspaceStatusJson(dir: string): Promise<WorkspaceStatusJson | null> {
  if (!isTauriRuntime()) {
    return null;
  }
  const res = await runTauriCommand("workspace_status_json", { dir });
  return parseJsonStdout<WorkspaceStatusJson>(res, "workspace_status_json");
}

export async function importToOrigin(originDir: string, sourcePath: string): Promise<void> {
  if (!isTauriRuntime()) {
    throw new Error("Importing firmware files requires the Tauri desktop runtime.");
  }
  const res = await invoke<CommandOutput>("import_to_origin", { originDir, sourcePath });
  if (res && typeof res === "object" && "ok" in res && !res.ok) {
    throw new Error(res.stderr.trim() || res.stdout.trim() || "Failed to import firmware");
  }
}

export async function renameProject(
  oldName: string,
  newName: string,
  root?: string
): Promise<ProjectScan | null> {
  if (!isTauriRuntime()) {
    throw new Error("Project rename requires the Tauri desktop runtime.");
  }
  const res = await runTauriCommand("project_rename", {
    oldName,
    newName: newName.trim(),
    ...(root ? { root } : {}),
  });
  const parsed = parseJsonStdout<unknown>(res, "project_rename");
  return normalizeProjectScan(parsed) ?? (await scanProject(newName.trim(), root));
}

export async function openInFileManager(path: string): Promise<void> {
  if (!isTauriRuntime()) return;
  const res = await runTauriCommand("open_in_file_manager", { path });
  if (!res.ok) {
    throw new Error(res.stderr.trim() || "Failed to open folder");
  }
}

export async function deleteProjectItem(path: string, projectDir: string): Promise<void> {
  if (!isTauriRuntime()) {
    throw new Error("Deleting files requires the Tauri desktop runtime.");
  }
  const res = await runTauriCommand("delete_project_item", { path, projectDir });
  if (!res.ok) {
    throw new Error(res.stderr.trim() || "Failed to delete item");
  }
}

export async function getWorkspaceStats(
  root?: string,
  projectDir?: string
): Promise<WorkspaceStats> {
  if (!isTauriRuntime()) {
    return { free_bytes: null, total_bytes: null, project_size_bytes: null };
  }
  const res = await runTauriCommand("get_workspace_stats", {
    ...(root ? { root } : {}),
    ...(projectDir ? { projectDir } : {}),
  });
  return parseJsonStdout<WorkspaceStats>(res, "get_workspace_stats");
}
