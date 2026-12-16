import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";

export interface CommandOutput {
  ok: boolean;
  exit_code: number;
  stdout: string;
  stderr: string;
  command: string;
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

const LAST_DIR_KEY = "opreker:lastDir";

function getLastDir(): string | undefined {
  try {
    return localStorage.getItem(LAST_DIR_KEY) || undefined;
  } catch {
    return undefined;
  }
}

function saveLastDir(selectedPath: string, isDirectory: boolean) {
  try {
    if (isDirectory) {
      localStorage.setItem(LAST_DIR_KEY, selectedPath);
      return;
    }
    const idx = Math.max(selectedPath.lastIndexOf("/"), selectedPath.lastIndexOf("\\"));
    if (idx > 0) {
      localStorage.setItem(LAST_DIR_KEY, selectedPath.slice(0, idx));
    }
  } catch {
    // ignore storage errors
  }
}

export async function pickFile(options?: {
  title?: string;
  directory?: boolean;
  filters?: { name: string; extensions: string[] }[];
}): Promise<string | null> {
  if (!isTauriRuntime()) {
    return null;
  }
  const isDirectory = options?.directory ?? false;
  const selected = await open({
    title: options?.title ?? "Select file",
    directory: isDirectory,
    multiple: false,
    defaultPath: getLastDir(),
    filters: options?.filters,
  });
  if (typeof selected === "string") {
    saveLastDir(selected, isDirectory);
    return selected;
  }
  return null;
}

export async function runTauriCommand(
  cmd: string,
  args?: Record<string, unknown>
): Promise<CommandOutput> {
  if (!isTauriRuntime()) {
    return {
      ok: false,
      exit_code: 1,
      stdout: "",
      stderr:
        "Browser preview mode — launch with `bun run tauri dev` to execute native opreker Rust commands.",
      command: `invoke("${cmd}")`,
    };
  }
  return invoke<CommandOutput>(cmd, args);
}
