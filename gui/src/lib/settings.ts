export interface AppSettings {
  theme: "dark" | "light";
  projectsRoot: string;
  defaultCompression: "lz4" | "lz4hc" | "zstd";
  defaultSparseMode: "auto" | "sparse" | "raw";
  deepExtract: boolean;
  logPanelOpen: boolean;
}

const STORAGE_KEY = "opreker.settings.v1";

export const DEFAULT_SETTINGS: AppSettings = {
  theme: "dark",
  projectsRoot: "",
  defaultCompression: "lz4",
  defaultSparseMode: "auto",
  deepExtract: true,
  logPanelOpen: true,
};

export function loadSettings(): AppSettings {
  if (typeof localStorage === "undefined") return DEFAULT_SETTINGS;
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    const legacyRoot = localStorage.getItem("opreker.projectsRoot") ?? "";
    if (!raw) {
      return { ...DEFAULT_SETTINGS, projectsRoot: legacyRoot };
    }
    const parsed = JSON.parse(raw) as Partial<AppSettings>;
    return {
      theme: parsed.theme === "light" ? "light" : "dark",
      projectsRoot:
        typeof parsed.projectsRoot === "string" ? parsed.projectsRoot : legacyRoot,
      defaultCompression:
        parsed.defaultCompression === "lz4hc" || parsed.defaultCompression === "zstd"
          ? parsed.defaultCompression
          : "lz4",
      defaultSparseMode:
        parsed.defaultSparseMode === "sparse" || parsed.defaultSparseMode === "raw"
          ? parsed.defaultSparseMode
          : "auto",
      deepExtract:
        typeof parsed.deepExtract === "boolean" ? parsed.deepExtract : true,
      logPanelOpen:
        typeof parsed.logPanelOpen === "boolean" ? parsed.logPanelOpen : true,
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export function saveSettings(next: AppSettings): void {
  if (typeof localStorage === "undefined") return;
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    if (next.projectsRoot) {
      localStorage.setItem("opreker.projectsRoot", next.projectsRoot);
    } else {
      localStorage.removeItem("opreker.projectsRoot");
    }
  } catch {
    // ignore storage errors
  }
}
