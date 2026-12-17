import { useId } from "react";
import { FolderOpen, RotateCcw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { type AppSettings } from "@/lib/settings";
import { pickFile } from "@/lib/tauri";

interface SettingsPageProps {
  settings: AppSettings;
  resolvedProjectsRoot: string;
  onUpdateSettings: (patch: Partial<AppSettings>) => void;
  onResetSettings: () => void;
}

export function SettingsPage({
  settings,
  resolvedProjectsRoot,
  onUpdateSettings,
  onResetSettings,
}: SettingsPageProps) {
  const rootId = useId();
  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold tracking-tight">Settings</h1>
          <p className="text-xs text-muted-foreground">
            Workspace location, unpack/repack defaults, and appearance.
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={onResetSettings}
          className="gap-1.5 text-xs"
        >
          <RotateCcw className="h-3.5 w-3.5" />
          <span>Reset Defaults</span>
        </Button>
      </div>

      {/* Workspace */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-sm">Workspace</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="space-y-1.5">
            <label
              htmlFor={rootId}
              className="text-xs font-medium text-muted-foreground"
            >
              Projects Root Directory
            </label>
            <div className="flex gap-2">
              <Input
                id={rootId}
                value={settings.projectsRoot}
                onChange={(e) =>
                  onUpdateSettings({ projectsRoot: e.target.value })
                }
                placeholder={resolvedProjectsRoot || "System default"}
                className="font-mono text-xs"
              />
              <Button
                type="button"
                variant="outline"
                onClick={async () => {
                  const picked = await pickFile({
                    directory: true,
                    title: "Select projects workspace directory",
                  });
                  if (picked) {
                    onUpdateSettings({ projectsRoot: picked });
                  }
                }}
                className="gap-1.5"
              >
                <FolderOpen className="h-4 w-4" />
                <span>Browse</span>
              </Button>
            </div>
            <p className="font-mono text-[11px] text-muted-foreground">
              Active path: {settings.projectsRoot || resolvedProjectsRoot || "default"}
            </p>
          </div>
        </CardContent>
      </Card>

      {/* Unpack & Repack Defaults */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-sm">Unpack &amp; Repack Defaults</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <div className="text-xs font-medium">
                Deep Nested Extraction (boot ramdisk, DTB/DTBO, AVB)
              </div>
              <div className="text-[11px] text-muted-foreground">
                Automatically extract ramdisk cpio and decompile DTB/DTBO during
                unpack.
              </div>
            </div>
            <Switch
              checked={settings.deepExtract}
              onCheckedChange={(v) => onUpdateSettings({ deepExtract: v })}
              ariaLabel="Deep nested extraction"
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-muted-foreground">
                Default EROFS Compression
              </label>
              <Select
                value={settings.defaultCompression}
                onValueChange={(v) =>
                  onUpdateSettings({
                    defaultCompression: v as AppSettings["defaultCompression"],
                  })
                }
                options={[
                  { value: "lz4", label: "lz4 (fast)" },
                  { value: "lz4hc", label: "lz4hc (smaller)" },
                  { value: "zstd", label: "zstd (compact)" },
                ]}
                ariaLabel="Default EROFS compression"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-muted-foreground">
                Default Output Image Format
              </label>
              <Select
                value={settings.defaultSparseMode}
                onValueChange={(v) =>
                  onUpdateSettings({
                    defaultSparseMode: v as AppSettings["defaultSparseMode"],
                  })
                }
                options={[
                  { value: "auto", label: "Auto (preserve baseline)" },
                  { value: "sparse", label: "Android Sparse (.img)" },
                  { value: "raw", label: "Raw Image (.img)" },
                ]}
                ariaLabel="Default output image format"
              />
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Appearance */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-sm">Appearance</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <div className="text-xs font-medium">Dark Mode</div>
              <div className="text-[11px] text-muted-foreground">
                Switch between dark and light workbench themes.
              </div>
            </div>
            <Switch
              checked={settings.theme === "dark"}
              onCheckedChange={(v) =>
                onUpdateSettings({ theme: v ? "dark" : "light" })
              }
              ariaLabel="Dark mode"
            />
          </div>

          <div className="flex items-center justify-between gap-4">
            <div>
              <div className="text-xs font-medium">Show Live Log Panel</div>
              <div className="text-[11px] text-muted-foreground">
                Keep the right-side live log panel docked (toggle anytime with
                Ctrl+L).
              </div>
            </div>
            <Switch
              checked={settings.logPanelOpen}
              onCheckedChange={(v) => onUpdateSettings({ logPanelOpen: v })}
              ariaLabel="Show live log panel"
            />
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
