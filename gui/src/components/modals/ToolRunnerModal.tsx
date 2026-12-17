import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, FolderOpen, Play, Wrench } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import type { ProjectScan } from "@/lib/project";
import { pickFile } from "@/lib/tauri";
import {
  buildToolArgs,
  getQuickPicks,
  type ToolDefinition,
} from "@/lib/tools";

interface ToolRunnerModalProps {
  tool: ToolDefinition | null;
  onClose: () => void;
  activeProject: ProjectScan | null;
  busy: boolean;
  onRun: (tool: ToolDefinition, args: string[]) => void;
}

export function ToolRunnerModal({
  tool,
  onClose,
  activeProject,
  busy,
  onRun,
}: ToolRunnerModalProps) {
  const [values, setValues] = useState<Record<string, string | boolean>>({});

  useEffect(() => {
    if (!tool) return;
    const init: Record<string, string | boolean> = {};
    for (const f of tool.fields) {
      if (f.defaultValue !== undefined) {
        init[f.key] = f.defaultValue;
      } else if (f.type === "switch") {
        init[f.key] = false;
      } else {
        // Auto-fill first quick pick if required & available
        const picks = getQuickPicks(f, activeProject);
        init[f.key] = f.required && picks.length > 0 ? picks[0].value : "";
      }
    }
    setValues(init);
  }, [tool, activeProject]);

  const argsPreview = useMemo(() => {
    if (!tool) return [];
    return buildToolArgs(tool, values);
  }, [tool, values]);

  const missingRequired = useMemo(() => {
    if (!tool) return false;
    return tool.fields.some((f) => {
      if (!f.required) return false;
      const v = values[f.key];
      return typeof v !== "string" || !v.trim();
    });
  }, [tool, values]);

  async function handleBrowse(key: string, isDir: boolean, label: string) {
    const picked = await pickFile({
      directory: isDir,
      title: `Select ${label}`,
    });
    if (picked) {
      setValues((prev) => ({ ...prev, [key]: picked }));
    }
  }

  return (
    <Dialog
      open={tool !== null}
      onOpenChange={(open) => !open && onClose()}
      className="max-w-xl"
    >
      {tool && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (missingRequired || busy) return;
            const args = buildToolArgs(tool, values);
            onClose();
            onRun(tool, args);
          }}
        >
          <DialogHeader>
            <div className="flex items-center gap-2">
              <Wrench className="h-4 w-4 text-primary" />
              <DialogTitle>{tool.name}</DialogTitle>
            </div>
            <DialogDescription>{tool.summary}</DialogDescription>
          </DialogHeader>

          <div className="mt-4 max-h-[58vh] overflow-y-auto pr-1 space-y-3.5">
            {tool.destructive && (
              <div className="flex items-center gap-2 rounded-md border border-warning/35 bg-warning/10 px-3 py-2 text-xs text-warning">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                <span>
                  Modifies firmware/bootloader files. Verify paths before running.
                </span>
              </div>
            )}

            {tool.fields.map((field) => {
              if (field.type === "switch") {
                const checked = Boolean(values[field.key]);
                return (
                  <div
                    key={field.key}
                    className="flex items-center justify-between gap-3 rounded-lg border border-border bg-muted/20 px-3 py-2.5"
                  >
                    <label
                      htmlFor={`tool-field-${field.key}`}
                      className="text-xs font-medium cursor-pointer"
                    >
                      {field.label}
                    </label>
                    <Switch
                      id={`tool-field-${field.key}`}
                      checked={checked}
                      onCheckedChange={(c) =>
                        setValues((prev) => ({ ...prev, [field.key]: c }))
                      }
                    />
                  </div>
                );
              }

              if (field.type === "select") {
                return (
                  <div key={field.key} className="space-y-1.5">
                    <label className="text-xs font-medium text-muted-foreground">
                      {field.label}
                      {field.required && <span className="text-destructive"> *</span>}
                    </label>
                    <Select
                      value={String(values[field.key] ?? "")}
                      onValueChange={(val) =>
                        setValues((prev) => ({ ...prev, [field.key]: val }))
                      }
                      options={field.options ?? []}
                      ariaLabel={field.label}
                    />
                  </div>
                );
              }

              const picks = getQuickPicks(field, activeProject);
              const isFileOrDir = field.type === "file" || field.type === "dir";
              const inputId = `tool-field-${field.key}`;

              return (
                <div key={field.key} className="space-y-1.5">
                  <label
                    htmlFor={inputId}
                    className="text-xs font-medium text-muted-foreground"
                  >
                    {field.label}
                    {field.required && <span className="text-destructive"> *</span>}
                  </label>
                  <div className="flex gap-2">
                    <Input
                      id={inputId}
                      type={field.type === "number" ? "number" : "text"}
                      value={String(values[field.key] ?? "")}
                      onChange={(e) =>
                        setValues((prev) => ({
                          ...prev,
                          [field.key]: e.target.value,
                        }))
                      }
                      placeholder={field.placeholder}
                      className="font-mono text-xs"
                    />
                    {isFileOrDir && (
                      <Button
                        type="button"
                        variant="outline"
                        size="icon"
                        onClick={() =>
                          void handleBrowse(
                            field.key,
                            field.type === "dir",
                            field.label
                          )
                        }
                        aria-label={`Browse ${field.label}`}
                      >
                        <FolderOpen className="h-4 w-4" />
                      </Button>
                    )}
                  </div>
                  {picks.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                      <span className="text-[10px] text-muted-foreground">
                        Quick pick:
                      </span>
                      {picks.map((p) => (
                        <button
                          key={p.value}
                          type="button"
                          onClick={() =>
                            setValues((prev) => ({ ...prev, [field.key]: p.value }))
                          }
                          className="min-h-6 rounded border border-border bg-muted/40 px-2 py-0.5 font-mono text-[11px] text-muted-foreground hover:border-primary/50 hover:text-foreground cursor-pointer"
                        >
                          {p.label}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}

            <div className="rounded-md border border-border bg-muted/40 px-3 py-2 font-mono text-[11px] text-muted-foreground break-all">
              $ opreker {argsPreview.join(" ")}
            </div>
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="submit"
              disabled={missingRequired || busy}
              className="gap-1.5"
            >
              <Play className="h-3.5 w-3.5" />
              <span>Run {tool.name}</span>
            </Button>
          </DialogFooter>
        </form>
      )}
    </Dialog>
  );
}
