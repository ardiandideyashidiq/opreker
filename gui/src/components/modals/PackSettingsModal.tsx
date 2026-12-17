import { useEffect, useId, useState } from "react";
import { CheckCircle2, Package } from "lucide-react";
import { Badge } from "@/components/ui/badge";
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
import type { WorkTarget } from "@/lib/project";

export interface PackSettingsValue {
  compression: "lz4" | "lz4hc" | "zstd";
  sparseMode: "auto" | "sparse" | "raw";
  timestamp: string;
}

interface PackSettingsModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  targets: WorkTarget[];
  outDir: string;
  defaultCompression: "lz4" | "lz4hc" | "zstd";
  defaultSparseMode: "auto" | "sparse" | "raw";
  onConfirmPack: (settings: PackSettingsValue) => void;
}

export function PackSettingsModal({
  open,
  onOpenChange,
  targets,
  outDir,
  defaultCompression,
  defaultSparseMode,
  onConfirmPack,
}: PackSettingsModalProps) {
  const [compression, setCompression] = useState<"lz4" | "lz4hc" | "zstd">(
    defaultCompression
  );
  const [sparseMode, setSparseMode] = useState<"auto" | "sparse" | "raw">(
    defaultSparseMode
  );
  const [timestamp, setTimestamp] = useState("");
  const tsInputId = useId();

  useEffect(() => {
    if (open) {
      setCompression(defaultCompression);
      setSparseMode(defaultSparseMode);
      setTimestamp("");
    }
  }, [open, defaultCompression, defaultSparseMode]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange} className="max-w-lg">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          onOpenChange(false);
          onConfirmPack({ compression, sparseMode, timestamp });
        }}
      >
        <DialogHeader>
          <div className="flex items-center gap-2">
            <Package className="h-4 w-4 text-primary" />
            <DialogTitle>Repack Settings ({targets.length} target{targets.length === 1 ? "" : "s"})</DialogTitle>
          </div>
          <DialogDescription>
            Unmodified partitions passthrough byte-identically; modified targets
            rebuild using the options below into{" "}
            <code className="font-mono text-foreground">out/</code>.
          </DialogDescription>
        </DialogHeader>

        <div className="mt-4 space-y-4">
          {/* Selected targets summary */}
          <div className="max-h-32 overflow-auto rounded-lg border border-border bg-muted/25 p-2.5 space-y-1.5">
            {targets.map((t) => {
              const isClean =
                t.status?.lossless_passthrough ?? t.lossless_passthrough;
              return (
                <div
                  key={t.path}
                  className="flex items-center justify-between gap-2 text-xs"
                >
                  <span className="font-mono font-medium truncate">
                    {t.name}
                  </span>
                  {isClean === true ? (
                    <Badge variant="success" className="text-[10px]">
                      <CheckCircle2 className="h-2.5 w-2.5" />
                      Lossless
                    </Badge>
                  ) : isClean === false ? (
                    <Badge variant="warning" className="text-[10px]">
                      Modified
                    </Badge>
                  ) : (
                    <Badge variant="secondary" className="text-[10px]">
                      {t.format || "target"}
                    </Badge>
                  )}
                </div>
              );
            })}
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-muted-foreground">
                EROFS Compression
              </label>
              <Select
                value={compression}
                onValueChange={(v) =>
                  setCompression(v as "lz4" | "lz4hc" | "zstd")
                }
                options={[
                  { value: "lz4", label: "lz4 (fast)" },
                  { value: "lz4hc", label: "lz4hc (smaller)" },
                  { value: "zstd", label: "zstd (compact)" },
                ]}
                ariaLabel="EROFS compression"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-muted-foreground">
                Output Image Format
              </label>
              <Select
                value={sparseMode}
                onValueChange={(v) =>
                  setSparseMode(v as "auto" | "sparse" | "raw")
                }
                options={[
                  { value: "auto", label: "Auto (match baseline)" },
                  { value: "sparse", label: "Android Sparse (.img)" },
                  { value: "raw", label: "Raw Image (.img)" },
                ]}
                ariaLabel="Output image format"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor={tsInputId}
              className="text-xs font-medium text-muted-foreground"
            >
              Timestamp Override (Unix seconds, optional)
            </label>
            <Input
              id={tsInputId}
              type="number"
              inputMode="numeric"
              value={timestamp}
              onChange={(e) => setTimestamp(e.target.value)}
              placeholder="Leave empty for reproducible/default timestamp"
              className="font-mono text-xs"
            />
          </div>

          <div className="rounded-md border border-border bg-muted/30 px-3 py-2 font-mono text-[11px] text-muted-foreground truncate">
            Output: {outDir}
          </div>
        </div>

        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
          >
            Cancel
          </Button>
          <Button type="submit" className="gap-1.5">
            <Package className="h-3.5 w-3.5" />
            <span>Pack Selected</span>
          </Button>
        </DialogFooter>
      </form>
    </Dialog>
  );
}
