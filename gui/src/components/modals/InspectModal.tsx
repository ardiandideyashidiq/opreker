import { useMemo, useState } from "react";
import { Check, Copy, FileSearch, FolderArchive } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type { CommandOutput } from "@/lib/tauri";

interface InspectModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  fileName: string;
  filePath: string;
  output: CommandOutput | null;
  loading: boolean;
  onUnpack?: () => void;
}

export function InspectModal({
  open,
  onOpenChange,
  fileName,
  filePath,
  output,
  loading,
  onUnpack,
}: InspectModalProps) {
  const [copied, setCopied] = useState(false);

  const rows = useMemo(() => {
    if (!output?.ok || !output.stdout.trim()) return [];
    try {
      const data = JSON.parse(output.stdout) as Record<string, unknown>;
      return Object.entries(data)
        .filter(([, v]) => v !== null && v !== undefined)
        .map(([k, v]) => ({
          key: k,
          value: typeof v === "object" ? JSON.stringify(v, null, 2) : String(v),
        }));
    } catch {
      return [];
    }
  }, [output]);

  async function handleCopyJson() {
    if (!output?.stdout) return;
    try {
      await navigator.clipboard.writeText(output.stdout);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // ignore
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange} className="max-w-2xl">
      <DialogHeader>
        <div className="flex items-center gap-2">
          <FileSearch className="h-4 w-4 text-primary" />
          <DialogTitle className="truncate">
            Inspect: {fileName || "Image"}
          </DialogTitle>
        </div>
        <DialogDescription className="truncate font-mono text-[11px]">
          {filePath}
        </DialogDescription>
      </DialogHeader>

      <div className="mt-4 max-h-[55vh] overflow-auto rounded-lg border border-border">
        {loading ? (
          <div className="py-10 text-center text-xs text-muted-foreground">
            Inspecting image headers and metadata…
          </div>
        ) : rows.length > 0 ? (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-44">Property</TableHead>
                <TableHead>Value</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((r) => (
                <TableRow key={r.key}>
                  <TableCell className="font-mono text-xs font-medium align-top">
                    {r.key}
                  </TableCell>
                  <TableCell className="font-mono text-xs text-muted-foreground whitespace-pre-wrap break-all">
                    {r.value}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        ) : output && !output.ok ? (
          <div className="p-4 font-mono text-xs text-destructive whitespace-pre-wrap">
            {output.stderr || output.stdout || "Inspection failed"}
          </div>
        ) : (
          <div className="p-4 font-mono text-xs text-muted-foreground whitespace-pre-wrap">
            {output?.stdout || "No structured metadata available."}
          </div>
        )}
      </div>

      <DialogFooter>
        {output?.stdout && (
          <Button
            type="button"
            variant="outline"
            onClick={() => void handleCopyJson()}
            className="gap-1.5 mr-auto"
          >
            {copied ? (
              <Check className="h-3.5 w-3.5 text-emerald-500" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
            <span>{copied ? "Copied JSON" : "Copy JSON"}</span>
          </Button>
        )}
        <Button
          type="button"
          variant="outline"
          onClick={() => onOpenChange(false)}
        >
          Close
        </Button>
        {onUnpack && (
          <Button
            type="button"
            onClick={() => {
              onOpenChange(false);
              onUnpack();
            }}
            className="gap-1.5"
          >
            <FolderArchive className="h-3.5 w-3.5" />
            <span>Unpack to work/</span>
          </Button>
        )}
      </DialogFooter>
    </Dialog>
  );
}
