import { Cpu, Keyboard, Layers, ShieldCheck } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

const SHORTCUTS = [
  { keys: "1 – 6", action: "Switch navigation tabs (Home, Project, Tools, Device, Settings, About)" },
  { keys: "Ctrl + K", action: "Open Quick Actions command palette" },
  { keys: "Ctrl + L", action: "Toggle right-side Live Log panel" },
];

export function AboutPage() {
  return (
    <div className="space-y-5">
      <Card>
        <CardContent className="pt-5 space-y-3">
          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight">
                  opreker Kitchen
                </h1>
                <Badge variant="default">v0.1.0</Badge>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Pure-Rust Android firmware, filesystem, bootloader, and device
                workbench.
              </p>
            </div>
          </div>

          <div className="grid gap-3 pt-2 sm:grid-cols-3">
            <div className="rounded-lg border border-border bg-muted/20 p-3 space-y-1">
              <div className="flex items-center gap-1.5 text-xs font-semibold">
                <Cpu className="h-3.5 w-3.5 text-primary" />
                <span>Pure Rust Engine</span>
              </div>
              <p className="text-[11px] text-muted-foreground">
                Zero external mkfs.erofs, lpmake, simg2img, magiskboot, avbtool, or
                adb/fastboot binaries required.
              </p>
            </div>

            <div className="rounded-lg border border-border bg-muted/20 p-3 space-y-1">
              <div className="flex items-center gap-1.5 text-xs font-semibold">
                <ShieldCheck className="h-3.5 w-3.5 text-primary" />
                <span>Lossless Repack</span>
              </div>
              <p className="text-[11px] text-muted-foreground">
                Unmodified partitions passthrough byte-identically via baseline
                BLAKE3 verification.
              </p>
            </div>

            <div className="rounded-lg border border-border bg-muted/20 p-3 space-y-1">
              <div className="flex items-center gap-1.5 text-xs font-semibold">
                <Layers className="h-3.5 w-3.5 text-primary" />
                <span>Project Isolation</span>
              </div>
              <p className="text-[11px] text-muted-foreground">
                Every project keeps clean origin/, work/, out/, and logs/
                boundaries.
              </p>
            </div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center gap-2">
            <Keyboard className="h-4 w-4 text-primary" />
            <CardTitle className="text-sm">Keyboard Shortcuts</CardTitle>
          </div>
        </CardHeader>
        <CardContent className="space-y-2">
          {SHORTCUTS.map((s) => (
            <div
              key={s.keys}
              className="flex items-center justify-between gap-4 rounded-lg border border-border bg-muted/20 px-3 py-2 text-xs"
            >
              <span className="text-muted-foreground">{s.action}</span>
              <kbd className="rounded border border-border bg-background px-2 py-0.5 font-mono text-[11px]">
                {s.keys}
              </kbd>
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
