import {
  FolderKanban,
  Home,
  Info,
  Keyboard,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  Smartphone,
  Terminal,
  Wrench,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tooltip } from "@/components/ui/tooltip";
import type { CommandOutput } from "@/lib/tauri";
import { cn } from "@/lib/utils";

export type SectionId =
  | "home"
  | "project"
  | "tools"
  | "device"
  | "settings"
  | "about";

export const PRIMARY_NAV: {
  id: SectionId;
  label: string;
  shortcut: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  { id: "home", label: "Home", shortcut: "1", icon: Home },
  { id: "project", label: "Project", shortcut: "2", icon: FolderKanban },
  { id: "tools", label: "Tools & Patch", shortcut: "3", icon: Wrench },
  { id: "device", label: "Device & Triage", shortcut: "4", icon: Smartphone },
];

export const BOTTOM_NAV: {
  id: SectionId;
  label: string;
  shortcut: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  { id: "settings", label: "Settings", shortcut: "5", icon: Settings },
  { id: "about", label: "About", shortcut: "6", icon: Info },
];

interface SidebarProps {
  section: SectionId;
  onSelectSection: (s: SectionId) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  activeProjectName?: string;
  logsOpen: boolean;
  onToggleLogs: () => void;
  onOpenPalette: () => void;
  lastOutput: CommandOutput | null;
  busy: boolean;
}

export function Sidebar({
  section,
  onSelectSection,
  collapsed,
  onToggleCollapse,
  activeProjectName,
  logsOpen,
  onToggleLogs,
  onOpenPalette,
  lastOutput,
  busy,
}: SidebarProps) {
  function renderNavButton(item: (typeof PRIMARY_NAV)[number]) {
    const Icon = item.icon;
    const active = section === item.id;
    const btn = (
      <button
        key={item.id}
        type="button"
        onClick={() => onSelectSection(item.id)}
        className={cn(
          "flex h-10 w-full items-center rounded-lg text-[13px] font-medium transition-colors duration-150 cursor-pointer",
          collapsed ? "justify-center px-0" : "justify-between px-3",
          active
            ? "bg-sidebar-accent text-sidebar-accent-foreground font-semibold"
            : "text-muted-foreground hover:bg-sidebar-accent/55 hover:text-sidebar-foreground"
        )}
      >
        <span className="flex items-center gap-2.5">
          <Icon className={cn("h-4 w-4 shrink-0", active && "text-primary")} />
          {!collapsed && <span>{item.label}</span>}
        </span>
        {!collapsed && (
          <span className="font-mono text-[10px] text-muted-foreground/60">
            {item.shortcut}
          </span>
        )}
      </button>
    );

    return collapsed ? (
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
  }

  return (
    <aside
      className={cn(
        "flex shrink-0 flex-col border-r border-sidebar-border bg-sidebar text-sidebar-foreground transition-[width] duration-200 ease-out",
        collapsed ? "w-16" : "w-56"
      )}
    >
      {/* Header */}
      <div
        className={cn(
          "flex h-13 items-center border-b border-sidebar-border",
          collapsed ? "justify-center px-2" : "justify-between px-3.5"
        )}
      >
        {!collapsed && (
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-sm font-bold tracking-tight">opreker</span>
              <span className="rounded bg-primary/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-primary">
                kitchen
              </span>
            </div>
            <div className="truncate text-[11px] text-muted-foreground">
              {activeProjectName ? activeProjectName : "No active project"}
            </div>
          </div>
        )}
        <Tooltip
          content={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          side="right"
        >
          <Button
            variant="ghost"
            size="icon"
            className="h-8 w-8 text-muted-foreground hover:text-sidebar-foreground"
            onClick={onToggleCollapse}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {collapsed ? (
              <PanelLeftOpen className="h-4 w-4" />
            ) : (
              <PanelLeftClose className="h-4 w-4" />
            )}
          </Button>
        </Tooltip>
      </div>

      {/* Primary Nav */}
      <nav
        className={cn("flex-1 space-y-1", collapsed ? "p-2" : "p-2.5")}
        aria-label="Primary"
      >
        {PRIMARY_NAV.map(renderNavButton)}
      </nav>

      {/* Bottom Nav + Utility Actions */}
      <div
        className={cn(
          "border-t border-sidebar-border space-y-1",
          collapsed ? "p-2" : "p-2.5"
        )}
      >
        {BOTTOM_NAV.map(renderNavButton)}

        <div className="my-1.5 border-t border-sidebar-border/60" />

        <Tooltip
          content="Toggle Live Log Panel (Ctrl+L)"
          side="right"
          triggerClassName="flex w-full"
        >
          <Button
            variant={logsOpen ? "secondary" : "ghost"}
            size={collapsed ? "icon" : "default"}
            className={cn(
              "h-9",
              collapsed ? "w-full relative" : "w-full justify-between px-3 text-xs"
            )}
            onClick={onToggleLogs}
            aria-label="Toggle Logs"
          >
            <span className="flex items-center gap-2">
              <Terminal className="h-4 w-4" />
              {!collapsed && <span>Logs</span>}
            </span>
            {!collapsed && (
              <span className="flex items-center gap-1.5">
                {busy ? (
                  <span className="h-2 w-2 animate-pulse rounded-full bg-primary" />
                ) : lastOutput ? (
                  <span
                    className={cn(
                      "h-2 w-2 rounded-full",
                      lastOutput.ok ? "bg-success" : "bg-destructive"
                    )}
                  />
                ) : null}
                <kbd className="rounded border border-border px-1 py-0.5 font-mono text-[10px] text-muted-foreground">
                  Ctrl+L
                </kbd>
              </span>
            )}
          </Button>
        </Tooltip>

        <Tooltip
          content="Quick Actions (Ctrl+K)"
          side="right"
          triggerClassName="flex w-full"
        >
          <Button
            variant="outline"
            size={collapsed ? "icon" : "default"}
            className={cn(
              "h-9 text-muted-foreground",
              collapsed ? "w-full" : "w-full justify-between px-3 text-xs"
            )}
            onClick={onOpenPalette}
            aria-label="Quick Actions"
          >
            <span className="flex items-center gap-2">
              <Keyboard className="h-4 w-4" />
              {!collapsed && <span>Quick Actions</span>}
            </span>
            {!collapsed && (
              <kbd className="rounded border border-border px-1 py-0.5 font-mono text-[10px]">
                Ctrl+K
              </kbd>
            )}
          </Button>
        </Tooltip>
      </div>
    </aside>
  );
}
