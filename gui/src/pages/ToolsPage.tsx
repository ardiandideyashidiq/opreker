import { useMemo, useState } from "react";
import { ChevronRight, Search, Shield, Smartphone, Wrench, Zap } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  TOOL_CATEGORIES,
  TOOLS,
  type ToolCategory,
  type ToolDefinition,
} from "@/lib/tools";

interface ToolsPageProps {
  busy: boolean;
  onSelectTool: (tool: ToolDefinition) => void;
}

const CATEGORY_ORDER: { id: ToolCategory; label: string }[] = [
  { id: "root", label: "Root & Boot" },
  { id: "security", label: "System & Security" },
  { id: "porting", label: "ROM Porting" },
  { id: "utilities", label: "Image & Binary Utilities" },
];

function categoryIcon(cat: ToolCategory) {
  switch (cat) {
    case "root":
      return Zap;
    case "security":
      return Shield;
    case "porting":
      return Smartphone;
    case "utilities":
      return Wrench;
  }
}

export function ToolsPage({ busy, onSelectTool }: ToolsPageProps) {
  const [category, setCategory] = useState<"all" | ToolCategory>("all");
  const [search, setSearch] = useState("");

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return TOOLS.filter((t) => {
      if (category !== "all" && t.category !== category) return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        t.summary.toLowerCase().includes(q) ||
        t.cliCommand.toLowerCase().includes(q)
      );
    });
  }, [category, search]);

  const grouped = useMemo(() => {
    return CATEGORY_ORDER.map((cat) => ({
      ...cat,
      items: filtered.filter((t) => t.category === cat.id),
    })).filter((g) => g.items.length > 0);
  }, [filtered]);

  return (
    <div className="space-y-5">
      {/* Header + Search */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold tracking-tight">Tools &amp; Patch</h1>
          <p className="text-xs text-muted-foreground">
            Pure-Rust root patchers, security modifiers, ROM porting helpers, and
            image utilities.
          </p>
        </div>

        <div className="relative w-full sm:w-64">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search tools…"
            aria-label="Search tools"
            className="h-8 pl-8 text-xs"
          />
        </div>
      </div>

      {/* Category Filter Pills */}
      <div className="flex flex-wrap gap-1.5">
        {TOOL_CATEGORIES.map((cat) => (
          <Button
            key={cat.id}
            size="xs"
            variant={category === cat.id ? "default" : "outline"}
            onClick={() => setCategory(cat.id)}
          >
            {cat.label}
          </Button>
        ))}
      </div>

      {/* Grouped Dense Workbench Rows */}
      {grouped.length === 0 ? (
        <Card>
          <CardContent className="py-12 text-center text-xs text-muted-foreground">
            No matching tools found.
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-5">
          {grouped.map((group) => {
            const Icon = categoryIcon(group.id);
            return (
              <section key={group.id} className="space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-muted-foreground">
                  <Icon className="h-3.5 w-3.5 text-primary" />
                  <span>{group.label}</span>
                </div>

                <div className="grid gap-2 md:grid-cols-2">
                  {group.items.map((tool) => (
                    <button
                      key={tool.id}
                      type="button"
                      disabled={busy}
                      onClick={() => onSelectTool(tool)}
                      className="group flex items-center justify-between gap-3 rounded-lg border border-border bg-card px-3.5 py-2.5 text-left transition-colors hover:border-primary/50 hover:bg-accent/35 disabled:opacity-50 cursor-pointer"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-2">
                          <span className="truncate text-xs font-semibold group-hover:text-primary transition-colors">
                            {tool.name}
                          </span>
                          <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                            {tool.cliCommand}
                          </span>
                          {tool.destructive && (
                            <Badge variant="warning" className="text-[10px] py-0">
                              Modifies
                            </Badge>
                          )}
                        </div>
                        <p className="truncate text-[11px] text-muted-foreground">
                          {tool.summary}
                        </p>
                      </div>
                      <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground/60 group-hover:text-primary transition-colors" />
                    </button>
                  ))}
                </div>
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}
