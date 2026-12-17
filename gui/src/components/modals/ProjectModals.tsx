import { useEffect, useState } from "react";
import { AlertTriangle, FolderPlus, Pencil } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";

export function NewProjectModal({
  open,
  onOpenChange,
  projectsRoot,
  busy,
  onCreate,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  projectsRoot: string;
  busy: boolean;
  onCreate: (name: string) => void | Promise<void>;
}) {
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setName("");
      setError(null);
    }
  }, [open]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) {
      setError("Project name cannot be empty.");
      return;
    }
    if (!/^[a-zA-Z0-9._-]+$/.test(trimmed)) {
      setError("Use letters, numbers, dots, underscores, or hyphens only.");
      return;
    }
    setError(null);
    onOpenChange(false);
    await onCreate(trimmed);
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <form onSubmit={(e) => void handleSubmit(e)}>
        <DialogHeader>
          <div className="flex items-center gap-2">
            <FolderPlus className="h-4 w-4 text-primary" />
            <DialogTitle>New ROM Project</DialogTitle>
          </div>
          <DialogDescription>
            Creates an isolated workspace with{" "}
            <code className="font-mono">origin/</code>,{" "}
            <code className="font-mono">work/</code>,{" "}
            <code className="font-mono">out/</code>, and{" "}
            <code className="font-mono">logs/</code>.
          </DialogDescription>
        </DialogHeader>
        <div className="mt-4 space-y-2">
          <Input
            autoFocus
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. hyperos_mondrian_port"
            aria-label="Project name"
          />
          {error && <p className="text-xs text-destructive">{error}</p>}
          <p className="truncate font-mono text-[11px] text-muted-foreground">
            Location: {projectsRoot || "default"}
          </p>
        </div>
        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
          >
            Cancel
          </Button>
          <Button type="submit" disabled={!name.trim() || busy}>
            Create Project
          </Button>
        </DialogFooter>
      </form>
    </Dialog>
  );
}

export function RenameProjectModal({
  open,
  onOpenChange,
  currentName,
  busy,
  onRename,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  currentName: string;
  busy: boolean;
  onRename: (newName: string) => void | Promise<void>;
}) {
  const [name, setName] = useState(currentName);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setName(currentName);
      setError(null);
    }
  }, [open, currentName]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed || trimmed === currentName) {
      onOpenChange(false);
      return;
    }
    if (!/^[a-zA-Z0-9._-]+$/.test(trimmed)) {
      setError("Use letters, numbers, dots, underscores, or hyphens only.");
      return;
    }
    onOpenChange(false);
    await onRename(trimmed);
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <form onSubmit={(e) => void handleSubmit(e)}>
        <DialogHeader>
          <div className="flex items-center gap-2">
            <Pencil className="h-4 w-4 text-primary" />
            <DialogTitle>Rename Project</DialogTitle>
          </div>
          <DialogDescription>
            Rename <code className="font-mono text-foreground">{currentName}</code>{" "}
            and update workspace metadata.
          </DialogDescription>
        </DialogHeader>
        <div className="mt-4 space-y-2">
          <Input
            autoFocus
            value={name}
            onChange={(e) => setName(e.target.value)}
            aria-label="New project name"
          />
          {error && <p className="text-xs text-destructive">{error}</p>}
        </div>
        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
          >
            Cancel
          </Button>
          <Button type="submit" disabled={!name.trim() || busy}>
            Rename
          </Button>
        </DialogFooter>
      </form>
    </Dialog>
  );
}

export function DeleteProjectModal({
  open,
  onOpenChange,
  projectName,
  busy,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  projectName: string;
  busy: boolean;
  onConfirm: () => void | Promise<void>;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogHeader>
        <div className="flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 text-destructive" />
          <DialogTitle>Delete Project</DialogTitle>
        </div>
        <DialogDescription>
          Permanently delete{" "}
          <code className="font-mono text-foreground">{projectName}</code> and all
          files in <code className="font-mono">origin/</code>,{" "}
          <code className="font-mono">work/</code>, and{" "}
          <code className="font-mono">out/</code>?
        </DialogDescription>
      </DialogHeader>
      <DialogFooter>
        <Button
          type="button"
          variant="outline"
          onClick={() => onOpenChange(false)}
        >
          Cancel
        </Button>
        <Button
          type="button"
          variant="destructive"
          disabled={busy}
          onClick={() => {
            onOpenChange(false);
            void onConfirm();
          }}
        >
          Delete Project
        </Button>
      </DialogFooter>
    </Dialog>
  );
}

export interface ConfirmActionState {
  title: string;
  description: string;
  commandPreview: string;
  destructive?: boolean;
  onConfirm: () => void;
}

export function ConfirmActionModal({
  state,
  onClose,
}: {
  state: ConfirmActionState | null;
  onClose: () => void;
}) {
  return (
    <Dialog open={state !== null} onOpenChange={(o) => !o && onClose()}>
      {state && (
        <>
          <DialogHeader>
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-amber-500" />
              <DialogTitle>{state.title}</DialogTitle>
            </div>
            <DialogDescription>{state.description}</DialogDescription>
          </DialogHeader>
          <div className="mt-4 rounded-md border border-border bg-muted/40 px-3 py-2 font-mono text-xs break-all">
            $ {state.commandPreview}
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="button"
              variant={state.destructive ? "destructive" : "default"}
              onClick={() => {
                const fn = state.onConfirm;
                onClose();
                fn();
              }}
            >
              Confirm & Run
            </Button>
          </DialogFooter>
        </>
      )}
    </Dialog>
  );
}
