import * as React from "react";
import { Check, ChevronDown } from "lucide-react";
import { cn } from "@/lib/utils";

export interface SelectOption {
  value: string;
  label: string;
  description?: string;
}

export interface SelectProps {
  value: string;
  onValueChange: (value: string) => void;
  options: readonly SelectOption[];
  placeholder?: string;
  disabled?: boolean;
  className?: string;
  ariaLabel?: string;
}

export function Select({
  value,
  onValueChange,
  options,
  placeholder = "Select an option",
  disabled = false,
  className,
  ariaLabel,
}: SelectProps) {
  const [open, setOpen] = React.useState(false);
  const [openUpward, setOpenUpward] = React.useState(false);
  const [maxListHeight, setMaxListHeight] = React.useState<number>(320);
  const [focusedIndex, setFocusedIndex] = React.useState<number>(-1);
  const containerRef = React.useRef<HTMLDivElement>(null);
  const triggerRef = React.useRef<HTMLButtonElement>(null);
  const listId = React.useId();

  const selected = options.find((opt) => opt.value === value);

  const computePlacement = React.useCallback(() => {
    const el = triggerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom - 12;
    const spaceAbove = rect.top - 12;
    const flip = spaceBelow < 220 && spaceAbove > spaceBelow;
    setOpenUpward(flip);
    const available = Math.max(120, flip ? spaceAbove : spaceBelow);
    setMaxListHeight(Math.min(available, Math.round(window.innerHeight * 0.7)));
  }, []);

  React.useEffect(() => {
    if (!open) return;

    computePlacement();
    const selectedIdx = options.findIndex((o) => o.value === value);
    setFocusedIndex(selectedIdx >= 0 ? selectedIdx : 0);

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        e.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setFocusedIndex((i) => (options.length ? (i + 1) % options.length : -1));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setFocusedIndex((i) =>
          options.length ? (i - 1 + options.length) % options.length : -1
        );
      } else if (e.key === "Home") {
        e.preventDefault();
        if (options.length) setFocusedIndex(0);
      } else if (e.key === "End") {
        e.preventDefault();
        if (options.length) setFocusedIndex(options.length - 1);
      } else if (e.key === "Enter" || e.key === " ") {
        if (focusedIndex >= 0 && options[focusedIndex]) {
          e.preventDefault();
          onValueChange(options[focusedIndex].value);
          setOpen(false);
          triggerRef.current?.focus();
        }
      }
    }

    function onPointerDown(e: MouseEvent) {
      if (
        containerRef.current &&
        !containerRef.current.contains(e.target as Node)
      ) {
        setOpen(false);
      }
    }

    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("resize", computePlacement);
    document.addEventListener("mousedown", onPointerDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("resize", computePlacement);
      document.removeEventListener("mousedown", onPointerDown);
    };
  }, [open, options, value, focusedIndex, onValueChange, computePlacement]);

  return (
    <div ref={containerRef} className={cn("relative w-full", className)}>
      <button
        ref={triggerRef}
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listId}
        aria-label={ariaLabel}
        onClick={() => setOpen((prev) => !prev)}
        className={cn(
          "flex h-10 min-h-10 max-h-10 w-full appearance-none box-border items-center justify-between gap-2 rounded-md border border-input bg-background px-3 py-0 text-sm text-foreground transition-colors",
          "hover:bg-accent/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          "disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer"
        )}
      >
        <span
          className={cn(
            "truncate text-left",
            !selected && "text-muted-foreground"
          )}
        >
          {selected ? selected.label : placeholder}
        </span>
        <ChevronDown
          className={cn(
            "h-4 w-4 shrink-0 text-muted-foreground transition-transform duration-150",
            open && "rotate-180"
          )}
        />
      </button>

      {open && (
        <div
          id={listId}
          role="listbox"
          style={{ maxHeight: maxListHeight }}
          className={cn(
            "absolute left-0 right-0 z-50 space-y-1 overflow-y-auto rounded-lg border border-border bg-popover p-1.5 text-popover-foreground shadow-lg",
            openUpward ? "bottom-full mb-1.5" : "top-full mt-1.5"
          )}
        >
          {options.map((opt, idx) => {
            const isSelected = opt.value === value;
            const isFocused = idx === focusedIndex;
            return (
              <button
                key={opt.value}
                type="button"
                role="option"
                aria-selected={isSelected}
                onMouseEnter={() => setFocusedIndex(idx)}
                onClick={() => {
                  onValueChange(opt.value);
                  setOpen(false);
                }}
                className={cn(
                  "flex w-full items-center justify-between gap-3 rounded-md px-3 py-2.5 text-left text-sm transition-colors cursor-pointer",
                  isSelected
                    ? "bg-accent text-accent-foreground font-medium"
                    : isFocused
                      ? "bg-accent/70 text-accent-foreground"
                      : "text-popover-foreground hover:bg-accent/70 hover:text-accent-foreground"
                )}
              >
                <div className="min-w-0">
                  <div className="truncate">{opt.label}</div>
                  {opt.description && (
                    <div className="truncate text-xs text-muted-foreground">
                      {opt.description}
                    </div>
                  )}
                </div>
                {isSelected && (
                  <Check className="h-4 w-4 shrink-0 text-foreground" />
                )}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
