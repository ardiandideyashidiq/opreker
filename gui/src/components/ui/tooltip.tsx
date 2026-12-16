import * as React from "react";
import { createPortal } from "react-dom";
import { cn } from "@/lib/utils";

export type TooltipSide = "top" | "bottom" | "left" | "right";

export interface TooltipProps {
  content: React.ReactNode;
  children: React.ReactNode;
  side?: TooltipSide;
  className?: string;
  triggerClassName?: string;
}

const VIEWPORT_PAD = 8;
const TRIGGER_GAP = 8;

function oppositeSide(side: TooltipSide): TooltipSide {
  switch (side) {
    case "top":
      return "bottom";
    case "bottom":
      return "top";
    case "left":
      return "right";
    case "right":
      return "left";
  }
}

function computeCoords(
  triggerRect: DOMRect,
  tipRect: DOMRect,
  side: TooltipSide
): { top: number; left: number; fits: boolean } {
  const vw = window.innerWidth;
  const vh = window.innerHeight;

  let top = 0;
  let left = 0;
  let fits = true;

  if (side === "top") {
    top = triggerRect.top - TRIGGER_GAP - tipRect.height;
    left = triggerRect.left + triggerRect.width / 2 - tipRect.width / 2;
    fits = top >= VIEWPORT_PAD;
  } else if (side === "bottom") {
    top = triggerRect.bottom + TRIGGER_GAP;
    left = triggerRect.left + triggerRect.width / 2 - tipRect.width / 2;
    fits = top + tipRect.height <= vh - VIEWPORT_PAD;
  } else if (side === "left") {
    top = triggerRect.top + triggerRect.height / 2 - tipRect.height / 2;
    left = triggerRect.left - TRIGGER_GAP - tipRect.width;
    fits = left >= VIEWPORT_PAD;
  } else {
    top = triggerRect.top + triggerRect.height / 2 - tipRect.height / 2;
    left = triggerRect.right + TRIGGER_GAP;
    fits = left + tipRect.width <= vw - VIEWPORT_PAD;
  }

  return { top, left, fits };
}

export function Tooltip({
  content,
  children,
  side = "top",
  className,
  triggerClassName,
}: TooltipProps) {
  const [open, setOpen] = React.useState(false);
  const [coords, setCoords] = React.useState<{ top: number; left: number } | null>(
    null
  );
  const triggerRef = React.useRef<HTMLSpanElement>(null);
  const tipRef = React.useRef<HTMLDivElement>(null);
  const closeTimerRef = React.useRef<number | null>(null);
  const tooltipId = React.useId();

  const clearCloseTimer = React.useCallback(() => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
  }, []);

  const updatePosition = React.useCallback(() => {
    const el = triggerRef.current;
    const tip = tipRef.current;
    if (!el || !tip) return;

    const triggerRect = el.getBoundingClientRect();
    const tipRect = tip.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    let pos = computeCoords(triggerRect, tipRect, side);
    if (!pos.fits) {
      const flipped = computeCoords(triggerRect, tipRect, oppositeSide(side));
      if (flipped.fits) {
        pos = flipped;
      } else {
        // Try remaining perpendicular sides if primary axis doesn't fit
        const fallbacks: TooltipSide[] =
          side === "top" || side === "bottom"
            ? ["right", "left"]
            : ["bottom", "top"];
        for (const candidate of fallbacks) {
          const alt = computeCoords(triggerRect, tipRect, candidate);
          if (alt.fits) {
            pos = alt;
            break;
          }
        }
      }
    }

    const clampedLeft = Math.max(
      VIEWPORT_PAD,
      Math.min(pos.left, vw - tipRect.width - VIEWPORT_PAD)
    );
    const clampedTop = Math.max(
      VIEWPORT_PAD,
      Math.min(pos.top, vh - tipRect.height - VIEWPORT_PAD)
    );

    setCoords({ top: clampedTop, left: clampedLeft });
  }, [side]);

  const handleOpen = React.useCallback(() => {
    clearCloseTimer();
    setOpen(true);
  }, [clearCloseTimer]);

  const scheduleClose = React.useCallback(() => {
    clearCloseTimer();
    closeTimerRef.current = window.setTimeout(() => {
      setOpen(false);
    }, 80);
  }, [clearCloseTimer]);

  React.useLayoutEffect(() => {
    if (!open) {
      setCoords(null);
      return;
    }
    updatePosition();
  }, [open, content, updatePosition]);

  React.useEffect(() => {
    if (!open) return;
    const onScrollOrResize = () => updatePosition();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
      }
    };
    window.addEventListener("scroll", onScrollOrResize, true);
    window.addEventListener("resize", onScrollOrResize);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("scroll", onScrollOrResize, true);
      window.removeEventListener("resize", onScrollOrResize);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open, updatePosition]);

  React.useEffect(() => clearCloseTimer, [clearCloseTimer]);

  return (
    <>
      <span
        ref={triggerRef}
        onMouseEnter={handleOpen}
        onMouseLeave={scheduleClose}
        onFocus={handleOpen}
        onBlur={scheduleClose}
        aria-describedby={open ? tooltipId : undefined}
        className={cn("inline-flex items-center", triggerClassName)}
      >
        {children}
      </span>
      {open &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            ref={tipRef}
            id={tooltipId}
            role="tooltip"
            onMouseEnter={clearCloseTimer}
            onMouseLeave={scheduleClose}
            style={{
              top: coords ? coords.top : -9999,
              left: coords ? coords.left : -9999,
              visibility: coords ? "visible" : "hidden",
            }}
            className={cn(
              "fixed z-50 max-w-[min(20rem,calc(100vw-1rem))] rounded-md border border-border bg-popover px-2.5 py-1.5 text-xs leading-relaxed text-popover-foreground shadow-md break-words",
              className
            )}
          >
            {content}
          </div>,
          document.body
        )}
    </>
  );
}
