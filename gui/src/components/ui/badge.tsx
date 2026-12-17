import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[11px] font-medium leading-tight tracking-tight transition-colors",
  {
    variants: {
      variant: {
        default: "border-primary/20 bg-primary/10 text-foreground",
        secondary: "border-border bg-muted/60 text-muted-foreground",
        outline: "border-border bg-transparent text-foreground",
        success:
          "border-success/30 bg-success/12 text-success",
        warning:
          "border-warning/30 bg-warning/12 text-warning",
        destructive:
          "border-destructive/30 bg-destructive/12 text-destructive",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return (
    <span className={cn(badgeVariants({ variant }), className)} {...props} />
  );
}
