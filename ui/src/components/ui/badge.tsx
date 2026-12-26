import { cva, type VariantProps } from "class-variance-authority";
import type { HTMLAttributes } from "react";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 rounded-md px-2 py-0.5 text-[12px] font-medium font-mono-num",
  {
    variants: {
      variant: {
        neutral: "bg-[var(--surface-2)] text-[var(--text-secondary)] border border-[var(--border)]",
        pass: "bg-[var(--pass-soft)] text-[var(--pass)] border border-[rgba(52,178,108,0.25)]",
        warn: "bg-[var(--warn-soft)] text-[var(--warn)] border border-[rgba(217,161,59,0.25)]",
        fail: "bg-[var(--fail-soft)] text-[var(--fail)] border border-[rgba(224,82,82,0.25)]",
        info: "bg-[var(--info-soft)] text-[var(--info)] border border-[rgba(107,155,210,0.25)]",
      },
    },
    defaultVariants: {
      variant: "neutral",
    },
  }
);

export interface BadgeProps
  extends HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
