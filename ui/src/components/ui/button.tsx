import { cva, type VariantProps } from "class-variance-authority";
import type { ButtonHTMLAttributes } from "react";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "btn-press inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-lg text-[13px] font-medium cursor-pointer disabled:pointer-events-none disabled:opacity-45 flex-shrink-0",
  {
    variants: {
      variant: {
        default: "bg-[var(--primary-btn-bg)] text-[var(--primary-btn-fg)] hover:opacity-90",
        secondary:
          "bg-[var(--surface-2)] text-[var(--text)] border border-[var(--border)] hover:border-[var(--border-strong)] hover:bg-[var(--surface-3)]",
        ghost:
          "text-[var(--text-secondary)] hover:text-[var(--text)] hover:bg-[var(--surface-2)]",
        danger:
          "bg-[var(--fail-soft)] text-[var(--fail)] border border-[rgba(224,82,82,0.28)] hover:bg-[rgba(224,82,82,0.18)]",
      },
      size: {
        default: "h-9 px-3.5",
        sm: "h-8 px-2.5 text-[12px]",
        lg: "h-10 px-4 text-[14px]",
        icon: "h-8 w-8",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  }
);

export interface ButtonProps
  extends ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export function Button({ className, variant, size, ...props }: ButtonProps) {
  return (
    <button
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  );
}
