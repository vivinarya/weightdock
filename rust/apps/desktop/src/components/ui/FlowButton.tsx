import { ArrowRight } from "lucide-react";
import type { ButtonHTMLAttributes } from "react";
import { cn } from "../../lib/utils";

export interface FlowButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  text?: string;
  shape?: "pill" | "rect";
  size?: "sm" | "md";
}

export function FlowButton({
  text = "Continue",
  shape = "pill",
  size = "md",
  className,
  disabled,
  type = "button",
  ...props
}: FlowButtonProps) {
  const isSm = size === "sm";
  const isRect = shape === "rect";

  return (
    <button
      type={type}
      disabled={disabled}
      className={cn(
        "group relative inline-flex items-center justify-center gap-1 overflow-hidden border border-[#E2E8F0]/22 bg-transparent font-medium text-[#F4F5F7] cursor-pointer transition-[border-radius,border-color,color,transform] duration-[420ms] ease-[cubic-bezier(0.23,1,0.32,1)] hover:border-transparent hover:text-[#0D1017] active:scale-[0.96] disabled:pointer-events-none disabled:opacity-40 whitespace-nowrap flex-shrink-0",
        isRect ? "rounded-lg hover:rounded-md" : "rounded-[100px] hover:rounded-[12px]",
        isSm ? "h-7 px-3.5 text-[11.5px]" : "px-7 py-2.5 text-[13px]",
        className,
      )}
      {...props}
    >
      {/* Left arrow (enters from left on hover) */}
      <ArrowRight
        className={cn(
          "absolute left-[-30%] z-[9] fill-none stroke-[#F4F5F7] transition-[left,stroke] duration-[500ms] ease-[cubic-bezier(0.34,1.56,0.64,1)] group-hover:stroke-[#0D1017]",
          isSm ? "h-3 w-3 group-hover:left-2" : "h-4 w-4 group-hover:left-3.5",
        )}
        strokeWidth={1.75}
      />

      {/* Text */}
      <span
        className={cn(
          "relative z-[1] transition-transform duration-[500ms] ease-out",
          isSm
            ? "-translate-x-1.5 group-hover:translate-x-1.5"
            : "-translate-x-2.5 group-hover:translate-x-2.5",
        )}
      >
        {text}
      </span>

      {/* Expanding circle */}
      <span
        className={cn(
          "absolute left-1/2 top-1/2 h-4 w-4 -translate-x-1/2 -translate-y-1/2 rounded-full bg-[#F4F5F7] opacity-0 transition-[width,height,opacity] duration-[520ms] ease-[cubic-bezier(0.19,1,0.22,1)] group-hover:opacity-100",
          isSm ? "group-hover:h-[180px] group-hover:w-[180px]" : "group-hover:h-[260px] group-hover:w-[260px]",
        )}
      />

      {/* Right arrow (exits to right on hover) */}
      <ArrowRight
        className={cn(
          "absolute z-[9] fill-none stroke-[#F4F5F7] transition-[right,stroke] duration-[500ms] ease-[cubic-bezier(0.34,1.56,0.64,1)] group-hover:right-[-30%] group-hover:stroke-[#0D1017]",
          isSm ? "right-2 h-3 w-3" : "right-3.5 h-4 w-4",
        )}
        strokeWidth={1.75}
      />
    </button>
  );
}
