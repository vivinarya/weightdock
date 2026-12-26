export function WeightdockMark({ className = "h-5 w-5" }: { className?: string }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 128 128"
      className={className}
      aria-hidden="true"
    >
      <rect width="128" height="128" rx="26" fill="#14141E" />
      <path
        d="M26 36 L40 36 L40 82 L84 82 L84 28 L98 28 L98 86 L82 102 L26 102 Z"
        fill="#F4F5F7"
      />
      <path d="M48 22 L76 22 L76 68 L68 76 L48 76 Z" fill="#A5A6FF" />
    </svg>
  );
}
