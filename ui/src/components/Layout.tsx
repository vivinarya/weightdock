import { History, LayoutDashboard, Menu, Play, X } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, NavLink } from "react-router-dom";
import { cn } from "@/lib/utils";

function WeightdockMark({ className }: { className?: string }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 128 128"
      className={className}
      aria-hidden="true"
    >
      <rect width="128" height="128" rx="26" fill="#14141E" />
      <path d="M26 36 L40 36 L40 82 L84 82 L84 28 L98 28 L98 86 L82 102 L26 102 Z" fill="#F4F5F7" />
      <path d="M48 22 L76 22 L76 68 L68 76 L48 76 Z" fill="#A5A6FF" />
    </svg>
  );
}

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/scan", label: "New scan", icon: Play, end: false },
  { to: "/history", label: "History", icon: History, end: false },
];

export function Layout({ children }: { children: ReactNode }) {
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <div className="min-h-screen flex bg-[var(--bg)] text-[var(--text)]">
      {/* Desktop sidebar */}
      <aside className="hidden md:flex md:w-[240px] md:flex-shrink-0 flex-col border-r border-[var(--border)] bg-[var(--surface)] sticky top-0 h-screen">
        <div className="h-14 px-4 flex items-center gap-2.5 border-b border-[var(--border)]">
          <WeightdockMark className="h-6 w-6 flex-shrink-0" />
          <Link to="/" className="text-[14px] font-medium tracking-[-0.01em] text-[var(--text)]">
            Weightdock
          </Link>
        </div>
        <nav className="p-3 flex flex-col gap-1" aria-label="Main navigation">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                cn(
                  "h-9 px-2.5 rounded-lg flex items-center gap-2.5 text-[13px] font-medium transition-colors duration-150",
                  isActive
                    ? "bg-[var(--surface-2)] text-[var(--text)] border border-[var(--border)]"
                    : "text-[var(--text-secondary)] border border-transparent hover:text-[var(--text)] hover:bg-[var(--surface-2)]/60"
                )
              }
            >
              <Icon className="h-4 w-4 flex-shrink-0" strokeWidth={1.5} />
              <span className="truncate">{label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="mt-auto p-4 border-t border-[var(--border)] text-[12px] text-[var(--text-muted)] font-mono-num">
          Local loopback · 127.0.0.1
        </div>
      </aside>

      {/* Mobile header & drawer */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="md:hidden h-14 px-4 flex items-center justify-between border-b border-[var(--border)] bg-[var(--surface)] sticky top-0 z-30">
          <Link to="/" className="flex items-center gap-2 text-[14px] font-medium text-[var(--text)]">
            <WeightdockMark className="h-5 w-5 flex-shrink-0" />
            <span>Weightdock</span>
          </Link>
          <button
            type="button"
            aria-label={mobileOpen ? "Close menu" : "Open menu"}
            onClick={() => setMobileOpen((v) => !v)}
            className="h-9 w-9 rounded-lg flex items-center justify-center text-[var(--text-secondary)] hover:text-[var(--text)] hover:bg-[var(--surface-2)]"
          >
            {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
        </header>

        {mobileOpen && (
          <nav
            className="md:hidden border-b border-[var(--border)] bg-[var(--surface)] p-3 flex flex-col gap-1"
            aria-label="Mobile navigation"
          >
            {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
              <NavLink
                key={to}
                to={to}
                end={end}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  cn(
                    "h-10 px-3 rounded-lg flex items-center gap-2.5 text-[14px] font-medium",
                    isActive
                      ? "bg-[var(--surface-2)] text-[var(--text)] border border-[var(--border)]"
                      : "text-[var(--text-secondary)]"
                  )
                }
              >
                <Icon className="h-4 w-4 flex-shrink-0" strokeWidth={1.5} />
                <span>{label}</span>
              </NavLink>
            ))}
          </nav>
        )}

        <main className="flex-1 min-w-0 w-full max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 py-6 lg:py-8">
          {children}
        </main>
      </div>
    </div>
  );
}
