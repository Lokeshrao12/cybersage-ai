import React from "react";
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function Card({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <div
      className={cn(
        "rounded-xl border border-slate-800/90 bg-[#0B1220]/95 shadow-lg shadow-black/30",
        className
      )}
    >
      {children}
    </div>
  );
}

export function CardHeader({
  title,
  subtitle,
  action,
}: {
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 px-5 py-4">
      <div>
        <h3 className="text-sm font-semibold tracking-wide text-slate-100">{title}</h3>
        {subtitle && <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>}
      </div>
      {action}
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || "info").toLowerCase();
  const styles: Record<string, string> = {
    critical: "bg-red-500/15 text-red-300 border-red-500/40",
    high: "bg-orange-500/15 text-orange-300 border-orange-500/40",
    medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    low: "bg-sky-500/15 text-sky-300 border-sky-500/40",
    info: "bg-slate-700/40 text-slate-300 border-slate-600/50",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider",
        styles[s] || styles.info
      )}
    >
      {s}
    </span>
  );
}

export function ClassificationBadge({ classification }: { classification: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    confirmed_evidence: {
      label: "Confirmed Evidence",
      cls: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
    },
    suspicious_indicator: {
      label: "Suspicious Indicator",
      cls: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
    },
    hypothesis: {
      label: "Hypothesis",
      cls: "bg-violet-500/15 text-violet-300 border-violet-500/40",
    },
  };
  const cfg = map[classification] || {
    label: classification,
    cls: "bg-slate-700/40 text-slate-300 border-slate-600/40",
  };
  return (
    <span className={cn("inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium", cfg.cls)}>
      {cfg.label}
    </span>
  );
}

export function Button({
  variant = "primary",
  className,
  children,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger";
}) {
  const variants = {
    primary:
      "bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold shadow-sm shadow-cyan-500/20 disabled:opacity-50",
    secondary:
      "bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 disabled:opacity-50",
    ghost: "hover:bg-slate-800/70 text-slate-300 disabled:opacity-50",
    danger: "bg-red-500/20 hover:bg-red-500/30 text-red-200 border border-red-500/40 disabled:opacity-50",
  };
  return (
    <button
      className={cn(
        "inline-flex items-center justify-center gap-2 rounded-lg px-3.5 py-2 text-xs transition-colors focus:outline-none focus:ring-2 focus:ring-cyan-500/50",
        variants[variant],
        className
      )}
      {...props}
    >
      {children}
    </button>
  );
}
