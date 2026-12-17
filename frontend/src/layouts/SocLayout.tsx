import React, { useEffect, useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Bot,
  BrainCircuit,
  FileBarChart2,
  GitCompare,
  Lock,
  LogOut,
  Menu,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench,
  X,
} from "lucide-react";
import { useAuth } from "@/hooks/useAuth";
import { api } from "@/services/api";
import type { HindsightHealth } from "@/types";
import { cn } from "@/components/ui";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: Activity, end: true },
  { to: "/events", label: "Events", icon: Terminal },
  { to: "/detection", label: "Threat Detection", icon: ShieldAlert },
  { to: "/incidents", label: "Incidents", icon: AlertTriangle },
  { to: "/investigations", label: "Investigations", icon: Search },
  { to: "/correlation", label: "Correlation", icon: GitCompare },
  { to: "/rca", label: "Root Cause", icon: Shield },
  { to: "/remediation", label: "Remediation", icon: Wrench },
  { to: "/threat-intel", label: "Threat Intelligence", icon: ShieldCheck },
  { to: "/memory", label: "Memory Intelligence", icon: BrainCircuit },
  { to: "/assistant", label: "AI Assistant", icon: Bot },
  { to: "/reports", label: "Reports & Demo", icon: FileBarChart2 },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function SocLayout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [hindsightHealth, setHindsightHealth] = useState<HindsightHealth | null>(null);
  const [wsConnected, setWsConnected] = useState(false);

  useEffect(() => {
    api.getMemoryHealth().then(setHindsightHealth).catch(() => null);
  }, []);

  useEffect(() => {
    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${window.location.host}/ws/events`);
    ws.onopen = () => setWsConnected(true);
    ws.onclose = () => setWsConnected(false);
    ws.onerror = () => setWsConnected(false);
    return () => ws.close();
  }, []);

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  return (
    <div className="flex min-h-screen bg-[#060B14] text-slate-100">
      {/* Mobile overlay */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={cn(
          "fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-800/90 bg-[#080F1C] transition-transform lg:static lg:translate-x-0",
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        )}
      >
        <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-400 to-blue-600 text-slate-950 shadow-lg shadow-cyan-500/20">
              <BrainCircuit className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-tight text-white">CyberSage AI</div>
              <div className="text-[10px] font-medium uppercase tracking-wider text-cyan-400">
                Hindsight SOC
              </div>
            </div>
          </div>
          <button
            className="rounded p-1 text-slate-400 hover:bg-slate-800 lg:hidden"
            onClick={() => setSidebarOpen(false)}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  cn(
                    "flex items-center gap-3 rounded-lg px-3 py-2 text-xs font-medium transition-colors",
                    isActive
                      ? "border border-cyan-500/30 bg-cyan-500/10 text-cyan-300"
                      : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-100"
                  )
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/80 p-3.5 text-xs">
          <div className="mb-3 rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-slate-300">{user?.full_name}</span>
              <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-cyan-300">
                {user?.role?.replace("_", " ")}
              </span>
            </div>
            <div className="mt-1 truncate text-[11px] text-slate-500">{user?.email}</div>
          </div>
          <button
            onClick={handleLogout}
            className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-800 px-3 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800/70 hover:text-white"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/90 bg-[#060B14]/90 px-5 py-3 backdrop-blur">
          <div className="flex items-center gap-3">
            <button
              className="rounded-lg border border-slate-800 p-1.5 text-slate-300 hover:bg-slate-800 lg:hidden"
              onClick={() => setSidebarOpen(true)}
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="hidden text-xs text-slate-400 sm:block">
              Investigate Once. Remember Forever. Defend Smarter.
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300">
              <Lock className="h-3 w-3" />
              Read-Only Safe Mode
            </span>
            <span
              className={cn(
                "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium",
                hindsightHealth?.mode === "test_mock"
                  ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                  : hindsightHealth?.connected
                    ? "border-cyan-500/40 bg-cyan-500/10 text-cyan-300"
                    : "border-red-500/40 bg-red-500/10 text-red-300"
              )}
            >
              <BrainCircuit className="h-3 w-3" />
              {hindsightHealth
                ? hindsightHealth.mode === "test_mock"
                  ? "Memory: Test Mock Mode"
                  : hindsightHealth.connected
                    ? "Hindsight: Live Connected"
                    : "Hindsight: Unavailable"
                : "Checking Hindsight..."}
            </span>
            <span
              className={cn(
                "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px]",
                wsConnected
                  ? "border-sky-500/30 bg-sky-500/10 text-sky-300"
                  : "border-slate-700 bg-slate-800/50 text-slate-400"
              )}
            >
              <span className={cn("h-1.5 w-1.5 rounded-full", wsConnected ? "bg-sky-400" : "bg-slate-500")} />
              {wsConnected ? "Live Stream" : "Polling"}
            </span>
          </div>
        </header>

        <main className="flex-1 p-5 lg:p-7">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
