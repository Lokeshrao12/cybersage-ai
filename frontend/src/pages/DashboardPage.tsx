import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BrainCircuit,
  Play,
  ShieldAlert,
  Sparkles,
  Terminal,
} from "lucide-react";
import {
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "@/services/api";
import { Button, Card, CardHeader, ClassificationBadge, SeverityBadge } from "@/components/ui";

const SEV_COLORS: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#f59e0b",
  low: "#38bdf8",
};

export function DashboardPage() {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [runningDemo, setRunningDemo] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    api
      .getDashboardOverview()
      .then((res) => {
        setData(res);
        setError(null);
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  const handleRunDemo = async () => {
    setRunningDemo(true);
    try {
      await api.runLearningDemo();
      load();
    } catch (e: any) {
      setError(e.message);
    } finally {
      setRunningDemo(false);
    }
  };

  if (loading && !data) {
    return <div className="py-12 text-center text-sm text-slate-400">Loading SOC telemetry...</div>;
  }

  const m = data?.metrics || {};
  const health = data?.hindsight_health;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">SOC Intelligence Overview</h1>
          <p className="text-xs text-slate-400">
            Real-time security telemetry correlated with Hindsight persistent investigation memory.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Link to="/events">
            <Button variant="secondary">
              <Terminal className="h-3.5 w-3.5" /> Upload Logs
            </Button>
          </Link>
          <Button onClick={handleRunDemo} disabled={runningDemo}>
            <Play className="h-3.5 w-3.5" />
            {runningDemo ? "Running 3-Stage Memory Demo..." : "Run 3-Stage Hindsight Demo"}
          </Button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-300">
          {error}
        </div>
      )}

      {health && !health.connected && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-200">
          <div className="font-semibold">Hindsight Setup Notice ({health.base_url})</div>
          <p className="mt-1 text-amber-300/90">{health.message}</p>
          <p className="mt-1 text-amber-300/80">
            Start Hindsight via <code className="rounded bg-black/40 px-1.5 py-0.5">docker compose up -d</code> or set{" "}
            <code className="rounded bg-black/40 px-1.5 py-0.5">MEMORY_MODE=test_mock</code> in{" "}
            <code className="rounded bg-black/40 px-1.5 py-0.5">.env</code> for isolated local testing.
          </p>
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Total Security Events</span>
            <Activity className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white">{m.total_security_events ?? 0}</div>
          <div className="mt-1 text-[11px] text-slate-500">Normalized & deduplicated in DB</div>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Detected Alerts / Critical</span>
            <ShieldAlert className="h-4 w-4 text-orange-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-white">{m.total_alerts ?? 0}</span>
            <span className="text-xs font-semibold text-red-400">
              {m.critical_incidents ?? 0} critical · {m.high_incidents ?? 0} high
            </span>
          </div>
          <div className="mt-1 text-[11px] text-slate-500">{m.investigated_incidents ?? 0} investigated incidents</div>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Hindsight Retained Memories</span>
            <BrainCircuit className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-cyan-300">{m.retained_memories ?? 0}</div>
          <div className="mt-1 text-[11px] text-slate-500">
            {m.historical_incident_matches ?? 0} investigations recalled prior history
          </div>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Remediation Success Rate</span>
            <Sparkles className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-emerald-300">
            {m.remediation_success_rate != null ? `${m.remediation_success_rate}%` : "N/A"}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">Measured from recorded remediation outcomes</div>
        </Card>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader title="Incident Severity Distribution" subtitle="Breakdown across active & historical incidents" />
          <div className="h-64 p-4">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={(data?.severity_distribution || []).filter((d: any) => d.value > 0)}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={52}
                  outerRadius={85}
                  paddingAngle={4}
                >
                  {(data?.severity_distribution || []).map((entry: any) => (
                    <Cell key={entry.name} fill={SEV_COLORS[entry.name] || "#64748b"} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ backgroundColor: "#0F172A", borderColor: "#1E293B", fontSize: 12 }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card>
          <CardHeader title="Recurring Attack Patterns" subtitle="Frequency by incident category" />
          <div className="h-64 p-4">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data?.recurring_patterns || []}>
                <XAxis dataKey="category" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: "#0F172A", borderColor: "#1E293B", fontSize: 12 }}
                />
                <Bar dataKey="count" fill="#06B6D4" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      {/* Recent Alerts & Recent Incidents */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
        <Card>
          <CardHeader
            title="Recent Threat Alerts"
            subtitle="Distinguishing confirmed evidence, indicators & hypotheses"
            action={
              <Link to="/detection" className="text-xs font-medium text-cyan-400 hover:text-cyan-300">
                View all →
              </Link>
            }
          />
          <div className="divide-y divide-slate-800/80">
            {(data?.recent_alerts || []).length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">
                No alerts detected yet. Upload logs or run the 3-Stage Hindsight Demo above.
              </div>
            ) : (
              data.recent_alerts.map((al: any) => (
                <div key={al.id} className="flex items-start justify-between gap-3 px-5 py-3.5">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={al.severity} />
                      <ClassificationBadge classification={al.classification} />
                    </div>
                    <div className="mt-1.5 truncate text-xs font-semibold text-slate-100">{al.title}</div>
                    <div className="mt-0.5 text-[11px] text-slate-400">
                      Rule: <span className="font-mono">{al.detection_rule}</span> · Src: {al.source_ip || "n/a"} · Conf:{" "}
                      {Math.round(al.confidence * 100)}%
                    </div>
                  </div>
                  {al.incident_id && (
                    <Link
                      to={`/incidents/${al.incident_id}`}
                      className="shrink-0 rounded-md border border-slate-700 px-2.5 py-1 text-[11px] text-cyan-300 hover:bg-slate-800"
                    >
                      Inspect
                    </Link>
                  )}
                </div>
              ))
            )}
          </div>
        </Card>

        <Card>
          <CardHeader
            title="Recent Incidents & Memory Recall"
            subtitle="Jump straight into full AI investigation details"
            action={
              <Link to="/incidents" className="text-xs font-medium text-cyan-400 hover:text-cyan-300">
                All incidents →
              </Link>
            }
          />
          <div className="divide-y divide-slate-800/80">
            {(data?.recent_incidents || []).length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">No incidents created yet.</div>
            ) : (
              data.recent_incidents.map((inc: any) => (
                <Link
                  key={inc.id}
                  to={`/incidents/${inc.id}`}
                  className="flex items-center justify-between gap-3 px-5 py-3.5 hover:bg-slate-800/40"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-bold text-cyan-300">{inc.incident_code}</span>
                      <SeverityBadge severity={inc.severity} />
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] uppercase text-slate-300">
                        {inc.status}
                      </span>
                    </div>
                    <div className="mt-1 truncate text-xs font-medium text-slate-100">{inc.title}</div>
                    <div className="mt-0.5 text-[11px] text-slate-400">
                      IP: {inc.primary_source_ip || "n/a"} · User: {inc.affected_username || "n/a"} ·{" "}
                      {inc.event_count} event(s)
                    </div>
                  </div>
                  <ArrowRight className="h-4 w-4 shrink-0 text-slate-500" />
                </Link>
              ))
            )}
          </div>
        </Card>
      </div>
    </div>
  );
}
