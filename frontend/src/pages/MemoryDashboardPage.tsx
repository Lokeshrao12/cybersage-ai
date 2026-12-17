import React, { useEffect, useState } from "react";
import { BrainCircuit, RefreshCw, Search, Sparkles } from "lucide-react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "@/services/api";
import { Button, Card, CardHeader } from "@/components/ui";

export function MemoryDashboardPage() {
  const [analytics, setAnalytics] = useState<any>(null);
  const [recallQuery, setRecallQuery] = useState("brute force 198.51.100.44 svc-backup");
  const [recallResults, setRecallResults] = useState<any[]>([]);
  const [reflectText, setReflectText] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = () => {
    api.getMemoryAnalytics().then(setAnalytics).catch(() => null);
  };

  useEffect(() => {
    load();
  }, []);

  const handleRecall = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!recallQuery.trim()) return;
    setBusy(true);
    try {
      const res = await api.recallMemory({ query: recallQuery.trim() });
      setRecallResults(res.results || []);
    } finally {
      setBusy(false);
    }
  };

  const handleReflect = async () => {
    if (!recallQuery.trim()) return;
    setBusy(true);
    try {
      const res = await api.reflectMemory({ query: recallQuery.trim(), category: "incident_memory" });
      setReflectText(res.text);
    } catch (err: any) {
      setReflectText(`Reflect unavailable: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const health = analytics?.hindsight_health;
  const summary = analytics?.summary || {};
  const categoryData = Object.entries(summary.by_category || {}).map(([category, count]) => ({
    category: category.replace("_memory", "").replace("_", " "),
    count,
  }));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">Hindsight Persistent Memory Intelligence</h1>
          <p className="text-xs text-slate-400">
            Long-term investigation memory powered by Vectorize Hindsight (Retain · Recall · Reflect).
          </p>
        </div>
        <Button variant="secondary" onClick={load}>
          <RefreshCw className="h-3.5 w-3.5" /> Refresh Analytics
        </Button>
      </div>

      {health && (
        <Card className="border-cyan-500/30 p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-cyan-300">
              <BrainCircuit className="h-4 w-4" />
              Engine Status: {health.status} ({health.mode})
            </div>
            <span className="font-mono text-[11px] text-slate-400">{health.base_url}</span>
          </div>
          <p className="mt-1 text-slate-300">{health.message}</p>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Card className="p-4">
          <div className="text-xs text-slate-400">Retained Memories</div>
          <div className="mt-1 text-2xl font-bold text-cyan-300">{summary.total_retained_memories ?? 0}</div>
        </Card>
        <Card className="p-4">
          <div className="text-xs text-slate-400">Recall Operations</div>
          <div className="mt-1 text-2xl font-bold text-white">{summary.total_recalls ?? 0}</div>
        </Card>
        <Card className="p-4">
          <div className="text-xs text-slate-400">Successful Remediations Learned</div>
          <div className="mt-1 text-2xl font-bold text-emerald-300">{summary.successful_remediations_count ?? 0}</div>
        </Card>
        <Card className="p-4">
          <div className="text-xs text-slate-400">Avg Memory Helpfulness</div>
          <div className="mt-1 text-2xl font-bold text-white">
            {summary.avg_memory_helpfulness != null ? `${summary.avg_memory_helpfulness} / 5` : "N/A"}
          </div>
        </Card>
      </div>

      {/* Interactive Recall & Reflect Explorer */}
      <Card className="p-5">
        <h3 className="text-sm font-semibold text-white">Query Hindsight Memory Banks (Recall & Reflect)</h3>
        <form onSubmit={handleRecall} className="mt-3 flex flex-wrap gap-2">
          <input
            type="text"
            value={recallQuery}
            onChange={(e) => setRecallQuery(e.target.value)}
            placeholder="Search recalled incidents, IPs, patterns, or remediation outcomes..."
            className="min-w-[260px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
          />
          <Button type="submit" disabled={busy}>
            <Search className="h-3.5 w-3.5" /> Recall
          </Button>
          <Button type="button" variant="secondary" onClick={handleReflect} disabled={busy}>
            <Sparkles className="h-3.5 w-3.5" /> Reflect
          </Button>
        </form>

        {reflectText && (
          <div className="mt-4 rounded-lg border border-cyan-500/30 bg-cyan-950/20 p-3 text-xs text-slate-200 whitespace-pre-wrap">
            {reflectText}
          </div>
        )}

        {recallResults.length > 0 && (
          <div className="mt-4 space-y-2">
            {recallResults.map((r, idx) => (
              <div key={idx} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="font-mono text-cyan-300">
                    {r.category} ({r.memory_mode})
                  </span>
                  <span className="text-slate-400">Score: {r.score}</span>
                </div>
                <p className="mt-1 text-slate-200">{r.text}</p>
              </div>
            ))}
          </div>
        )}
      </Card>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader title="Retained Memories by Category" />
          <div className="h-60 p-4">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={categoryData}>
                <XAxis dataKey="category" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#1E293B", fontSize: 12 }} />
                <Bar dataKey="count" fill="#3B82F6" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card>
          <CardHeader title="Investigation Recall Progression" subtitle="Memories recalled per investigation over time" />
          <div className="h-60 p-4">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={analytics?.investigation_progression || []}>
                <XAxis dataKey="index" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#1E293B", fontSize: 12 }} />
                <Bar dataKey="recalled_memories_count" fill="#06B6D4" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      {/* Audit log of Hindsight operations */}
      <Card>
        <CardHeader title="Recent Hindsight Operations Trace" subtitle="Traceable retain, recall, and reflect records" />
        <div className="divide-y divide-slate-800/80">
          {(analytics?.recent_operations || []).map((op: any) => (
            <div key={op.id} className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 text-xs">
              <div className="min-w-0 flex-1">
                <span className="mr-2 rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                  {op.operation}
                </span>
                <span className="mr-2 text-[11px] text-slate-400">{op.category}</span>
                <span className="text-slate-200">{op.summary_text.slice(0, 140)}</span>
              </div>
              <span
                className={`rounded px-2 py-0.5 text-[10px] font-semibold ${
                  op.success ? "bg-emerald-500/15 text-emerald-300" : "bg-red-500/15 text-red-300"
                }`}
              >
                {op.success ? `OK (${op.memory_mode})` : "FAILED"}
              </span>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
