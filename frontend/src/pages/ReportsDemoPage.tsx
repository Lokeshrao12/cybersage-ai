import React, { useState } from "react";
import { Link } from "react-router-dom";
import { BrainCircuit, Play, Sparkles } from "lucide-react";
import { api } from "@/services/api";
import { Button, Card, CardHeader } from "@/components/ui";

export function ReportsDemoPage() {
  const [stages, setStages] = useState<any[]>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleRun = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await api.runLearningDemo();
      setStages(res.stages || []);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">Hindsight Memory Learning Demonstration</h1>
          <p className="text-xs text-slate-400">
            Executes Investigations 1 → 2 → 3 end-to-end and compares stateless baseline vs Hindsight persistent memory.
          </p>
        </div>
        <Button onClick={handleRun} disabled={running}>
          <Play className="h-3.5 w-3.5" />
          {running ? "Executing 3-Stage Learning Demo..." : "Run 3-Stage Learning Demonstration"}
        </Button>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-300">{error}</div>
      )}

      {stages.length === 0 ? (
        <Card className="p-8 text-center text-xs text-slate-400">
          <Sparkles className="mx-auto mb-2 h-6 w-6 text-cyan-400" />
          Click <strong>Run 3-Stage Learning Demonstration</strong> to ingest synthetic logs for Stage 1 (initial brute-force), Stage 2 (repeat attack with shared indicators), and Stage 3 (related attack with different indicators) and measure real Hindsight recall progression.
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
          {stages.map((st) => (
            <Card key={st.stage} className="flex flex-col">
              <CardHeader
                title={`Investigation ${st.stage}: ${st.incident_code}`}
                subtitle={st.dataset}
              />
              <div className="flex-1 space-y-3 p-5 text-xs">
                <div className="font-semibold text-white">{st.title}</div>
                <div className="grid grid-cols-2 gap-2">
                  <div className="rounded border border-slate-800 bg-slate-950 p-2.5">
                    <div className="text-[11px] text-slate-400">Hindsight Recalled</div>
                    <div className="text-lg font-bold text-cyan-300">{st.recalled_memories_count}</div>
                  </div>
                  <div className="rounded border border-slate-800 bg-slate-950 p-2.5">
                    <div className="text-[11px] text-slate-400">Correlated Matches</div>
                    <div className="text-lg font-bold text-emerald-300">{st.historical_matches_count}</div>
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
                  <div className="text-[11px] font-semibold text-slate-400">Without Memory (Stateless)</div>
                  <div className="mt-1 text-[11px] text-slate-400">
                    Recalled: 0 · Matches: 0 · {st.baseline_without_memory?.context_awareness}
                  </div>
                </div>

                <div className="rounded-lg border border-cyan-500/30 bg-cyan-950/20 p-3">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold text-cyan-300">
                    <BrainCircuit className="h-3.5 w-3.5" /> With Hindsight ({st.memory_mode})
                  </div>
                  <p className="mt-1 text-[11px] text-slate-200">
                    {st.structured_report?.historical_comparison?.avoided_blind_reuse_notes}
                  </p>
                </div>

                <Link
                  to={`/incidents/${st.incident_id}`}
                  className="inline-block text-xs font-semibold text-cyan-400 hover:text-cyan-300"
                >
                  Open Full Investigation Report →
                </Link>
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
