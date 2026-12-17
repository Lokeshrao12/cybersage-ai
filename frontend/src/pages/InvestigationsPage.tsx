import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Bot, BrainCircuit, Play } from "lucide-react";
import { api } from "@/services/api";
import type { Incident, InvestigationRecord } from "@/types";
import { Button, Card, CardHeader } from "@/components/ui";

export function InvestigationsPage() {
  const [investigations, setInvestigations] = useState<InvestigationRecord[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selectedIncId, setSelectedIncId] = useState("");
  const [running, setRunning] = useState(false);

  const load = () => {
    api.listInvestigations().then(setInvestigations).catch(() => null);
    api.listIncidents().then((list) => {
      setIncidents(list);
      if (list.length && !selectedIncId) setSelectedIncId(list[0].id);
    });
  };

  useEffect(() => {
    load();
  }, []);

  const handleStart = async () => {
    if (!selectedIncId) return;
    setRunning(true);
    try {
      await api.startInvestigation({ incident_id: selectedIncId, use_hindsight: true });
      load();
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">AI Incident Investigations</h1>
          <p className="text-xs text-slate-400">
            Autonomous multi-step investigations combining evidence correlation, Hindsight memory recall, RCA, and remediation synthesis.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={selectedIncId}
            onChange={(e) => setSelectedIncId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
          >
            {incidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                {inc.incident_code} — {inc.title.slice(0, 48)}
              </option>
            ))}
          </select>
          <Button onClick={handleStart} disabled={running || !selectedIncId}>
            <Play className="h-3.5 w-3.5" /> {running ? "Investigating..." : "Run AI Investigation"}
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader title={`Investigation History (${investigations.length})`} />
        <div className="divide-y divide-slate-800/80">
          {investigations.map((inv) => (
            <Link
              key={inv.id}
              to={`/incidents/${inv.incident_id}`}
              className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 hover:bg-slate-800/40"
            >
              <div>
                <div className="flex items-center gap-2 text-xs">
                  <Bot className="h-4 w-4 text-cyan-400" />
                  <span className="font-mono font-bold text-cyan-300">{inv.incident_code || inv.incident_id}</span>
                  <span className="font-semibold text-white">{inv.incident_title}</span>
                </div>
                <div className="mt-1 text-[11px] text-slate-400">
                  Started: {new Date(inv.started_at).toLocaleString()} · Duration: {inv.duration_ms} ms · LLM:{" "}
                  {inv.llm_mode}
                </div>
              </div>
              <div className="flex items-center gap-2 text-xs">
                <span className="inline-flex items-center gap-1 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] text-cyan-300">
                  <BrainCircuit className="h-3 w-3" />
                  Recalled {inv.recalled_memories_count} memories ({inv.memory_mode})
                </span>
              </div>
            </Link>
          ))}
          {investigations.length === 0 && (
            <div className="p-8 text-center text-xs text-slate-500">No investigations executed yet.</div>
          )}
        </div>
      </Card>
    </div>
  );
}
