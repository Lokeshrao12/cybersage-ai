import React, { useEffect, useState } from "react";
import { GitCompare } from "lucide-react";
import { api } from "@/services/api";
import type { CorrelationMatch, Incident } from "@/types";
import { Card, CardHeader, SeverityBadge } from "@/components/ui";

export function CorrelationPage() {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [matches, setMatches] = useState<CorrelationMatch[]>([]);

  useEffect(() => {
    api.listIncidents().then((list) => {
      setIncidents(list);
      if (list.length) setSelectedId(list[0].id);
    });
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    api.getSimilarIncidents(selectedId).then((r) => setMatches(r.similar_incidents || [])).catch(() => setMatches([]));
  }, [selectedId]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">Historical Incident Correlation Engine</h1>
          <p className="text-xs text-slate-400">
            Transparent weighted similarity across source/destination IP, username, category, MITRE ATT&CK, IOCs, and temporal patterns.
          </p>
        </div>
        <select
          value={selectedId}
          onChange={(e) => setSelectedId(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
        >
          {incidents.map((inc) => (
            <option key={inc.id} value={inc.id}>
              {inc.incident_code} — {inc.title}
            </option>
          ))}
        </select>
      </div>

      <div className="space-y-4">
        {matches.map((m) => (
          <Card key={m.incident_id} className="p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <GitCompare className="h-4 w-4 text-cyan-400" />
                <span className="font-mono text-xs font-bold text-cyan-300">{m.incident_code}</span>
                <SeverityBadge severity={m.severity} />
                <span className="text-sm font-semibold text-white">{m.title}</span>
              </div>
              <span className="rounded-full border border-cyan-500/40 bg-cyan-500/15 px-3 py-1 text-xs font-bold text-cyan-300">
                Similarity Score: {Math.round(m.similarity_score * 100)}%
              </span>
            </div>

            <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
              {Object.entries(m.score_breakdown || {}).map(([k, v]) => (
                <div key={k} className="rounded border border-slate-800 bg-slate-950 p-2 text-[11px]">
                  <div className="text-slate-400">{k.replace("_", " ")}</div>
                  <div className="font-mono font-semibold text-cyan-300">{v}</div>
                </div>
              ))}
            </div>

            <div className="mt-3 grid grid-cols-1 gap-3 text-xs md:grid-cols-2">
              <div className="rounded-lg border border-emerald-500/20 bg-emerald-950/10 p-3">
                <div className="font-semibold text-emerald-300">Shared Indicators</div>
                <div className="mt-1 text-slate-300">{m.shared_indicators.join(", ") || "None"}</div>
              </div>
              <div className="rounded-lg border border-amber-500/20 bg-amber-950/10 p-3">
                <div className="font-semibold text-amber-300">Different Indicators</div>
                <div className="mt-1 text-slate-300">{m.different_indicators.join(", ") || "None"}</div>
              </div>
            </div>

            {(m.successful_remediations.length > 0 || m.failed_remediations.length > 0) && (
              <div className="mt-3 flex flex-wrap gap-3 text-[11px]">
                {m.successful_remediations.map((s, i) => (
                  <span key={i} className="rounded bg-emerald-500/15 px-2.5 py-1 text-emerald-300">
                    Effective: {s.action_title}
                  </span>
                ))}
                {m.failed_remediations.map((f, i) => (
                  <span key={i} className="rounded bg-red-500/15 px-2.5 py-1 text-red-300">
                    Ineffective: {f.action_title}
                  </span>
                ))}
              </div>
            )}
          </Card>
        ))}
        {matches.length === 0 && (
          <Card className="p-8 text-center text-xs text-slate-500">
            No correlated historical incidents above threshold for the selected incident.
          </Card>
        )}
      </div>
    </div>
  );
}
