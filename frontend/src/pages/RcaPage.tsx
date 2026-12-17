import React, { useEffect, useState } from "react";
import { Shield } from "lucide-react";
import { api } from "@/services/api";
import type { Incident } from "@/types";
import { Card, CardHeader } from "@/components/ui";

export function RcaPage() {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [rca, setRca] = useState<any>(null);

  useEffect(() => {
    api.listIncidents().then((list) => {
      setIncidents(list);
      if (list.length) setSelectedId(list[0].id);
    });
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    api.getIncidentRca(selectedId).then(setRca).catch(() => setRca(null));
  }, [selectedId]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">Root Cause Analysis Engine</h1>
          <p className="text-xs text-slate-400">
            Reconstructs incident timelines and generates evidence-backed root cause hypotheses with event citations.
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

      {rca ? (
        <div className="space-y-5">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <Card className="p-4 text-xs">
              <div className="text-slate-400">Affected Users</div>
              <div className="mt-1 font-semibold text-white">{rca.affected_users?.join(", ") || "None observed"}</div>
            </Card>
            <Card className="p-4 text-xs">
              <div className="text-slate-400">Affected Hosts</div>
              <div className="mt-1 font-semibold text-white">{rca.affected_hosts?.join(", ") || "None observed"}</div>
            </Card>
            <Card className="p-4 text-xs">
              <div className="text-slate-400">Source IPs</div>
              <div className="mt-1 font-mono font-semibold text-cyan-300">{rca.source_ips?.join(", ") || "None"}</div>
            </Card>
          </div>

          <Card>
            <CardHeader title="Evidence-Backed Root Cause Hypotheses" subtitle={rca.uncertainty_note} />
            <div className="space-y-3 p-5 text-xs">
              {(rca.root_cause_hypotheses || []).map((h: any, idx: number) => (
                <div key={idx} className="rounded-lg border border-slate-800 bg-slate-950/70 p-4">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2 font-semibold text-white">
                      <Shield className="h-4 w-4 text-cyan-400" />
                      {h.hypothesis}
                    </div>
                    <span className="rounded bg-cyan-500/15 px-2 py-0.5 font-semibold text-cyan-300">
                      Confidence: {Math.round(h.confidence * 100)}%
                    </span>
                  </div>
                  <p className="mt-2 text-slate-300">{h.reasoning}</p>
                  <div className="mt-1.5 font-mono text-[11px] text-slate-500">
                    Supporting Events: {h.supporting_event_ids?.length || 0} ID(s)
                  </div>
                </div>
              ))}
            </div>
          </Card>

          <Card>
            <CardHeader title="Attack Progression" />
            <ul className="list-disc space-y-1.5 px-9 py-4 text-xs text-slate-200">
              {(rca.attack_progression || []).map((step: string, i: number) => (
                <li key={i}>{step}</li>
              ))}
            </ul>
          </Card>
        </div>
      ) : (
        <Card className="p-8 text-center text-xs text-slate-500">Select an incident to inspect Root Cause Analysis.</Card>
      )}
    </div>
  );
}
