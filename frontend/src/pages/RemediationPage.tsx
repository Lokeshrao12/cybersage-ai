import React, { useEffect, useState } from "react";
import { CheckCircle2, Lock, Wrench } from "lucide-react";
import { api } from "@/services/api";
import type { RemediationAction } from "@/types";
import { Button, Card, CardHeader } from "@/components/ui";

export function RemediationPage() {
  const [items, setItems] = useState<RemediationAction[]>([]);
  const [notice, setNotice] = useState<string | null>(null);

  const load = () => {
    api.listRemediations().then(setItems).catch(() => null);
  };

  useEffect(() => {
    load();
  }, []);

  const handleAction = async (id: string, outcome: "successful" | "failed") => {
    const res = await api.approveRemediation(id, {
      decision: "approved",
      outcome_status: outcome,
      effectiveness_score: outcome === "successful" ? 5 : 2,
      notes: `Marked ${outcome} from Remediation Console.`,
    });
    setNotice(res.execution_notice);
    load();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">Remediation Recommendations</h1>
          <p className="text-xs text-slate-400">
            Context-aware recommendations grounded in current evidence and historical Hindsight remediation outcomes.
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs text-emerald-300">
          <Lock className="h-3.5 w-3.5" /> Read-Only Safe Mode Enforced
        </span>
      </div>

      {notice && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-4 py-2.5 text-xs text-cyan-200">
          {notice}
        </div>
      )}

      <Card>
        <CardHeader title={`All Advisory Actions (${items.length})`} />
        <div className="divide-y divide-slate-800/80">
          {items.map((r) => (
            <div key={r.id} className="space-y-2 px-5 py-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Wrench className="h-4 w-4 text-cyan-400" />
                  <span className="font-mono font-bold text-cyan-300">{r.incident_code}</span>
                  <span className="font-semibold text-white">{r.action_title}</span>
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] uppercase text-slate-300">
                    {r.approval_status}
                  </span>
                </div>
                <div className="flex gap-2">
                  <Button variant="secondary" onClick={() => handleAction(r.id, "successful")}>
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" /> Approve & Mark Successful
                  </Button>
                  <Button variant="danger" onClick={() => handleAction(r.id, "failed")}>
                    Mark Failed
                  </Button>
                </div>
              </div>
              <div className="text-slate-300">{r.reason}</div>
              <div className="text-[11px] text-cyan-300">Historical Basis: {r.historical_basis}</div>
            </div>
          ))}
          {items.length === 0 && (
            <div className="p-8 text-center text-xs text-slate-500">No remediation actions generated yet.</div>
          )}
        </div>
      </Card>
    </div>
  );
}
