import React, { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { api } from "@/services/api";
import { Card, CardHeader } from "@/components/ui";

export function ThreatIntelPage() {
  const [data, setData] = useState<any>(null);

  useEffect(() => {
    api.getThreatIntel().then(setData).catch(() => null);
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white">Threat Intelligence & MITRE ATT&CK</h1>
        <p className="text-xs text-slate-400">
          Extracted Indicators of Compromise, synthetic threat feed matches, and observed MITRE ATT&CK techniques.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader title="MITRE ATT&CK Technique Coverage" />
          <div className="divide-y divide-slate-800/80">
            {(data?.mitre_summary || []).map((t: any) => (
              <div key={t.technique_id} className="flex items-center justify-between px-5 py-3 text-xs">
                <div>
                  <span className="mr-2 font-mono font-bold text-cyan-300">{t.technique_id}</span>
                  <span className="font-medium text-white">{t.technique_name}</span>
                  <span className="ml-2 text-[11px] text-slate-400">({t.tactic})</span>
                </div>
                <span className="rounded bg-slate-800 px-2 py-0.5 font-semibold text-cyan-300">{t.count}x</span>
              </div>
            ))}
            {(data?.mitre_summary || []).length === 0 && (
              <div className="p-6 text-center text-xs text-slate-500">No MITRE techniques mapped yet.</div>
            )}
          </div>
        </Card>

        <Card>
          <CardHeader title="Synthetic Malicious IP Threat Feed" />
          <div className="divide-y divide-slate-800/80">
            {(data?.threat_feed || []).map((entry: any) => (
              <div key={entry.ip} className="flex items-center justify-between px-5 py-3 text-xs">
                <div>
                  <div className="flex items-center gap-2 font-mono font-semibold text-red-300">
                    <ShieldCheck className="h-3.5 w-3.5" /> {entry.ip}
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-400">
                    Actor: {entry.threat_actor} · {entry.feed}
                  </div>
                </div>
                <span className="rounded bg-red-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-red-300">
                  {entry.reputation} ({Math.round(entry.confidence * 100)}%)
                </span>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <Card>
        <CardHeader title={`Observed Incident IOCs (${data?.observed_iocs?.length || 0})`} />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-900/70 text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Value</th>
                <th className="px-4 py-3">Reputation</th>
                <th className="px-4 py-3">Confidence</th>
                <th className="px-4 py-3">First Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(data?.observed_iocs || []).map((ioc: any) => (
                <tr key={ioc.id}>
                  <td className="px-4 py-2.5 font-mono text-cyan-300">{ioc.ioc_type}</td>
                  <td className="px-4 py-2.5 font-mono text-white">{ioc.value}</td>
                  <td className="px-4 py-2.5 text-slate-300">{ioc.reputation}</td>
                  <td className="px-4 py-2.5 text-slate-300">{Math.round(ioc.confidence * 100)}%</td>
                  <td className="px-4 py-2.5 text-slate-400">{new Date(ioc.first_seen).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
