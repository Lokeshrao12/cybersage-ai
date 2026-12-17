import React, { useEffect, useState } from "react";
import { Lock, Server, Shield } from "lucide-react";
import { api } from "@/services/api";
import { Button, Card, CardHeader } from "@/components/ui";

export function SettingsPage() {
  const [status, setStatus] = useState<any>(null);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [bankMsg, setBankMsg] = useState<string | null>(null);

  const load = () => {
    api.getSettingsStatus().then(setStatus).catch(() => null);
    api.listAuditLogs().then(setAuditLogs).catch(() => null);
  };

  useEffect(() => {
    load();
  }, []);

  const handleInitBanks = async () => {
    try {
      const res = await api.initMemoryBanks();
      setBankMsg(`Initialized ${Object.keys(res.banks || {}).length} Hindsight banks (${res.mode}).`);
    } catch (e: any) {
      setBankMsg(`Bank initialization failed: ${e.message}`);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white">Settings, Integrations & Audit Logs</h1>
        <p className="text-xs text-slate-400">
          Inspect Hindsight persistent memory connectivity, Groq LLM configuration, security controls, and audit trail.
        </p>
      </div>

      {status && (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <Card className="p-4 text-xs">
            <div className="flex items-center gap-2 font-semibold text-white">
              <Server className="h-4 w-4 text-cyan-400" /> Vectorize Hindsight
            </div>
            <div className="mt-2 text-slate-300">Mode: <strong>{status.hindsight?.mode}</strong></div>
            <div className="mt-1 text-slate-400">URL: {status.hindsight?.base_url}</div>
            <div className="mt-1 text-slate-400">{status.hindsight?.message}</div>
            <Button variant="secondary" onClick={handleInitBanks} className="mt-3">
              Initialize 6 Hindsight Banks
            </Button>
            {bankMsg && <div className="mt-2 text-[11px] text-cyan-300">{bankMsg}</div>}
          </Card>

          <Card className="p-4 text-xs">
            <div className="flex items-center gap-2 font-semibold text-white">
              <Shield className="h-4 w-4 text-cyan-400" /> Groq LLM Inference
            </div>
            <div className="mt-2 text-slate-300">Mode: <strong>{status.llm?.mode}</strong></div>
            <div className="mt-1 text-slate-400">Model: {status.llm?.model}</div>
            <div className="mt-1 text-slate-400">{status.llm?.message}</div>
          </Card>

          <Card className="p-4 text-xs">
            <div className="flex items-center gap-2 font-semibold text-white">
              <Lock className="h-4 w-4 text-emerald-400" /> Security Controls
            </div>
            <div className="mt-2 text-slate-300">
              Read-Only Mode: <strong className="text-emerald-300">{String(status.read_only_investigation_mode)}</strong>
            </div>
            <div className="mt-1 text-slate-400">Database: {status.database_backend}</div>
            <div className="mt-1 text-slate-400">Sigma Rules Loaded: {status.sigma_rules_loaded}</div>
            <div className="mt-1 text-slate-400">Max Upload Size: {status.max_upload_size_mb} MB</div>
          </Card>
        </div>
      )}

      <Card>
        <CardHeader title={`Security Audit Trail (${auditLogs.length})`} />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-900/70 text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Action</th>
                <th className="px-4 py-3">Resource</th>
                <th className="px-4 py-3">IP</th>
                <th className="px-4 py-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {auditLogs.map((log) => (
                <tr key={log.id}>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                    {new Date(log.created_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 font-semibold text-cyan-300">{log.action}</td>
                  <td className="px-4 py-2.5 text-slate-300">{log.resource_type}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-400">{log.ip_address || "—"}</td>
                  <td className="px-4 py-2.5 text-slate-300">{log.status_code}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
