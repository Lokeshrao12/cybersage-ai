import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Bot, ShieldAlert } from "lucide-react";
import { api } from "@/services/api";
import type { AlertItem } from "@/types";
import { Button, Card, CardHeader, ClassificationBadge, SeverityBadge } from "@/components/ui";

export function ThreatDetectionPage() {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [rules, setRules] = useState<{ sigma_rules: any[]; behavioral_rules: any[] }>({
    sigma_rules: [],
    behavioral_rules: [],
  });
  const [investigatingId, setInvestigatingId] = useState<string | null>(null);
  const navigate = useNavigate();

  useEffect(() => {
    api.listAlerts().then(setAlerts).catch(() => null);
    api.listDetectionRules().then(setRules).catch(() => null);
  }, []);

  const handleInvestigateAlert = async (alert: AlertItem) => {
    setInvestigatingId(alert.id);
    try {
      const res = await api.startInvestigation({ alert_id: alert.id, use_hindsight: true });
      navigate(`/incidents/${res.investigation.incident_id}`);
    } finally {
      setInvestigatingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white">Threat Detection Engine</h1>
        <p className="text-xs text-slate-400">
          Sigma YAML rules and behavioral detectors separating confirmed evidence, suspicious indicators, and analytical hypotheses.
        </p>
      </div>

      <Card>
        <CardHeader title={`Generated Alerts (${alerts.length})`} subtitle="Mapped to MITRE ATT&CK with confidence scoring" />
        <div className="divide-y divide-slate-800/80">
          {alerts.map((al) => (
            <div key={al.id} className="space-y-2 px-5 py-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={al.severity} />
                  <ClassificationBadge classification={al.classification} />
                  <span className="font-mono text-[11px] text-slate-400">{al.detection_rule}</span>
                  <span className="text-[11px] text-cyan-300">Confidence: {Math.round(al.confidence * 100)}%</span>
                </div>
                <Button
                  onClick={() => handleInvestigateAlert(al)}
                  disabled={investigatingId === al.id}
                >
                  <Bot className="h-3.5 w-3.5" />
                  {investigatingId === al.id ? "Investigating..." : "Investigate with AI Agent"}
                </Button>
              </div>
              <div className="text-sm font-semibold text-white">{al.title}</div>
              <div className="flex flex-wrap gap-3 text-[11px] text-slate-400">
                <span>Src IP: <strong className="text-slate-200">{al.source_ip || "n/a"}</strong></span>
                <span>Dst IP: <strong className="text-slate-200">{al.destination_ip || "n/a"}</strong></span>
                <span>User: <strong className="text-slate-200">{al.username || "n/a"}</strong></span>
                <span>MITRE: {al.mitre_techniques?.map((t) => t.technique_id).join(", ") || "Pending"}</span>
              </div>
              {(al.evidence?.confirmed_facts?.length || 0) > 0 && (
                <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 text-[11px] text-slate-300">
                  <strong className="text-emerald-300">Evidence:</strong> {al.evidence.confirmed_facts?.join(" ")}
                </div>
              )}
            </div>
          ))}
          {alerts.length === 0 && (
            <div className="p-8 text-center text-xs text-slate-500">No alerts yet. Ingest sample logs in Events Explorer.</div>
          )}
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader title={`Loaded Sigma YAML Rules (${rules.sigma_rules.length})`} />
          <div className="divide-y divide-slate-800/80">
            {rules.sigma_rules.map((r) => (
              <div key={r.id} className="px-5 py-3 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-100">{r.title}</span>
                  <SeverityBadge severity={r.level} />
                </div>
                <p className="mt-1 text-[11px] text-slate-400">{r.description}</p>
              </div>
            ))}
          </div>
        </Card>

        <Card>
          <CardHeader title={`Behavioral Correlation Rules (${rules.behavioral_rules.length})`} />
          <div className="divide-y divide-slate-800/80">
            {rules.behavioral_rules.map((r) => (
              <div key={r.id} className="flex items-center justify-between px-5 py-3 text-xs">
                <div>
                  <div className="font-semibold text-slate-100">{r.title}</div>
                  <div className="mt-0.5 font-mono text-[11px] text-slate-400">{r.id} · MITRE {r.mitre.join(", ")}</div>
                </div>
                <SeverityBadge severity={r.level} />
              </div>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
