import React, { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import {
  AlertTriangle,
  Bot,
  BrainCircuit,
  CheckCircle2,
  Clock,
  Lock,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import { api } from "@/services/api";
import { Button, Card, CardHeader, ClassificationBadge, SeverityBadge } from "@/components/ui";

export function IncidentDetailPage() {
  const { incidentId } = useParams<{ incidentId: string }>();
  const [detail, setDetail] = useState<any>(null);
  const [similar, setSimilar] = useState<any[]>([]);
  const [rca, setRca] = useState<any>(null);
  const [runningInv, setRunningInv] = useState(false);
  const [notes, setNotes] = useState("");
  const [statusVal, setStatusVal] = useState("investigating");
  const [fbVerdict, setFbVerdict] = useState("confirmed_true_positive");
  const [fbRelevance, setFbRelevance] = useState(5);
  const [fbHelpfulness, setFbHelpfulness] = useState(5);
  const [fbComments, setFbComments] = useState("");
  const [message, setMessage] = useState<string | null>(null);

  const loadAll = async () => {
    if (!incidentId) return;
    const d = await api.getIncidentDetail(incidentId);
    setDetail(d);
    setNotes(d.incident.analyst_notes || "");
    setStatusVal(d.incident.status);
    const [simRes, rcaRes] = await Promise.all([
      api.getSimilarIncidents(incidentId).catch(() => ({ similar_incidents: [] })),
      api.getIncidentRca(incidentId).catch(() => null),
    ]);
    setSimilar(simRes.similar_incidents || []);
    setRca(rcaRes);
  };

  useEffect(() => {
    loadAll();
  }, [incidentId]);

  const handleInvestigate = async (useHindsight: boolean) => {
    if (!incidentId) return;
    setRunningInv(true);
    setMessage(null);
    try {
      await api.startInvestigation({
        incident_id: incidentId,
        use_hindsight: useHindsight,
        include_baseline_comparison: true,
      });
      await loadAll();
      setMessage(
        useHindsight
          ? "AI Investigation completed with Hindsight memory recall & retention."
          : "Baseline investigation completed without Hindsight memory."
      );
    } finally {
      setRunningInv(false);
    }
  };

  const handleUpdateIncident = async () => {
    if (!incidentId) return;
    await api.updateIncident(incidentId, { status: statusVal, analyst_notes: notes });
    await loadAll();
    setMessage("Incident metadata and analyst notes saved.");
  };

  const handleApproveRemediation = async (actionId: string, decision: "approved" | "rejected", outcomeStatus?: string) => {
    await api.approveRemediation(actionId, {
      decision,
      outcome_status: outcomeStatus || null,
      effectiveness_score: outcomeStatus === "successful" ? 5 : 2,
      notes: `Analyst ${decision} (${outcomeStatus || "review"})`,
    });
    await loadAll();
    setMessage(`Remediation ${decision}${outcomeStatus ? ` and outcome '${outcomeStatus}' retained in Hindsight` : ""}.`);
  };

  const handleSubmitFeedback = async (e: React.FormEvent) => {
    e.preventDefault();
    const latestInv = detail?.investigations?.[0];
    if (!latestInv || !fbComments.trim()) return;
    await api.submitFeedback(latestInv.id, {
      verdict: fbVerdict,
      recommendation_relevance: fbRelevance,
      memory_helpfulness: fbHelpfulness,
      comments: fbComments.trim(),
    });
    setFbComments("");
    await loadAll();
    setMessage("Analyst feedback saved and retained in Hindsight analyst_feedback_memory.");
  };

  if (!detail) {
    return <div className="py-12 text-center text-sm text-slate-400">Loading incident intelligence...</div>;
  }

  const inc = detail.incident;
  const latestInv = detail.investigations?.[0];
  const report = latestInv?.structured_report;
  const baseline = latestInv?.baseline_without_memory;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="font-mono text-sm font-bold text-cyan-300">{inc.incident_code}</span>
            <SeverityBadge severity={inc.severity} />
            <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] uppercase text-slate-300">{inc.status}</span>
            <span className="text-xs text-slate-400">Confidence: {Math.round(inc.confidence * 100)}%</span>
          </div>
          <h1 className="mt-1.5 text-xl font-bold text-white">{inc.title}</h1>
          <p className="mt-1 text-xs text-slate-400">
            Source IP: <strong className="text-slate-200">{inc.primary_source_ip || "n/a"}</strong> · User:{" "}
            <strong className="text-slate-200">{inc.affected_username || "n/a"}</strong> · Host:{" "}
            <strong className="text-slate-200">{inc.affected_host || "n/a"}</strong>
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" onClick={() => handleInvestigate(false)} disabled={runningInv}>
            Run Baseline (No Memory)
          </Button>
          <Button onClick={() => handleInvestigate(true)} disabled={runningInv}>
            <Bot className="h-3.5 w-3.5" />
            {runningInv ? "Investigating..." : "Investigate with Hindsight"}
          </Button>
        </div>
      </div>

      {message && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-4 py-2.5 text-xs text-cyan-200">
          {message}
        </div>
      )}

      {/* Structured AI Investigation Report + Before/After Memory Comparison */}
      {report && (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
          <Card className="xl:col-span-2">
            <CardHeader
              title="AI Investigation Agent Findings"
              subtitle={`Memory Mode: ${latestInv.memory_mode} · Recalled: ${latestInv.recalled_memories_count} items · LLM: ${latestInv.llm_mode}`}
            />
            <div className="space-y-4 p-5 text-xs">
              <div>
                <div className="text-[11px] font-semibold uppercase text-slate-400">Incident Summary</div>
                <p className="mt-1 text-slate-200">{report.incident_summary}</p>
              </div>
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                  <div className="text-[11px] font-semibold uppercase text-cyan-300">Attack Pattern</div>
                  <p className="mt-1 text-slate-200">{report.attack_pattern}</p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                  <div className="text-[11px] font-semibold uppercase text-amber-300">Root Cause Hypothesis</div>
                  <p className="mt-1 text-slate-200">{report.possible_root_cause}</p>
                </div>
              </div>

              {report.historical_comparison && (
                <div className="rounded-lg border border-cyan-500/20 bg-cyan-950/15 p-3">
                  <div className="text-[11px] font-semibold uppercase text-cyan-300">
                    Historical Pattern Comparison (Similarities vs Differences)
                  </div>
                  <div className="mt-2 grid grid-cols-1 gap-3 md:grid-cols-2">
                    <div>
                      <span className="font-semibold text-emerald-300">Shared Indicators:</span>
                      <ul className="mt-1 list-disc pl-4 text-slate-300">
                        {(report.historical_comparison.similarities || []).length === 0 ? (
                          <li>None yet</li>
                        ) : (
                          report.historical_comparison.similarities.map((s: string, i: number) => <li key={i}>{s}</li>)
                        )}
                      </ul>
                    </div>
                    <div>
                      <span className="font-semibold text-amber-300">Different Indicators:</span>
                      <ul className="mt-1 list-disc pl-4 text-slate-300">
                        {(report.historical_comparison.differences || []).length === 0 ? (
                          <li>None</li>
                        ) : (
                          report.historical_comparison.differences.map((d: string, i: number) => <li key={i}>{d}</li>)
                        )}
                      </ul>
                    </div>
                  </div>
                </div>
              )}

              <div>
                <div className="text-[11px] font-semibold uppercase text-slate-400">
                  Explainable Investigation Recommendations
                </div>
                <div className="mt-2 space-y-2">
                  {(report.investigation_recommendations || []).map((rec: any, idx: number) => (
                    <div
                      key={idx}
                      className="flex items-start justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/70 p-2.5"
                    >
                      <span className="text-slate-200">{rec.step}</span>
                      <span
                        className={`shrink-0 rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                          rec.basis === "historical_memory"
                            ? "bg-cyan-500/15 text-cyan-300"
                            : "bg-slate-800 text-slate-300"
                        }`}
                      >
                        {rec.basis === "historical_memory" ? "Hindsight Memory" : "Current Evidence"}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {(report.uncertainty_and_limitations || []).length > 0 && (
                <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3 text-[11px] text-slate-400">
                  <strong className="text-slate-300">Uncertainty & Limitations:</strong>{" "}
                  {report.uncertainty_and_limitations.join(" | ")}
                </div>
              )}
            </div>
          </Card>

          <Card>
            <CardHeader title="Without vs With Hindsight" subtitle="Transparent before/after comparison" />
            <div className="space-y-3 p-4 text-xs">
              <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
                <div className="font-semibold text-slate-400">Without Memory (Stateless)</div>
                <p className="mt-1 text-[11px] text-slate-400">
                  {baseline?.context_awareness || "No historical matches or prior remediation outcomes available."}
                </p>
                <div className="mt-2 text-[11px] text-slate-500">
                  Recalled memories: 0 · Correlated matches: 0
                </div>
              </div>
              <div className="rounded-lg border border-cyan-500/30 bg-cyan-950/20 p-3">
                <div className="flex items-center gap-1.5 font-semibold text-cyan-300">
                  <BrainCircuit className="h-3.5 w-3.5" /> With Hindsight Memory
                </div>
                <div className="mt-1.5 text-[11px] text-slate-200">
                  Recalled Memories: <strong>{latestInv.recalled_memories_count}</strong> · Similar Incidents:{" "}
                  <strong>{similar.length}</strong>
                </div>
                <div className="mt-2 space-y-1.5">
                  {(report.memory_references?.recalled_items || []).slice(0, 3).map((mem: any) => (
                    <div key={mem.id} className="rounded bg-black/30 p-2 text-[11px] text-slate-300">
                      <span className="font-mono text-cyan-400">[{mem.category}]</span> {mem.text.slice(0, 140)}...
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </Card>
        </div>
      )}

      {/* Remediation Recommendations (Read-Only Safe Mode) */}
      <Card>
        <CardHeader
          title="Intelligent Remediation Recommendations"
          subtitle="Read-only investigation mode active — explicit analyst approval required before any response action"
          action={
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] text-emerald-300">
              <Lock className="h-3 w-3" /> No Auto-Execution
            </span>
          }
        />
        <div className="divide-y divide-slate-800/80">
          {(detail.remediation_actions || []).map((rem: any) => (
            <div key={rem.id} className="space-y-2 px-5 py-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <Wrench className="h-4 w-4 text-cyan-400" />
                  <span className="font-semibold text-white">{rem.action_title}</span>
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] uppercase text-slate-300">
                    Risk: {rem.risk_level}
                  </span>
                  <span className="rounded bg-cyan-500/15 px-2 py-0.5 text-[10px] uppercase text-cyan-300">
                    {rem.approval_status}
                  </span>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="secondary"
                    onClick={() => handleApproveRemediation(rem.id, "approved", "successful")}
                  >
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" /> Approve & Mark Effective
                  </Button>
                  <Button
                    variant="danger"
                    onClick={() => handleApproveRemediation(rem.id, "approved", "failed")}
                  >
                    Mark Ineffective
                  </Button>
                </div>
              </div>
              <div className="text-slate-300">
                <strong>Reason:</strong> {rem.reason}
              </div>
              <div className="text-[11px] text-slate-400">
                <strong>Supporting Evidence:</strong> {rem.supporting_evidence}
              </div>
              <div className="text-[11px] text-cyan-300">
                <strong>Historical Basis:</strong> {rem.historical_basis || "No prior records"}
              </div>
            </div>
          ))}
          {(detail.remediation_actions || []).length === 0 && (
            <div className="p-6 text-center text-xs text-slate-500">
              Run "Investigate with Hindsight" above to generate context-aware remediation recommendations.
            </div>
          )}
        </div>
      </Card>

      {/* Timeline + Correlation + RCA */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader title="Attack Timeline Visualization" subtitle="Chronological sequence of events & alerts" />
          <div className="max-h-96 space-y-3 overflow-y-auto p-5">
            {(detail.timeline || []).map((t: any, idx: number) => (
              <div key={idx} className="relative border-l-2 border-cyan-500/40 pl-4 text-xs">
                <div className="flex items-center gap-2 text-[11px] text-slate-400">
                  <Clock className="h-3 w-3 text-cyan-400" />
                  <span className="font-mono">{new Date(t.timestamp).toLocaleString()}</span>
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-cyan-300">
                    {t.phase.replace(/_/g, " ")}
                  </span>
                </div>
                <div className="mt-1 text-slate-200">{t.summary}</div>
              </div>
            ))}
          </div>
        </Card>

        <Card>
          <CardHeader title="Similar Historical Incidents" subtitle="Deterministic multi-feature similarity" />
          <div className="max-h-96 space-y-3 overflow-y-auto p-5 text-xs">
            {similar.map((m) => (
              <div key={m.incident_id} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-bold text-cyan-300">{m.incident_code}</span>
                  <span className="rounded bg-cyan-500/15 px-2 py-0.5 font-semibold text-cyan-300">
                    Similarity: {Math.round(m.similarity_score * 100)}%
                  </span>
                </div>
                <div className="mt-1 font-medium text-white">{m.title}</div>
                <div className="mt-1 text-[11px] text-emerald-300">
                  Shared: {m.shared_indicators.join(", ") || "none"}
                </div>
                {m.different_indicators?.length > 0 && (
                  <div className="mt-0.5 text-[11px] text-amber-300">
                    Different: {m.different_indicators.slice(0, 4).join(", ")}
                  </div>
                )}
              </div>
            ))}
            {similar.length === 0 && (
              <div className="py-6 text-center text-slate-500">No correlated historical incidents found yet.</div>
            )}
          </div>
        </Card>
      </div>

      {/* Analyst Notes + Feedback Learning Loop */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card className="p-5">
          <h3 className="text-sm font-semibold text-white">Incident Management & Analyst Notes</h3>
          <div className="mt-3 space-y-3 text-xs">
            <select
              value={statusVal}
              onChange={(e) => setStatusVal(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
            >
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="contained">Contained</option>
              <option value="resolved">Resolved</option>
              <option value="closed">Closed</option>
              <option value="false_positive">False Positive</option>
            </select>
            <textarea
              rows={3}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Record analyst investigation notes..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-white"
            />
            <Button onClick={handleUpdateIncident}>Save Incident Update</Button>
          </div>
        </Card>

        <Card className="p-5">
          <h3 className="text-sm font-semibold text-white">Analyst Feedback (Learn in Hindsight)</h3>
          <form onSubmit={handleSubmitFeedback} className="mt-3 space-y-3 text-xs">
            <div className="grid grid-cols-3 gap-2">
              <select
                value={fbVerdict}
                onChange={(e) => setFbVerdict(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-2 text-white"
              >
                <option value="confirmed_true_positive">True Positive</option>
                <option value="partially_accurate">Partially Accurate</option>
                <option value="false_positive">False Positive</option>
                <option value="needs_revision">Needs Revision</option>
              </select>
              <input
                type="number"
                min={1}
                max={5}
                value={fbRelevance}
                onChange={(e) => setFbRelevance(Number(e.target.value))}
                title="Recommendation Relevance (1-5)"
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-2 text-white"
              />
              <input
                type="number"
                min={1}
                max={5}
                value={fbHelpfulness}
                onChange={(e) => setFbHelpfulness(Number(e.target.value))}
                title="Memory Helpfulness (1-5)"
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-2 text-white"
              />
            </div>
            <textarea
              rows={2}
              required
              value={fbComments}
              onChange={(e) => setFbComments(e.target.value)}
              placeholder="Provide analyst feedback on root cause and recommendations..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-white"
            />
            <Button type="submit" disabled={!latestInv}>
              <ShieldCheck className="h-3.5 w-3.5" /> Submit Feedback to Hindsight
            </Button>
          </form>
        </Card>
      </div>
    </div>
  );
}
