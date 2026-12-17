import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, Plus } from "lucide-react";
import { api } from "@/services/api";
import type { Incident } from "@/types";
import { Button, Card, CardHeader, SeverityBadge } from "@/components/ui";

export function IncidentsPage() {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [showCreate, setShowCreate] = useState(false);
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState("high");
  const [category, setCategory] = useState("brute_force");
  const [srcIp, setSrcIp] = useState("");
  const [username, setUsername] = useState("");

  const load = () => {
    api.listIncidents().then(setIncidents).catch(() => null);
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return;
    await api.createIncident({
      title: title.trim(),
      severity,
      category,
      primary_source_ip: srcIp.trim() || null,
      affected_username: username.trim() || null,
    });
    setTitle("");
    setSrcIp("");
    setUsername("");
    setShowCreate(false);
    load();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white">Security Incidents</h1>
          <p className="text-xs text-slate-400">Manage incident lifecycle, investigations, notes, and Hindsight memory links.</p>
        </div>
        <Button onClick={() => setShowCreate((v) => !v)}>
          <Plus className="h-3.5 w-3.5" /> New Incident
        </Button>
      </div>

      {showCreate && (
        <Card className="p-5">
          <form onSubmit={handleCreate} className="grid grid-cols-1 gap-3 md:grid-cols-5">
            <input
              type="text"
              required
              placeholder="Incident title..."
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white md:col-span-2"
            />
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <input
              type="text"
              placeholder="Source IP (optional)"
              value={srcIp}
              onChange={(e) => setSrcIp(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
            <div className="flex gap-2">
              <input
                type="text"
                placeholder="Username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
              <Button type="submit">Create</Button>
            </div>
          </form>
        </Card>
      )}

      <Card>
        <CardHeader title={`All Incidents (${incidents.length})`} />
        <div className="divide-y divide-slate-800/80">
          {incidents.map((inc) => (
            <Link
              key={inc.id}
              to={`/incidents/${inc.id}`}
              className="flex items-center justify-between gap-4 px-5 py-4 hover:bg-slate-800/40"
            >
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs font-bold text-cyan-300">{inc.incident_code}</span>
                  <SeverityBadge severity={inc.severity} />
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] uppercase text-slate-300">{inc.status}</span>
                  <span className="text-[11px] text-slate-400">{inc.category}</span>
                </div>
                <div className="mt-1 text-sm font-semibold text-white">{inc.title}</div>
                <div className="mt-0.5 text-[11px] text-slate-400">
                  Source IP: {inc.primary_source_ip || "n/a"} · User: {inc.affected_username || "n/a"} · Alerts:{" "}
                  {inc.alert_count} · Events: {inc.event_count}
                </div>
              </div>
              <ArrowRight className="h-4 w-4 shrink-0 text-slate-500" />
            </Link>
          ))}
          {incidents.length === 0 && (
            <div className="p-8 text-center text-xs text-slate-500">No incidents recorded yet.</div>
          )}
        </div>
      </Card>
    </div>
  );
}
