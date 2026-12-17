import React, { useEffect, useState } from "react";
import { FileUp, Filter, Play, RefreshCw, Terminal } from "lucide-react";
import { api } from "@/services/api";
import type { SecurityEvent } from "@/types";
import { Button, Card, CardHeader, SeverityBadge } from "@/components/ui";

export function EventsExplorerPage() {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [samples, setSamples] = useState<Array<{ name: string; size_bytes: number; category: string }>>([]);
  const [selectedSample, setSelectedSample] = useState("");
  const [formatHint, setFormatHint] = useState("auto");
  const [filterQuery, setFilterQuery] = useState("");
  const [filterSeverity, setFilterSeverity] = useState("");
  const [filterFormat, setFilterFormat] = useState("");
  const [ingestionStatus, setIngestionStatus] = useState<any>(null);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadEvents = () => {
    const params: Record<string, string> = {};
    if (filterQuery) params.q = filterQuery;
    if (filterSeverity) params.severity = filterSeverity;
    if (filterFormat) params.source_format = filterFormat;
    api.listEvents(params).then(setEvents).catch((e) => setError(e.message));
  };

  useEffect(() => {
    loadEvents();
    api.listSamples().then((r) => {
      setSamples(r.samples || []);
      if (r.samples?.length) setSelectedSample(r.samples[0].name);
    });
  }, []);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setError(null);
    try {
      const res = await api.uploadLogs(file, formatHint);
      setIngestionStatus(res);
      loadEvents();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setUploading(false);
      e.target.value = "";
    }
  };

  const handleIngestSample = async () => {
    if (!selectedSample) return;
    setUploading(true);
    setError(null);
    try {
      const res = await api.ingestSample(selectedSample);
      setIngestionStatus(res);
      loadEvents();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white">Security Event Explorer & Log Ingestion</h1>
        <p className="text-xs text-slate-400">
          Upload Windows, Linux auth, Firewall, Nginx/Apache, CSV, JSON, or Syslog files for normalization and threat detection.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card className="p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <FileUp className="h-4 w-4 text-cyan-400" />
            Upload Security Log File
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <select
              value={formatHint}
              onChange={(e) => setFormatHint(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
            >
              <option value="auto">Auto-detect format</option>
              <option value="windows">Windows Event Log</option>
              <option value="linux_auth">Linux Auth Log</option>
              <option value="firewall">Firewall Log</option>
              <option value="webserver">Apache / Nginx Log</option>
              <option value="csv">CSV Security Log</option>
              <option value="json">JSON / NDJSON</option>
              <option value="syslog">Syslog</option>
            </select>
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400">
              <FileUp className="h-3.5 w-3.5" />
              {uploading ? "Ingesting..." : "Choose File & Ingest"}
              <input
                type="file"
                accept=".log,.txt,.json,.jsonl,.ndjson,.csv,.syslog"
                onChange={handleFileUpload}
                className="hidden"
                disabled={uploading}
              />
            </label>
          </div>
        </Card>

        <Card className="p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Terminal className="h-4 w-4 text-cyan-400" />
            Ingest Built-In Synthetic Dataset
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <select
              value={selectedSample}
              onChange={(e) => setSelectedSample(e.target.value)}
              className="min-w-[220px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
            >
              {samples.map((s) => (
                <option key={s.name} value={s.name}>
                  {s.name} ({s.size_bytes} bytes)
                </option>
              ))}
            </select>
            <Button onClick={handleIngestSample} disabled={uploading || !selectedSample}>
              <Play className="h-3.5 w-3.5" /> Ingest Sample
            </Button>
          </div>
        </Card>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-300">{error}</div>
      )}

      {ingestionStatus && (
        <Card className="border-cyan-500/30 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="font-semibold text-cyan-300">
              Ingestion Complete: {ingestionStatus.source_file} ({ingestionStatus.detected_format})
            </div>
            <div className="flex flex-wrap gap-3 text-slate-300">
              <span>Ingested: <strong>{ingestionStatus.ingested_count}</strong></span>
              <span>Duplicates skipped: <strong>{ingestionStatus.duplicate_count}</strong></span>
              <span>Malformed: <strong>{ingestionStatus.malformed_count}</strong></span>
              <span className="text-orange-300">Alerts generated: <strong>{ingestionStatus.alerts_generated}</strong></span>
              <span className="text-cyan-300">Incidents created: <strong>{ingestionStatus.incidents_created}</strong></span>
            </div>
          </div>
          {ingestionStatus.errors?.length > 0 && (
            <div className="mt-2 rounded bg-slate-950 p-2 text-[11px] text-amber-300">
              Diagnostics: {ingestionStatus.errors.join(" | ")}
            </div>
          )}
        </Card>
      )}

      <Card>
        <CardHeader
          title={`Normalized Security Events (${events.length})`}
          subtitle="Unified schema stored in PostgreSQL/SQLite"
          action={
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                placeholder="Search description..."
                value={filterQuery}
                onChange={(e) => setFilterQuery(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
              />
              <select
                value={filterFormat}
                onChange={(e) => setFilterFormat(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">All formats</option>
                <option value="windows">Windows</option>
                <option value="linux_auth">Linux Auth</option>
                <option value="firewall">Firewall</option>
                <option value="webserver">Webserver</option>
              </select>
              <select
                value={filterSeverity}
                onChange={(e) => setFilterSeverity(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              <Button variant="secondary" onClick={loadEvents}>
                <Filter className="h-3.5 w-3.5" /> Apply
              </Button>
              <Button variant="ghost" onClick={loadEvents}>
                <RefreshCw className="h-3.5 w-3.5" />
              </Button>
            </div>
          }
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-900/70 text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Format</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Category</th>
                <th className="px-4 py-3">Source IP</th>
                <th className="px-4 py-3">User</th>
                <th className="px-4 py-3">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {events.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-800/30">
                  <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-slate-400">
                    {new Date(ev.timestamp).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-cyan-300">{ev.source_format}</td>
                  <td className="px-4 py-2.5">
                    <SeverityBadge severity={ev.severity} />
                  </td>
                  <td className="px-4 py-2.5 text-slate-300">{ev.event_category}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">{ev.source_ip || "—"}</td>
                  <td className="px-4 py-2.5 text-slate-300">{ev.username || "—"}</td>
                  <td className="max-w-md truncate px-4 py-2.5 text-slate-200" title={ev.description}>
                    {ev.description}
                  </td>
                </tr>
              ))}
              {events.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                    No events match current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
