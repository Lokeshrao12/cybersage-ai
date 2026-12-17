import type {
  AlertItem,
  CorrelationMatch,
  HindsightHealth,
  Incident,
  InvestigationRecord,
  RemediationAction,
  SecurityEvent,
  User,
} from "@/types";

const TOKEN_KEY = "cybersage_token";
const USER_KEY = "cybersage_user";

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredSession(token: string, user: User): void {
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearStoredSession(): void {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

export function getStoredUser(): User | null {
  const raw = localStorage.getItem(USER_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as User;
  } catch {
    return null;
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers || {});
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (!(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(path, { ...init, headers });
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const errBody = await res.json();
      message = errBody.detail || JSON.stringify(errBody);
    } catch {
      message = (await res.text()) || message;
    }
    throw new Error(message);
  }
  return (await res.json()) as T;
}

export const api = {
  login: (email: string, password: string) =>
    request<{ access_token: string; user: User }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),

  register: (payload: {
    email: string;
    full_name: string;
    password: string;
    organization_name?: string;
    role?: string;
  }) =>
    request<{ access_token: string; user: User }>("/api/auth/register", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  me: () => request<User>("/api/auth/me"),

  getDashboardOverview: () => request<any>("/api/dashboard/overview"),

  listSamples: () => request<{ samples: Array<{ name: string; size_bytes: number; category: string }> }>("/api/events/samples"),

  ingestSample: (samplePath: string) =>
    request<any>(`/api/events/ingest-sample?sample_path=${encodeURIComponent(samplePath)}`, {
      method: "POST",
    }),

  uploadLogs: (file: File, formatHint = "auto") => {
    const form = new FormData();
    form.append("file", file);
    form.append("format_hint", formatHint);
    return request<any>("/api/events/upload", {
      method: "POST",
      body: form,
    });
  },

  listEvents: (params: Record<string, string> = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request<SecurityEvent[]>(`/api/events${qs ? `?${qs}` : ""}`);
  },

  listAlerts: (params: Record<string, string> = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request<AlertItem[]>(`/api/alerts${qs ? `?${qs}` : ""}`);
  },

  listDetectionRules: () => request<{ sigma_rules: any[]; behavioral_rules: any[] }>("/api/detection/rules"),

  listIncidents: (params: Record<string, string> = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request<Incident[]>(`/api/incidents${qs ? `?${qs}` : ""}`);
  },

  createIncident: (payload: Record<string, unknown>) =>
    request<Incident>("/api/incidents", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getIncidentDetail: (incidentId: string) => request<any>(`/api/incidents/${incidentId}`),

  updateIncident: (incidentId: string, payload: Record<string, unknown>) =>
    request<Incident>(`/api/incidents/${incidentId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  startInvestigation: (payload: {
    incident_id?: string;
    alert_id?: string;
    use_hindsight?: boolean;
    include_baseline_comparison?: boolean;
  }) =>
    request<{ investigation: InvestigationRecord; steps: any[] }>("/api/investigations/start", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listInvestigations: () => request<InvestigationRecord[]>("/api/investigations"),

  getInvestigation: (id: string) =>
    request<{ investigation: InvestigationRecord; steps: any[]; feedback: any[] }>(`/api/investigations/${id}`),

  submitFeedback: (investigationId: string, payload: Record<string, unknown>) =>
    request<any>(`/api/investigations/${investigationId}/feedback`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getSimilarIncidents: (incidentId: string) =>
    request<{ incident_id: string; incident_code: string; similar_incidents: CorrelationMatch[] }>(
      `/api/incidents/${incidentId}/similar`
    ),

  getIncidentRca: (incidentId: string) => request<any>(`/api/incidents/${incidentId}/rca`),

  listRemediations: () => request<RemediationAction[]>("/api/remediation"),

  getIncidentRecommendations: (incidentId: string) =>
    request<{ incident_id: string; read_only_mode: boolean; recommendations: RemediationAction[] }>(
      `/api/incidents/${incidentId}/recommendations`
    ),

  approveRemediation: (actionId: string, payload: Record<string, unknown>) =>
    request<any>(`/api/remediation/${actionId}/approve`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getMemoryHealth: () => request<HindsightHealth>("/api/memory/health"),

  initMemoryBanks: () => request<any>("/api/memory/init-banks", { method: "POST" }),

  getMemoryAnalytics: () => request<any>("/api/memory/analytics"),

  recallMemory: (payload: { query: string; categories?: string[]; budget?: string }) =>
    request<any>("/api/memory/recall", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  reflectMemory: (payload: { query: string; category?: string; budget?: string }) =>
    request<any>("/api/memory/reflect", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  retainMemory: (payload: { category: string; content: string; incident_id?: string; context?: string; tags?: string[] }) =>
    request<any>("/api/memory/retain", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  queryAssistant: (payload: { question: string; incident_id?: string; use_hindsight?: boolean }) =>
    request<any>("/api/assistant/query", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getThreatIntel: () => request<any>("/api/threat-intel"),

  runLearningDemo: () => request<{ stages: any[] }>("/api/demo/run-learning-scenario", { method: "POST" }),

  getSettingsStatus: () => request<any>("/api/settings/status"),

  listAuditLogs: () => request<any[]>("/api/audit-logs"),
};
