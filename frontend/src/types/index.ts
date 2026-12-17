export type UserRole = "administrator" | "soc_analyst" | "security_engineer" | "viewer";

export interface User {
  id: string;
  organization_id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
}

export interface HindsightHealth {
  mode: "hindsight" | "test_mock";
  connected: boolean;
  is_real_hindsight: boolean;
  base_url: string;
  status: string;
  message: string;
  stored_items?: number;
}

export interface SecurityEvent {
  id: string;
  source_format: string;
  source_file: string | null;
  timestamp: string;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  username: string | null;
  hostname: string | null;
  process_name: string | null;
  event_id: string | null;
  event_category: string;
  action: string | null;
  outcome: string | null;
  severity: string;
  description: string;
  raw_payload: Record<string, unknown>;
  is_malformed: boolean;
  ingested_at: string;
}

export interface AlertItem {
  id: string;
  incident_id: string | null;
  timestamp: string;
  source_ip: string | null;
  destination_ip: string | null;
  username: string | null;
  event_category: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  status: string;
  title: string;
  detection_rule: string;
  rule_source: string;
  classification: "confirmed_evidence" | "suspicious_indicator" | "hypothesis";
  evidence: {
    confirmed_facts?: string[];
    suspicious_indicators?: string[];
    hypotheses?: string[];
    event_count?: number;
    event_ids?: string[];
  };
  confidence: number;
  mitre_techniques: Array<{ technique_id: string; technique_name: string; tactic: string }>;
  created_at: string;
}

export interface Incident {
  id: string;
  incident_code: string;
  title: string;
  summary: string | null;
  severity: "critical" | "high" | "medium" | "low";
  status: string;
  category: string;
  primary_source_ip: string | null;
  primary_destination_ip: string | null;
  affected_username: string | null;
  affected_host: string | null;
  assigned_to_id: string | null;
  analyst_notes: string | null;
  root_cause: string | null;
  confidence: number;
  detected_at: string;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
  alert_count: number;
  event_count: number;
}

export interface RemediationAction {
  id: string;
  incident_id: string;
  incident_code?: string;
  action_title: string;
  action_type: string;
  reason: string;
  supporting_evidence: string;
  historical_basis: string | null;
  expected_outcome: string;
  risk_level: string;
  requires_approval: boolean;
  execution_mode: string;
  approval_status: string;
  approved_at: string | null;
}

export interface CorrelationMatch {
  incident_id: string;
  incident_code: string;
  title: string;
  severity: string;
  status: string;
  category: string;
  detected_at: string | null;
  similarity_score: number;
  scoring_methodology: string;
  score_breakdown: Record<string, number>;
  shared_indicators: string[];
  different_indicators: string[];
  historical_root_cause: string | null;
  successful_remediations: Array<{ action_title: string; notes: string }>;
  failed_remediations: Array<{ action_title: string; notes: string }>;
}

export interface InvestigationRecord {
  id: string;
  incident_id: string;
  incident_code?: string;
  incident_title?: string;
  status: string;
  used_hindsight_memory: boolean;
  memory_mode: string;
  llm_mode: string;
  llm_model?: string;
  recalled_memories_count: number;
  duration_ms: number;
  started_at: string;
  completed_at?: string;
  structured_report?: Record<string, any>;
  baseline_without_memory?: Record<string, any> | null;
}
