"""API request and response models with strict validation."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


# --- Auth & Users ---
class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    organization_name: str | None = Field(default=None, max_length=120)
    role: Literal["administrator", "soc_analyst", "security_engineer", "viewer"] = "soc_analyst"

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        v = v.strip().lower()
        if "@" not in v or "." not in v.split("@")[-1]:
            raise ValueError("Invalid email address format.")
        return v


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class UserResponse(BaseModel):
    id: str
    organization_id: str
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


# --- Events & Ingestion ---
class SecurityEventResponse(BaseModel):
    id: str
    source_format: str
    source_file: str | None
    timestamp: datetime
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None
    destination_port: int | None
    username: str | None
    hostname: str | None
    process_name: str | None
    event_id: str | None
    event_category: str
    action: str | None
    outcome: str | None
    severity: str
    description: str
    raw_payload: dict[str, Any]
    is_malformed: bool
    ingested_at: datetime


class IngestionResponse(BaseModel):
    batch_id: str
    source_file: str
    detected_format: str
    total_lines: int
    ingested_count: int
    duplicate_count: int
    malformed_count: int
    alerts_generated: int
    incidents_created: int
    errors: list[str]
    generated_alert_ids: list[str]
    created_incident_ids: list[str]


# --- Alerts ---
class AlertResponse(BaseModel):
    id: str
    incident_id: str | None
    timestamp: datetime
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    event_category: str
    severity: str
    status: str
    title: str
    detection_rule: str
    rule_source: str
    classification: str
    evidence: dict[str, Any]
    confidence: float
    mitre_techniques: list[dict[str, Any]]
    created_at: datetime


# --- Incidents ---
class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    summary: str | None = Field(default=None, max_length=4000)
    severity: Literal["critical", "high", "medium", "low"] = "medium"
    category: str = Field(default="unauthorized_access", max_length=64)
    primary_source_ip: str | None = Field(default=None, max_length=64)
    primary_destination_ip: str | None = Field(default=None, max_length=64)
    affected_username: str | None = Field(default=None, max_length=128)
    affected_host: str | None = Field(default=None, max_length=128)
    alert_ids: list[str] = Field(default_factory=list)


class IncidentUpdateRequest(BaseModel):
    status: Literal["open", "investigating", "contained", "resolved", "closed", "false_positive"] | None = None
    severity: Literal["critical", "high", "medium", "low"] | None = None
    assigned_to_id: str | None = None
    analyst_notes: str | None = Field(default=None, max_length=8000)
    root_cause: str | None = Field(default=None, max_length=4000)


class IncidentResponse(BaseModel):
    id: str
    incident_code: str
    title: str
    summary: str | None
    severity: str
    status: str
    category: str
    primary_source_ip: str | None
    primary_destination_ip: str | None
    affected_username: str | None
    affected_host: str | None
    assigned_to_id: str | None
    analyst_notes: str | None
    root_cause: str | None
    confidence: float
    detected_at: datetime
    created_at: datetime
    updated_at: datetime
    closed_at: datetime | None
    alert_count: int = 0
    event_count: int = 0


# --- Investigation ---
class StartInvestigationRequest(BaseModel):
    incident_id: str | None = None
    alert_id: str | None = None
    use_hindsight: bool = True
    include_baseline_comparison: bool = True


class FeedbackRequest(BaseModel):
    verdict: Literal["confirmed_true_positive", "partially_accurate", "false_positive", "needs_revision"]
    recommendation_relevance: int = Field(..., ge=1, le=5)
    memory_helpfulness: int = Field(..., ge=1, le=5)
    corrected_root_cause: str | None = Field(default=None, max_length=4000)
    comments: str = Field(..., min_length=3, max_length=4000)
    remediation_outcome_status: Literal["successful", "partially_successful", "failed", "not_applied"] | None = None
    remediation_action_id: str | None = None


# --- Memory (Hindsight) ---
class MemoryRetainRequest(BaseModel):
    category: Literal[
        "incident_memory",
        "threat_pattern_memory",
        "investigation_memory",
        "remediation_memory",
        "analyst_feedback_memory",
        "organizational_knowledge",
    ]
    content: str = Field(..., min_length=10, max_length=20000)
    incident_id: str | None = None
    context: str | None = Field(default=None, max_length=500)
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, str] = Field(default_factory=dict)


class MemoryRecallRequest(BaseModel):
    query: str = Field(..., min_length=2, max_length=2000)
    categories: list[str] = Field(default_factory=list)
    budget: Literal["low", "mid", "high"] = "mid"
    max_tokens: int = Field(default=4096, ge=256, le=16384)
    tags: list[str] = Field(default_factory=list)


class MemoryReflectRequest(BaseModel):
    query: str = Field(..., min_length=2, max_length=2000)
    category: Literal[
        "incident_memory",
        "threat_pattern_memory",
        "investigation_memory",
        "remediation_memory",
        "analyst_feedback_memory",
        "organizational_knowledge",
    ] = "incident_memory"
    budget: Literal["low", "mid", "high"] = "low"
    context: str | None = Field(default=None, max_length=2000)


# --- Correlation & Remediation ---
class CorrelationAnalyzeRequest(BaseModel):
    incident_id: str
    min_score: float = Field(default=0.15, ge=0.0, le=1.0)
    limit: int = Field(default=10, ge=1, le=50)


class RemediationApprovalRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    notes: str | None = Field(default=None, max_length=2000)
    outcome_status: Literal["successful", "partially_successful", "failed"] | None = None
    effectiveness_score: int = Field(default=4, ge=1, le=5)


# --- AI SOC Assistant ---
class AssistantQueryRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=4000)
    incident_id: str | None = None
    use_hindsight: bool = True
