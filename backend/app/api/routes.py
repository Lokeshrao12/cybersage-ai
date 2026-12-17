"""Complete REST API router for CyberSage AI."""

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.agents.investigation_agent import InvestigationAgent
from app.agents.llm_service import LLMService
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import (
    UserRole,
    create_access_token,
    extract_client_ip,
    get_current_user,
    hash_password,
    limiter,
    require_roles,
    verify_password,
    write_audit_log,
)
from app.correlation.correlation_engine import correlate_incident
from app.detection.sigma_engine import load_sigma_rules
from app.detection.threat_detector import BUILTIN_MALICIOUS_IPS, analyze_events_for_threats
from app.investigation.rca_engine import analyze_root_cause, build_incident_timeline
from app.memory.hindsight_service import HindsightMemoryService
from app.models.entities import (
    Alert,
    AnalystFeedback,
    AttackTechnique,
    AuditLog,
    Incident,
    IncidentEvent,
    IndicatorOfCompromise,
    Investigation,
    InvestigationStep,
    MemoryReference,
    Organization,
    RemediationAction,
    RemediationOutcome,
    SecurityEvent,
    User,
)
from app.schemas.api import (
    AlertResponse,
    AssistantQueryRequest,
    CorrelationAnalyzeRequest,
    FeedbackRequest,
    IncidentCreateRequest,
    IncidentResponse,
    IncidentUpdateRequest,
    IngestionResponse,
    LoginRequest,
    MemoryRecallRequest,
    MemoryReflectRequest,
    MemoryRetainRequest,
    RegisterRequest,
    RemediationApprovalRequest,
    SecurityEventResponse,
    StartInvestigationRequest,
    TokenResponse,
    UserResponse,
)
from app.services.log_ingestion import ALLOWED_EXTENSIONS, ingest_events_to_db
from app.services.ws_manager import ws_manager

router = APIRouter(prefix="/api")


def _to_user_response(user: User) -> UserResponse:
    return UserResponse(
        id=user.id,
        organization_id=user.organization_id,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        created_at=user.created_at,
    )


def _to_incident_response(db: Session, inc: Incident) -> IncidentResponse:
    alert_count = db.query(Alert).filter(Alert.incident_id == inc.id).count()
    event_count = db.query(IncidentEvent).filter(IncidentEvent.incident_id == inc.id).count()
    return IncidentResponse(
        id=inc.id,
        incident_code=inc.incident_code,
        title=inc.title,
        summary=inc.summary,
        severity=inc.severity,
        status=inc.status,
        category=inc.category,
        primary_source_ip=inc.primary_source_ip,
        primary_destination_ip=inc.primary_destination_ip,
        affected_username=inc.affected_username,
        affected_host=inc.affected_host,
        assigned_to_id=inc.assigned_to_id,
        analyst_notes=inc.analyst_notes,
        root_cause=inc.root_cause,
        confidence=inc.confidence,
        detected_at=inc.detected_at,
        created_at=inc.created_at,
        updated_at=inc.updated_at,
        closed_at=inc.closed_at,
        alert_count=alert_count,
        event_count=event_count,
    )


def _get_org(db: Session, user: User) -> Organization:
    org = db.query(Organization).filter(Organization.id == user.organization_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found.")
    return org


# ==============================================================================
# 1. Authentication & Users
# ==============================================================================
@router.post("/auth/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED, tags=["Authentication"])
@limiter.limit("20/minute")
def register(
    request: Request,
    payload: RegisterRequest,
    db: Session = Depends(get_db),
):
    existing = db.query(User).filter(User.email == payload.email).first()
    if existing:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    org_name = (payload.organization_name or "Default SOC Workspace").strip()
    org = db.query(Organization).filter(Organization.name == org_name).first()
    if not org:
        slug = "".join(c if c.isalnum() else "-" for c in org_name.lower()).strip("-") or "default-soc"
        org = Organization(name=org_name, slug=slug, hindsight_bank_prefix=f"cybersage-{slug[:24]}")
        db.add(org)
        db.flush()

    # Prevent unauthenticated privilege escalation to administrator if org already has users
    org_user_count = db.query(User).filter(User.organization_id == org.id).count()
    assigned_role = payload.role if org_user_count == 0 else (payload.role if payload.role != "administrator" else "soc_analyst")

    user = User(
        organization_id=org.id,
        email=payload.email,
        full_name=payload.full_name.strip(),
        hashed_password=hash_password(payload.password),
        role=assigned_role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_access_token(subject=user.id, role=user.role, organization_id=org.id)
    write_audit_log(
        db,
        action="user_registered",
        resource_type="user",
        resource_id=user.id,
        user_id=user.id,
        organization_id=org.id,
        ip_address=extract_client_ip(request),
        details={"email": user.email, "role": user.role},
    )
    return TokenResponse(access_token=token, user=_to_user_response(user))


@router.post("/auth/login", response_model=TokenResponse, tags=["Authentication"])
@limiter.limit("20/minute")
def login(
    request: Request,
    payload: LoginRequest,
    db: Session = Depends(get_db),
):
    email = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        write_audit_log(
            db,
            action="login_failed",
            resource_type="user",
            ip_address=extract_client_ip(request),
            status_code=401,
            details={"email": email},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled.")

    user.last_login_at = datetime.now(UTC)
    db.commit()
    db.refresh(user)

    token = create_access_token(subject=user.id, role=user.role, organization_id=user.organization_id)
    write_audit_log(
        db,
        action="user_login",
        resource_type="user",
        resource_id=user.id,
        user_id=user.id,
        organization_id=user.organization_id,
        ip_address=extract_client_ip(request),
    )
    return TokenResponse(access_token=token, user=_to_user_response(user))


@router.get("/auth/me", response_model=UserResponse, tags=["Authentication"])
def get_me(current_user: Annotated[User, Depends(get_current_user)]):
    return _to_user_response(current_user)


# ==============================================================================
# 2. Security Log Ingestion & Events
# ==============================================================================
@router.post("/events/upload", response_model=IngestionResponse, tags=["Security Events"])
async def upload_security_logs(
    request: Request,
    file: UploadFile = File(...),
    format_hint: str = Form(default="auto"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SOC_ANALYST, UserRole.SECURITY_ENGINEER)),
):
    settings = get_settings()
    filename = Path(file.filename or "upload.log").name
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file extension '{ext}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Uploaded file exceeds maximum allowed size ({settings.MAX_UPLOAD_SIZE_MB} MB).",
        )

    try:
        batch_id, detected_fmt, persisted, dup_count, mal_count, errors, total_lines = ingest_events_to_db(
            db,
            organization_id=current_user.organization_id,
            filename=filename,
            raw_bytes=raw_bytes,
            format_hint=format_hint,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    alerts, created_incidents = analyze_events_for_threats(
        db, organization_id=current_user.organization_id, events=persisted
    )

    write_audit_log(
        db,
        action="logs_uploaded",
        resource_type="ingestion_batch",
        resource_id=batch_id,
        user_id=current_user.id,
        organization_id=current_user.organization_id,
        ip_address=extract_client_ip(request),
        details={
            "filename": filename,
            "format": detected_fmt,
            "ingested": len(persisted),
            "duplicates": dup_count,
            "malformed": mal_count,
            "alerts_generated": len(alerts),
        },
    )

    await ws_manager.broadcast(
        "logs_ingested",
        {
            "batch_id": batch_id,
            "filename": filename,
            "ingested_count": len(persisted),
            "alerts_generated": len(alerts),
            "incidents_created": len(created_incidents),
        },
    )

    return IngestionResponse(
        batch_id=batch_id,
        source_file=filename,
        detected_format=detected_fmt,
        total_lines=total_lines,
        ingested_count=len(persisted),
        duplicate_count=dup_count,
        malformed_count=mal_count,
        alerts_generated=len(alerts),
        incidents_created=len(created_incidents),
        errors=errors[:25],
        generated_alert_ids=[a.id for a in alerts],
        created_incident_ids=[i.id for i in created_incidents],
    )


@router.get("/events/samples", tags=["Security Events"])
def list_sample_datasets(current_user: User = Depends(get_current_user)):
    settings = get_settings()
    base = Path(settings.SAMPLE_DATA_DIR)
    samples: list[dict[str, Any]] = []
    if base.exists():
        for p in sorted(base.rglob("*")):
            if p.is_file() and p.suffix.lower() in ALLOWED_EXTENSIONS:
                rel = p.relative_to(base).as_posix()
                samples.append({"name": rel, "size_bytes": p.stat().st_size, "category": p.parent.name})
    return {"samples": samples}


@router.post("/events/ingest-sample", response_model=IngestionResponse, tags=["Security Events"])
async def ingest_sample_dataset(
    request: Request,
    sample_path: str = Query(..., min_length=3, max_length=255),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SOC_ANALYST, UserRole.SECURITY_ENGINEER)),
):
    settings = get_settings()
    base = Path(settings.SAMPLE_DATA_DIR).resolve()
    target = (base / sample_path).resolve()
    if not str(target).startswith(str(base)) or not target.is_file():
        raise HTTPException(status_code=404, detail="Sample dataset not found.")

    raw_bytes = target.read_bytes()
    batch_id, detected_fmt, persisted, dup_count, mal_count, errors, total_lines = ingest_events_to_db(
        db,
        organization_id=current_user.organization_id,
        filename=target.name,
        raw_bytes=raw_bytes,
    )
    alerts, created_incidents = analyze_events_for_threats(
        db, organization_id=current_user.organization_id, events=persisted
    )
    write_audit_log(
        db,
        action="sample_ingested",
        resource_type="ingestion_batch",
        resource_id=batch_id,
        user_id=current_user.id,
        organization_id=current_user.organization_id,
        ip_address=extract_client_ip(request),
        details={"sample": sample_path, "ingested": len(persisted), "alerts": len(alerts)},
    )
    await ws_manager.broadcast(
        "logs_ingested",
        {
            "batch_id": batch_id,
            "filename": target.name,
            "ingested_count": len(persisted),
            "alerts_generated": len(alerts),
        },
    )
    return IngestionResponse(
        batch_id=batch_id,
        source_file=target.name,
        detected_format=detected_fmt,
        total_lines=total_lines,
        ingested_count=len(persisted),
        duplicate_count=dup_count,
        malformed_count=mal_count,
        alerts_generated=len(alerts),
        incidents_created=len(created_incidents),
        errors=errors[:25],
        generated_alert_ids=[a.id for a in alerts],
        created_incident_ids=[i.id for i in created_incidents],
    )


@router.get("/events", response_model=list[SecurityEventResponse], tags=["Security Events"])
def list_events(
    source_format: str | None = None,
    event_category: str | None = None,
    severity: str | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    q: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(SecurityEvent).filter(SecurityEvent.organization_id == current_user.organization_id)
    if source_format:
        query = query.filter(SecurityEvent.source_format == source_format)
    if event_category:
        query = query.filter(SecurityEvent.event_category == event_category)
    if severity:
        query = query.filter(SecurityEvent.severity == severity)
    if source_ip:
        query = query.filter(SecurityEvent.source_ip == source_ip)
    if username:
        query = query.filter(SecurityEvent.username == username)
    if q:
        like = f"%{q}%"
        query = query.filter(SecurityEvent.description.ilike(like))
    return query.order_by(SecurityEvent.timestamp.desc()).offset(offset).limit(limit).all()


@router.get("/events/{event_id}", response_model=SecurityEventResponse, tags=["Security Events"])
def get_event(
    event_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ev = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.id == event_id, SecurityEvent.organization_id == current_user.organization_id)
        .first()
    )
    if not ev:
        raise HTTPException(status_code=404, detail="Security event not found.")
    return ev


# ==============================================================================
# 3. Alerts & Threat Detection Rules
# ==============================================================================
@router.get("/alerts", response_model=list[AlertResponse], tags=["Threat Detection"])
def list_alerts(
    severity: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    classification: str | None = None,
    limit: int = Query(default=100, ge=1, le=300),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Alert).filter(Alert.organization_id == current_user.organization_id)
    if severity:
        query = query.filter(Alert.severity == severity)
    if status_filter:
        query = query.filter(Alert.status == status_filter)
    if classification:
        query = query.filter(Alert.classification == classification)
    return query.order_by(Alert.timestamp.desc()).limit(limit).all()


@router.get("/alerts/{alert_id}", response_model=AlertResponse, tags=["Threat Detection"])
def get_alert(
    alert_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    alert = (
        db.query(Alert)
        .filter(Alert.id == alert_id, Alert.organization_id == current_user.organization_id)
        .first()
    )
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return alert


@router.get("/detection/rules", tags=["Threat Detection"])
def list_detection_rules(current_user: User = Depends(get_current_user)):
    settings = get_settings()
    sigma_rules = load_sigma_rules(settings.SIGMA_RULES_DIR)
    behavioral_rules = [
        {"id": "behavioral_repeated_failed_logins", "title": "Potential Brute-Force Authentication Attack", "level": "high", "rule_source": "behavioral", "mitre": ["T1110"]},
        {"id": "behavioral_bruteforce_then_success", "title": "Brute-Force Followed by Successful Login", "level": "critical", "rule_source": "behavioral", "mitre": ["T1110.001", "T1078"]},
        {"id": "ioc_known_malicious_ip", "title": "Known Malicious IP Indicator Match", "level": "high", "rule_source": "threat_intel", "mitre": ["T1078"]},
        {"id": "behavioral_lateral_movement_remote_services", "title": "Potential Lateral Movement Across Remote Services", "level": "high", "rule_source": "behavioral", "mitre": ["T1021"]},
        {"id": "behavioral_suspicious_web_requests", "title": "Suspicious Web Probes (SQLi/XSS/Traversal/Scanner)", "level": "high", "rule_source": "behavioral", "mitre": ["T1190"]},
        {"id": "behavioral_suspicious_process_cmdline", "title": "Suspicious Process or Encoded Command Execution", "level": "high", "rule_source": "behavioral", "mitre": ["T1059"]},
    ]
    return {
        "sigma_rules": [
            {
                "id": r.id,
                "title": r.title,
                "description": r.description,
                "level": r.level,
                "status": r.status,
                "classification": r.classification,
                "confidence": r.confidence,
                "mitre_techniques": r.mitre_techniques,
            }
            for r in sigma_rules
        ],
        "behavioral_rules": behavioral_rules,
    }


# ==============================================================================
# 4. Incidents
# ==============================================================================
@router.post("/incidents", response_model=IncidentResponse, status_code=201, tags=["Incidents"])
def create_incident(
    request: Request,
    payload: IncidentCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SOC_ANALYST, UserRole.SECURITY_ENGINEER)),
):
    count = db.query(Incident).filter(Incident.organization_id == current_user.organization_id).count()
    inc = Incident(
        organization_id=current_user.organization_id,
        incident_code=f"INC-2026-{count + 1:04d}",
        title=payload.title,
        summary=payload.summary,
        severity=payload.severity,
        status="open",
        category=payload.category,
        primary_source_ip=payload.primary_source_ip,
        primary_destination_ip=payload.primary_destination_ip,
        affected_username=payload.affected_username,
        affected_host=payload.affected_host,
    )
    db.add(inc)
    db.flush()

    if payload.alert_ids:
        alerts = (
            db.query(Alert)
            .filter(Alert.id.in_(payload.alert_ids), Alert.organization_id == current_user.organization_id)
            .all()
        )
        for al in alerts:
            al.incident_id = inc.id

    db.commit()
    db.refresh(inc)
    write_audit_log(
        db,
        action="incident_created",
        resource_type="incident",
        resource_id=inc.id,
        user_id=current_user.id,
        organization_id=current_user.organization_id,
        ip_address=extract_client_ip(request),
    )
    return _to_incident_response(db, inc)


@router.get("/incidents", response_model=list[IncidentResponse], tags=["Incidents"])
def list_incidents(
    severity: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Incident).filter(Incident.organization_id == current_user.organization_id)
    if severity:
        query = query.filter(Incident.severity == severity)
    if status_filter:
        query = query.filter(Incident.status == status_filter)
    rows = query.order_by(Incident.created_at.desc()).all()
    return [_to_incident_response(db, inc) for inc in rows]


@router.get("/incidents/{incident_id}", tags=["Incidents"])
def get_incident_detail(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    inc = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.organization_id == current_user.organization_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")

    alerts = db.query(Alert).filter(Alert.incident_id == inc.id).order_by(Alert.timestamp.asc()).all()
    events = (
        db.query(SecurityEvent)
        .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
        .filter(IncidentEvent.incident_id == inc.id)
        .order_by(SecurityEvent.timestamp.asc())
        .all()
    )
    iocs = db.query(IndicatorOfCompromise).filter(IndicatorOfCompromise.incident_id == inc.id).all()
    techniques = db.query(AttackTechnique).filter(AttackTechnique.incident_id == inc.id).all()
    investigations = (
        db.query(Investigation)
        .filter(Investigation.incident_id == inc.id)
        .order_by(Investigation.started_at.desc())
        .all()
    )
    remediations = db.query(RemediationAction).filter(RemediationAction.incident_id == inc.id).all()
    memory_refs = (
        db.query(MemoryReference)
        .filter(MemoryReference.incident_id == inc.id)
        .order_by(MemoryReference.created_at.desc())
        .all()
    )
    timeline = build_incident_timeline(db, inc)

    return {
        "incident": _to_incident_response(db, inc),
        "alerts": alerts,
        "events": events,
        "iocs": iocs,
        "attack_techniques": techniques,
        "investigations": [
            {
                "id": inv.id,
                "status": inv.status,
                "used_hindsight_memory": inv.used_hindsight_memory,
                "memory_mode": inv.memory_mode,
                "llm_mode": inv.llm_mode,
                "recalled_memories_count": inv.recalled_memories_count,
                "duration_ms": inv.duration_ms,
                "started_at": inv.started_at,
                "completed_at": inv.completed_at,
                "structured_report": inv.structured_report,
                "baseline_without_memory": inv.baseline_without_memory,
            }
            for inv in investigations
        ],
        "remediation_actions": remediations,
        "memory_references": memory_refs,
        "timeline": timeline,
    }


@router.patch("/incidents/{incident_id}", response_model=IncidentResponse, tags=["Incidents"])
def update_incident(
    request: Request,
    incident_id: str,
    payload: IncidentUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SOC_ANALYST, UserRole.SECURITY_ENGINEER)),
):
    inc = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.organization_id == current_user.organization_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")

    if payload.status is not None:
        inc.status = payload.status
        if payload.status in {"closed", "resolved"} and not inc.closed_at:
            inc.closed_at = datetime.now(UTC)
    if payload.severity is not None:
        inc.severity = payload.severity
    if payload.assigned_to_id is not None:
        inc.assigned_to_id = payload.assigned_to_id
    if payload.analyst_notes is not None:
        inc.analyst_notes = payload.analyst_notes
    if payload.root_cause is not None:
        inc.root_cause = payload.root_cause

    db.commit()
    db.refresh(inc)
    write_audit_log(
        db,
        action="incident_updated",
        resource_type="incident",
        resource_id=inc.id,
        user_id=current_user.id,
        organization_id=current_user.organization_id,
        ip_address=extract_client_ip(request),
        details=payload.model_dump(exclude_none=True),
    )
    return _to_incident_response(db, inc)


# ==============================================================================
# 5. Autonomous AI Investigations & Analyst Feedback
# ==============================================================================
@router.post("/investigations/start", tags=["Investigations"])
async def start_investigation(
    request: Request,
    payload: StartInvestigationRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SOC_ANALYST, UserRole.SECURITY_ENGINEER)),
):
    inc: Incident | None = None
    if payload.incident_id:
        inc = (
            db.query(Incident)
            .filter(Incident.id == payload.incident_id, Incident.organization_id == current_user.organization_id)
            .first()
        )
    elif payload.alert_id:
        alert = (
            db.query(Alert)
            .filter(Alert.id == payload.alert_id, Alert.organization_id == current_user.organization_id)
            .first()
        )
        if alert and alert.incident_id:
            inc = db.query(Incident).filter(Incident.id == alert.incident_id).first()

    if not inc:
        raise HTTPException(status_code=404, detail="Target incident or alert-linked incident not found.")

    org = _get_org(db, current_user)
    agent = InvestigationAgent()
    investigation = await agent.investigate(
        db,
        organization=org,
        incident=inc,
        triggered_by_id=current_user.id,
        use_hindsight=payload.use_hindsight,
        include_baseline_comparison=payload.include_baseline_comparison,
    )

    steps = (
        db.query(InvestigationStep)
        .filter(InvestigationStep.investigation_id == investigation.id)
        .order_by(InvestigationStep.step_order.asc())
        .all()
    )

    write_audit_log(
        db,
        action="investigation_completed",
        resource_type="investigation",
        resource_id=investigation.id,
        user_id=current_user.id,
        organization_id=org.id,
        ip_address=extract_client_ip(request),
        details={
            "incident_id": inc.id,
            "used_hindsight": investigation.used_hindsight_memory,
            "recalled_count": investigation.recalled_memories_count,
        },
    )

    await ws_manager.broadcast(
        "investigation_completed",
        {
            "investigation_id": investigation.id,
            "incident_id": inc.id,
            "incident_code": inc.incident_code,
            "recalled_memories_count": investigation.recalled_memories_count,
        },
    )

    return {
        "investigation": {
            "id": investigation.id,
            "incident_id": investigation.incident_id,
            "incident_code": inc.incident_code,
            "status": investigation.status,
            "used_hindsight_memory": investigation.used_hindsight_memory,
            "memory_mode": investigation.memory_mode,
            "llm_mode": investigation.llm_mode,
            "llm_model": investigation.llm_model,
            "recalled_memories_count": investigation.recalled_memories_count,
            "duration_ms": investigation.duration_ms,
            "started_at": investigation.started_at,
            "completed_at": investigation.completed_at,
            "structured_report": investigation.structured_report,
            "baseline_without_memory": investigation.baseline_without_memory,
        },
        "steps": steps,
    }


@router.get("/investigations", tags=["Investigations"])
def list_investigations(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = (
        db.query(Investigation)
        .filter(Investigation.organization_id == current_user.organization_id)
        .order_by(Investigation.started_at.desc())
        .limit(limit)
        .all()
    )
    inc_map = {
        i.id: i
        for i in db.query(Incident)
        .filter(Incident.organization_id == current_user.organization_id)
        .all()
    }
    return [
        {
            "id": inv.id,
            "incident_id": inv.incident_id,
            "incident_code": inc_map[inv.incident_id].incident_code if inv.incident_id in inc_map else None,
            "incident_title": inc_map[inv.incident_id].title if inv.incident_id in inc_map else None,
            "status": inv.status,
            "used_hindsight_memory": inv.used_hindsight_memory,
            "memory_mode": inv.memory_mode,
            "llm_mode": inv.llm_mode,
            "recalled_memories_count": inv.recalled_memories_count,
            "duration_ms": inv.duration_ms,
            "started_at": inv.started_at,
            "completed_at": inv.completed_at,
        }
        for inv in rows
    ]


@router.get("/investigations/{investigation_id}", tags=["Investigations"])
def get_investigation(
    investigation_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    inv = (
        db.query(Investigation)
        .filter(Investigation.id == investigation_id, Investigation.organization_id == current_user.organization_id)
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    inc = db.query(Incident).filter(Incident.id == inv.incident_id).first()
    steps = (
        db.query(InvestigationStep)
        .filter(InvestigationStep.investigation_id == inv.id)
        .order_by(InvestigationStep.step_order.asc())
        .all()
    )
    feedback = (
        db.query(AnalystFeedback)
        .filter(AnalystFeedback.investigation_id == inv.id)
        .order_by(AnalystFeedback.created_at.desc())
        .all()
    )
    return {
        "investigation": {
            "id": inv.id,
            "incident_id": inv.incident_id,
            "incident_code": inc.incident_code if inc else None,
            "incident_title": inc.title if inc else None,
            "status": inv.status,
            "used_hindsight_memory": inv.used_hindsight_memory,
            "memory_mode": inv.memory_mode,
            "llm_mode": inv.llm_mode,
            "llm_model": inv.llm_model,
            "recalled_memories_count": inv.recalled_memories_count,
            "duration_ms": inv.duration_ms,
            "started_at": inv.started_at,
            "completed_at": inv.completed_at,
            "structured_report": inv.structured_report,
            "baseline_without_memory": inv.baseline_without_memory,
        },
        "steps": steps,
        "feedback": feedback,
    }


@router.post("/investigations/{investigation_id}/feedback", tags=["Investigations"])
async def submit_investigation_feedback(
    request: Request,
    investigation_id: str,
    payload: FeedbackRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SOC_ANALYST, UserRole.SECURITY_ENGINEER)),
):
    inv = (
        db.query(Investigation)
        .filter(Investigation.id == investigation_id, Investigation.organization_id == current_user.organization_id)
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    inc = db.query(Incident).filter(Incident.id == inv.incident_id).first()
    org = _get_org(db, current_user)
    if payload.corrected_root_cause and inc:
        inc.root_cause = payload.corrected_root_cause

    fb = AnalystFeedback(
        organization_id=org.id,
        investigation_id=inv.id,
        analyst_id=current_user.id,
        verdict=payload.verdict,
        recommendation_relevance=payload.recommendation_relevance,
        memory_helpfulness=payload.memory_helpfulness,
        corrected_root_cause=payload.corrected_root_cause,
        comments=payload.comments,
    )
    db.add(fb)
    db.flush()

    memory_service = HindsightMemoryService()
    fb_text = (
        f"Analyst Feedback for Incident {inc.incident_code if inc else inv.incident_id} ({inc.title if inc else ''}): "
        f"Verdict={payload.verdict}, Relevance={payload.recommendation_relevance}/5, "
        f"MemoryHelpfulness={payload.memory_helpfulness}/5. "
        f"Comments: {payload.comments}. "
        + (f"Corrected root cause: {payload.corrected_root_cause}." if payload.corrected_root_cause else "")
    )
    retain_res = await memory_service.retain(
        db,
        organization_id=org.id,
        org_prefix=org.hindsight_bank_prefix,
        category="analyst_feedback_memory",
        content=fb_text,
        incident_id=inv.incident_id,
        context=f"SOC analyst feedback on {inc.incident_code if inc else inv.id}",
        tags=["feedback", payload.verdict, inc.category if inc else "investigation"],
        metadata={"verdict": payload.verdict, "incident_code": inc.incident_code if inc else ""},
    )
    fb.retained_in_hindsight = retain_res.success

    # Optional linked remediation outcome recording
    if payload.remediation_action_id and payload.remediation_outcome_status and payload.remediation_outcome_status != "not_applied":
        rem = db.query(RemediationAction).filter(RemediationAction.id == payload.remediation_action_id).first()
        if rem:
            rem_text = (
                f"Remediation Outcome for {inc.incident_code if inc else ''}: Action '{rem.action_title}' ({rem.action_type}) "
                f"had outcome '{payload.remediation_outcome_status}'. Notes: {payload.comments}."
            )
            r_rem = await memory_service.retain(
                db,
                organization_id=org.id,
                org_prefix=org.hindsight_bank_prefix,
                category="remediation_memory",
                content=rem_text,
                incident_id=inv.incident_id,
                context="Remediation outcome feedback",
                tags=["remediation", payload.remediation_outcome_status, rem.action_type],
                metadata={"action_type": rem.action_type, "outcome": payload.remediation_outcome_status},
            )
            db.add(
                RemediationOutcome(
                    remediation_action_id=rem.id,
                    recorded_by_id=current_user.id,
                    outcome_status=payload.remediation_outcome_status,
                    effectiveness_score=payload.recommendation_relevance,
                    notes=payload.comments,
                    retained_in_hindsight=r_rem.success,
                )
            )

    db.commit()
    db.refresh(fb)
    write_audit_log(
        db,
        action="investigation_feedback_submitted",
        resource_type="analyst_feedback",
        resource_id=fb.id,
        user_id=current_user.id,
        organization_id=org.id,
        ip_address=extract_client_ip(request),
        details={"verdict": payload.verdict, "retained_in_hindsight": fb.retained_in_hindsight},
    )
    return {
        "feedback": fb,
        "hindsight_retain": {
            "success": retain_res.success,
            "memory_mode": retain_res.memory_mode,
            "bank_id": retain_res.bank_id,
            "operation_id": retain_res.operation_id,
            "error": retain_res.error,
        },
    }


# ==============================================================================
# 6. Hindsight Memory Endpoints
# ==============================================================================
@router.get("/memory/health", tags=["Hindsight Memory"])
async def memory_health(current_user: User = Depends(get_current_user)):
    svc = HindsightMemoryService()
    return await svc.check_health()


@router.post("/memory/init-banks", tags=["Hindsight Memory"])
async def init_memory_banks(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_ENGINEER)),
):
    org = _get_org(db, current_user)
    svc = HindsightMemoryService()
    return await svc.ensure_org_banks(org.hindsight_bank_prefix)


@router.post("/memory/retain", tags=["Hindsight Memory"])
async def retain_memory(
    request: Request,
    payload: MemoryRetainRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SOC_ANALYST, UserRole.SECURITY_ENGINEER)),
):
    org = _get_org(db, current_user)
    svc = HindsightMemoryService()
    res = await svc.retain(
        db,
        organization_id=org.id,
        org_prefix=org.hindsight_bank_prefix,
        category=payload.category,
        content=payload.content,
        incident_id=payload.incident_id,
        context=payload.context,
        tags=payload.tags,
        metadata=payload.metadata,
    )
    write_audit_log(
        db,
        action="memory_retain",
        resource_type="hindsight_memory",
        resource_id=res.document_id,
        user_id=current_user.id,
        organization_id=org.id,
        ip_address=extract_client_ip(request),
        details={"category": payload.category, "success": res.success, "mode": res.memory_mode},
    )
    if not res.success:
        raise HTTPException(status_code=503, detail=f"Hindsight retain failed: {res.error}")
    return res


@router.post("/memory/recall", tags=["Hindsight Memory"])
async def recall_memory(
    payload: MemoryRecallRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    org = _get_org(db, current_user)
    svc = HindsightMemoryService()
    items, meta = await svc.recall(
        db,
        organization_id=org.id,
        org_prefix=org.hindsight_bank_prefix,
        query=payload.query,
        categories=payload.categories or None,
        budget=payload.budget,
        max_tokens=payload.max_tokens,
        tags=payload.tags or None,
    )
    return {"results": [i.__dict__ for i in items], "meta": meta}


@router.post("/memory/reflect", tags=["Hindsight Memory"])
async def reflect_memory(
    payload: MemoryReflectRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    org = _get_org(db, current_user)
    svc = HindsightMemoryService()
    res = await svc.reflect(
        db,
        organization_id=org.id,
        org_prefix=org.hindsight_bank_prefix,
        category=payload.category,
        query=payload.query,
        budget=payload.budget,
        context=payload.context,
    )
    if not res.success:
        raise HTTPException(status_code=503, detail=f"Hindsight reflect failed: {res.error}")
    return res.__dict__


@router.get("/memory/analytics", tags=["Hindsight Memory"])
async def memory_analytics(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    svc = HindsightMemoryService()
    health = await svc.check_health()

    refs = (
        db.query(MemoryReference)
        .filter(MemoryReference.organization_id == current_user.organization_id)
        .order_by(MemoryReference.created_at.desc())
        .all()
    )
    successful_retains = [r for r in refs if r.operation == "retain" and r.success]
    recall_ops = [r for r in refs if r.operation == "recall"]
    reflect_ops = [r for r in refs if r.operation == "reflect"]

    by_category = dict(Counter(r.category for r in successful_retains))

    investigations = (
        db.query(Investigation)
        .filter(Investigation.organization_id == current_user.organization_id)
        .order_by(Investigation.started_at.asc())
        .all()
    )
    progression = [
        {
            "index": idx + 1,
            "incident_id": inv.incident_id,
            "used_hindsight_memory": inv.used_hindsight_memory,
            "recalled_memories_count": inv.recalled_memories_count,
            "duration_ms": inv.duration_ms,
            "started_at": inv.started_at.isoformat(),
        }
        for idx, inv in enumerate(investigations)
    ]

    rem_outcomes = (
        db.query(RemediationOutcome, RemediationAction)
        .join(RemediationAction, RemediationOutcome.remediation_action_id == RemediationAction.id)
        .filter(RemediationAction.organization_id == current_user.organization_id)
        .all()
    )
    successful_remediations = [
        {"action_title": rem.action_title, "action_type": rem.action_type, "notes": out.notes, "retained_in_hindsight": out.retained_in_hindsight}
        for out, rem in rem_outcomes
        if out.outcome_status == "successful"
    ]
    failed_remediations = [
        {"action_title": rem.action_title, "action_type": rem.action_type, "notes": out.notes, "retained_in_hindsight": out.retained_in_hindsight}
        for out, rem in rem_outcomes
        if out.outcome_status == "failed"
    ]

    feedback_rows = (
        db.query(AnalystFeedback)
        .filter(AnalystFeedback.organization_id == current_user.organization_id)
        .all()
    )
    avg_relevance = (
        round(sum(f.recommendation_relevance for f in feedback_rows) / len(feedback_rows), 2)
        if feedback_rows
        else None
    )
    avg_helpfulness = (
        round(sum(f.memory_helpfulness for f in feedback_rows) / len(feedback_rows), 2)
        if feedback_rows
        else None
    )

    return {
        "hindsight_health": health,
        "summary": {
            "total_retained_memories": len(successful_retains),
            "total_recalls": len(recall_ops),
            "total_reflections": len(reflect_ops),
            "failed_memory_operations": sum(1 for r in refs if not r.success),
            "by_category": by_category,
            "successful_remediations_count": len(successful_remediations),
            "failed_remediations_count": len(failed_remediations),
            "avg_recommendation_relevance": avg_relevance,
            "avg_memory_helpfulness": avg_helpfulness,
        },
        "successful_remediations": successful_remediations,
        "failed_remediations": failed_remediations,
        "investigation_progression": progression,
        "recent_operations": [
            {
                "id": r.id,
                "incident_id": r.incident_id,
                "bank_id": r.bank_id,
                "category": r.category,
                "operation": r.operation,
                "summary_text": r.summary_text,
                "memory_mode": r.memory_mode,
                "success": r.success,
                "error_message": r.error_message,
                "created_at": r.created_at,
            }
            for r in refs[:40]
        ],
    }


# ==============================================================================
# 7. Correlation, RCA & Remediation
# ==============================================================================
@router.post("/correlation/analyze", tags=["Correlation & RCA"])
def analyze_correlation(
    payload: CorrelationAnalyzeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    inc = (
        db.query(Incident)
        .filter(Incident.id == payload.incident_id, Incident.organization_id == current_user.organization_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    matches = correlate_incident(db, target_incident=inc, min_score=payload.min_score, limit=payload.limit)
    return {"incident_id": inc.id, "incident_code": inc.incident_code, "similar_incidents": matches}


@router.get("/incidents/{incident_id}/similar", tags=["Correlation & RCA"])
def get_similar_incidents(
    incident_id: str,
    min_score: float = Query(default=0.15, ge=0.0, le=1.0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    inc = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.organization_id == current_user.organization_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return {
        "incident_id": inc.id,
        "incident_code": inc.incident_code,
        "similar_incidents": correlate_incident(db, target_incident=inc, min_score=min_score, limit=10),
    }


@router.get("/incidents/{incident_id}/rca", tags=["Correlation & RCA"])
async def get_incident_rca(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    inc = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.organization_id == current_user.organization_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    matches = correlate_incident(db, target_incident=inc, min_score=0.15, limit=5)
    return analyze_root_cause(db, incident=inc, correlated_matches=matches)


@router.get("/incidents/{incident_id}/recommendations", tags=["Remediation"])
def get_incident_recommendations(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    inc = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.organization_id == current_user.organization_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    actions = db.query(RemediationAction).filter(RemediationAction.incident_id == inc.id).all()
    outcomes_by_action: dict[str, list[RemediationOutcome]] = {}
    for a in actions:
        outcomes_by_action[a.id] = (
            db.query(RemediationOutcome).filter(RemediationOutcome.remediation_action_id == a.id).all()
        )
    return {
        "incident_id": inc.id,
        "read_only_mode": get_settings().READ_ONLY_INVESTIGATION_MODE,
        "recommendations": [
            {
                "id": a.id,
                "action_title": a.action_title,
                "action_type": a.action_type,
                "reason": a.reason,
                "supporting_evidence": a.supporting_evidence,
                "historical_basis": a.historical_basis,
                "expected_outcome": a.expected_outcome,
                "risk_level": a.risk_level,
                "requires_approval": a.requires_approval,
                "execution_mode": a.execution_mode,
                "approval_status": a.approval_status,
                "approved_at": a.approved_at,
                "outcomes": outcomes_by_action.get(a.id, []),
            }
            for a in actions
        ],
    }


@router.get("/remediation", tags=["Remediation"])
def list_all_remediations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    actions = (
        db.query(RemediationAction)
        .filter(RemediationAction.organization_id == current_user.organization_id)
        .order_by(RemediationAction.created_at.desc())
        .all()
    )
    inc_map = {
        i.id: i.incident_code
        for i in db.query(Incident).filter(Incident.organization_id == current_user.organization_id).all()
    }
    return [
        {
            "id": a.id,
            "incident_id": a.incident_id,
            "incident_code": inc_map.get(a.incident_id),
            "action_title": a.action_title,
            "action_type": a.action_type,
            "reason": a.reason,
            "supporting_evidence": a.supporting_evidence,
            "historical_basis": a.historical_basis,
            "expected_outcome": a.expected_outcome,
            "risk_level": a.risk_level,
            "requires_approval": a.requires_approval,
            "execution_mode": a.execution_mode,
            "approval_status": a.approval_status,
            "approved_at": a.approved_at,
        }
        for a in actions
    ]


@router.post("/remediation/{action_id}/approve", tags=["Remediation"])
async def approve_remediation_action(
    request: Request,
    action_id: str,
    payload: RemediationApprovalRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SOC_ANALYST, UserRole.SECURITY_ENGINEER)),
):
    action = (
        db.query(RemediationAction)
        .filter(
            RemediationAction.id == action_id,
            RemediationAction.organization_id == current_user.organization_id,
        )
        .first()
    )
    if not action:
        raise HTTPException(status_code=404, detail="Remediation action not found.")

    action.approval_status = payload.decision
    action.approved_by_id = current_user.id
    action.approved_at = datetime.now(UTC)

    inc = db.query(Incident).filter(Incident.id == action.incident_id).first()
    org = _get_org(db, current_user)
    outcome_row = None
    hindsight_retain_res = None

    if payload.outcome_status:
        svc = HindsightMemoryService()
        mem_text = (
            f"Remediation action '{action.action_title}' ({action.action_type}) for incident "
            f"{inc.incident_code if inc else action.incident_id} ({inc.category if inc else ''}, "
            f"IP {inc.primary_source_ip if inc else 'n/a'}) was {payload.decision} and resulted in "
            f"outcome '{payload.outcome_status}' (effectiveness {payload.effectiveness_score}/5). "
            f"Analyst notes: {payload.notes or 'None'}."
        )
        hindsight_retain_res = await svc.retain(
            db,
            organization_id=org.id,
            org_prefix=org.hindsight_bank_prefix,
            category="remediation_memory",
            content=mem_text,
            incident_id=action.incident_id,
            context=f"Remediation outcome for {inc.incident_code if inc else action.incident_id}",
            tags=["remediation", payload.outcome_status, action.action_type],
            metadata={"action_type": action.action_type, "outcome": payload.outcome_status},
        )
        outcome_row = RemediationOutcome(
            remediation_action_id=action.id,
            recorded_by_id=current_user.id,
            outcome_status=payload.outcome_status,
            effectiveness_score=payload.effectiveness_score,
            notes=payload.notes or f"Marked {payload.outcome_status} upon {payload.decision}.",
            retained_in_hindsight=hindsight_retain_res.success,
        )
        db.add(outcome_row)

    db.commit()
    db.refresh(action)
    write_audit_log(
        db,
        action="remediation_reviewed",
        resource_type="remediation_action",
        resource_id=action.id,
        user_id=current_user.id,
        organization_id=org.id,
        ip_address=extract_client_ip(request),
        details={"decision": payload.decision, "outcome_status": payload.outcome_status, "read_only": True},
    )
    return {
        "action": action,
        "execution_notice": "Read-only investigation mode is active: approval recorded for authorized execution workflow without automatic destructive changes.",
        "outcome": outcome_row,
        "hindsight_retain": hindsight_retain_res.__dict__ if hindsight_retain_res else None,
    }


# ==============================================================================
# 8. Dashboard Overview, Threat Intel, AI Assistant, Demo & Settings
# ==============================================================================
@router.get("/dashboard/overview", tags=["Dashboard"])
async def dashboard_overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    org_id = current_user.organization_id
    total_events = db.query(SecurityEvent).filter(SecurityEvent.organization_id == org_id).count()
    total_alerts = db.query(Alert).filter(Alert.organization_id == org_id).count()
    incidents = db.query(Incident).filter(Incident.organization_id == org_id).order_by(Incident.created_at.desc()).all()

    critical_incidents = sum(1 for i in incidents if i.severity == "critical")
    high_incidents = sum(1 for i in incidents if i.severity == "high")
    investigations = db.query(Investigation).filter(Investigation.organization_id == org_id).order_by(Investigation.started_at.desc()).all()
    investigated_incident_ids = {inv.incident_id for inv in investigations}

    sev_dist = dict(Counter(i.severity for i in incidents))
    cat_dist = dict(Counter(i.category for i in incidents))

    recent_alerts = (
        db.query(Alert).filter(Alert.organization_id == org_id).order_by(Alert.timestamp.desc()).limit(8).all()
    )

    rem_outcomes = (
        db.query(RemediationOutcome)
        .join(RemediationAction, RemediationOutcome.remediation_action_id == RemediationAction.id)
        .filter(RemediationAction.organization_id == org_id)
        .all()
    )
    rem_success_rate = (
        round((sum(1 for r in rem_outcomes if r.outcome_status == "successful") / len(rem_outcomes)) * 100, 1)
        if rem_outcomes
        else None
    )

    retained_count = (
        db.query(MemoryReference)
        .filter(
            MemoryReference.organization_id == org_id,
            MemoryReference.operation == "retain",
            MemoryReference.success.is_(True),
        )
        .count()
    )
    historical_matches_total = sum(1 for inv in investigations if inv.recalled_memories_count > 0)

    hindsight_health = await HindsightMemoryService().check_health()

    return {
        "metrics": {
            "total_security_events": total_events,
            "total_alerts": total_alerts,
            "total_incidents": len(incidents),
            "critical_incidents": critical_incidents,
            "high_incidents": high_incidents,
            "investigated_incidents": len(investigated_incident_ids),
            "retained_memories": retained_count,
            "historical_incident_matches": historical_matches_total,
            "remediation_success_rate": rem_success_rate,
        },
        "severity_distribution": [
            {"name": k, "value": sev_dist.get(k, 0)} for k in ("critical", "high", "medium", "low")
        ],
        "recurring_patterns": [
            {"category": k, "count": v} for k, v in sorted(cat_dist.items(), key=lambda x: x[1], reverse=True)
        ],
        "recent_alerts": recent_alerts,
        "recent_incidents": [_to_incident_response(db, i) for i in incidents[:6]],
        "recent_investigations": [
            {
                "id": inv.id,
                "incident_id": inv.incident_id,
                "used_hindsight_memory": inv.used_hindsight_memory,
                "recalled_memories_count": inv.recalled_memories_count,
                "duration_ms": inv.duration_ms,
                "started_at": inv.started_at,
            }
            for inv in investigations[:6]
        ],
        "hindsight_health": hindsight_health,
        "read_only_mode": get_settings().READ_ONLY_INVESTIGATION_MODE,
    }


@router.get("/threat-intel", tags=["Threat Intelligence"])
def get_threat_intel(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    org_id = current_user.organization_id
    iocs = (
        db.query(IndicatorOfCompromise)
        .filter(IndicatorOfCompromise.organization_id == org_id)
        .order_by(IndicatorOfCompromise.first_seen.desc())
        .all()
    )
    mitre_rows = (
        db.query(AttackTechnique)
        .join(Incident, AttackTechnique.incident_id == Incident.id)
        .filter(Incident.organization_id == org_id)
        .all()
    )
    mitre_counts = Counter((t.technique_id, t.technique_name, t.tactic) for t in mitre_rows)
    return {
        "observed_iocs": iocs,
        "mitre_summary": [
            {"technique_id": k[0], "technique_name": k[1], "tactic": k[2], "count": v}
            for k, v in mitre_counts.most_common()
        ],
        "threat_feed": [
            {"ip": ip, **meta} for ip, meta in BUILTIN_MALICIOUS_IPS.items()
        ],
    }


@router.post("/assistant/query", tags=["AI Assistant"])
async def query_soc_assistant(
    payload: AssistantQueryRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    org = _get_org(db, current_user)
    memory_svc = HindsightMemoryService()
    llm_svc = LLMService()

    recalled_dicts: list[dict[str, Any]] = []
    reflection_text: str | None = None
    memory_meta: dict[str, Any] = {"mode": memory_svc.mode, "available": False}

    if payload.use_hindsight:
        recalled, memory_meta = await memory_svc.recall(
            db,
            organization_id=org.id,
            org_prefix=org.hindsight_bank_prefix,
            query=payload.question,
            incident_id=payload.incident_id,
        )
        recalled_dicts = [
            {"id": r.id, "category": r.category, "score": r.score, "text": r.text, "occurred_at": r.occurred_at}
            for r in recalled
        ]
        if memory_meta.get("available"):
            ref_res = await memory_svc.reflect(
                db,
                organization_id=org.id,
                org_prefix=org.hindsight_bank_prefix,
                category="incident_memory",
                query=payload.question,
                incident_id=payload.incident_id,
            )
            if ref_res.success:
                reflection_text = ref_res.text

    inc_ctx = None
    if payload.incident_id:
        inc = (
            db.query(Incident)
            .filter(Incident.id == payload.incident_id, Incident.organization_id == org.id)
            .first()
        )
        if inc:
            inc_ctx = _to_incident_response(db, inc).model_dump()

    recent_incs = [
        {
            "incident_code": i.incident_code,
            "title": i.title,
            "severity": i.severity,
            "status": i.status,
            "source_ip": i.primary_source_ip,
            "username": i.affected_username,
        }
        for i in db.query(Incident).filter(Incident.organization_id == org.id).order_by(Incident.created_at.desc()).limit(10).all()
    ]

    answer, llm_mode, warning = await llm_svc.answer_soc_question(
        question=payload.question,
        recalled_memories=recalled_dicts,
        reflection_text=reflection_text,
        incident_context=inc_ctx,
        recent_incidents=recent_incs,
    )

    return {
        "answer": answer,
        "llm_mode": llm_mode,
        "warning": warning,
        "memory_meta": memory_meta,
        "recalled_memories": recalled_dicts,
        "reflection_text": reflection_text,
    }


@router.post("/demo/run-learning-scenario", tags=["Memory Learning Demo"])
async def run_learning_demo(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SOC_ANALYST, UserRole.SECURITY_ENGINEER)),
):
    """Execute the 3-stage Memory Learning Demonstration using synthetic demo datasets."""
    settings = get_settings()
    org = _get_org(db, current_user)
    demo_dir = Path(settings.SAMPLE_DATA_DIR) / "demo_scenario"
    files = [
        demo_dir / "stage1_bruteforce_initial.log",
        demo_dir / "stage2_bruteforce_repeat.log",
        demo_dir / "stage3_related_lateral_diff_ioc.json",
    ]
    for f in files:
        if not f.exists():
            raise HTTPException(status_code=404, detail=f"Demo dataset missing: {f.name}")

    agent = InvestigationAgent()
    memory_svc = HindsightMemoryService()
    stage_outputs: list[dict[str, Any]] = []

    for idx, fpath in enumerate(files, start=1):
        raw_bytes = fpath.read_bytes()
        batch_id, _fmt, persisted, _dup, _mal, _errs, _tot = ingest_events_to_db(
            db, organization_id=org.id, filename=fpath.name, raw_bytes=raw_bytes
        )
        alerts, created_incs = analyze_events_for_threats(db, organization_id=org.id, events=persisted)

        target_inc = created_incs[0] if created_incs else (
            db.query(Incident).filter(Incident.id == alerts[0].incident_id).first() if alerts else None
        )
        if not target_inc:
            continue

        inv = await agent.investigate(
            db,
            organization=org,
            incident=target_inc,
            triggered_by_id=current_user.id,
            use_hindsight=True,
            include_baseline_comparison=True,
        )

        # After Stage 1, record analyst feedback + successful/failed remediation outcome into Hindsight
        if idx == 1:
            rems = db.query(RemediationAction).filter(RemediationAction.incident_id == target_inc.id).all()
            if rems:
                first_rem = rems[0]
                await memory_svc.retain(
                    db,
                    organization_id=org.id,
                    org_prefix=org.hindsight_bank_prefix,
                    category="remediation_memory",
                    content=(
                        f"Stage 1 Remediation Outcome for {target_inc.incident_code}: "
                        f"Action '{first_rem.action_title}' ({first_rem.action_type}) SUCCEEDED in containing brute-force from "
                        f"{target_inc.primary_source_ip}. Note: temporary IP rate-limit alone without MFA check was previously insufficient."
                    ),
                    incident_id=target_inc.id,
                    tags=["remediation", "successful", first_rem.action_type],
                    metadata={"action_type": first_rem.action_type, "outcome": "successful"},
                )
                db.add(
                    RemediationOutcome(
                        remediation_action_id=first_rem.id,
                        recorded_by_id=current_user.id,
                        outcome_status="successful",
                        effectiveness_score=5,
                        notes="Verified effective during Stage 1 demo triage; retained in Hindsight.",
                        retained_in_hindsight=True,
                    )
                )
            db.add(
                AnalystFeedback(
                    organization_id=org.id,
                    investigation_id=inv.id,
                    analyst_id=current_user.id,
                    verdict="confirmed_true_positive",
                    recommendation_relevance=5,
                    memory_helpfulness=3,
                    comments="Baseline Stage 1 confirmed brute-force pattern and stored remediation outcome in Hindsight.",
                    retained_in_hindsight=True,
                )
            )
            db.commit()

        stage_outputs.append(
            {
                "stage": idx,
                "dataset": fpath.name,
                "incident_id": target_inc.id,
                "incident_code": target_inc.incident_code,
                "title": target_inc.title,
                "investigation_id": inv.id,
                "recalled_memories_count": inv.recalled_memories_count,
                "historical_matches_count": len(inv.structured_report.get("historical_matches", [])),
                "used_hindsight_memory": inv.used_hindsight_memory,
                "memory_mode": inv.memory_mode,
                "structured_report": inv.structured_report,
                "baseline_without_memory": inv.baseline_without_memory,
            }
        )

    write_audit_log(
        db,
        action="learning_demo_executed",
        resource_type="demo",
        user_id=current_user.id,
        organization_id=org.id,
        ip_address=extract_client_ip(request),
        details={"stages_completed": len(stage_outputs)},
    )
    return {"stages": stage_outputs}


@router.get("/settings/status", tags=["Settings"])
async def get_settings_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    settings = get_settings()
    hindsight_health = await HindsightMemoryService().check_health()
    llm_status = LLMService().status
    sigma_count = len(load_sigma_rules(settings.SIGMA_RULES_DIR))
    return {
        "app_name": settings.APP_NAME,
        "app_version": settings.APP_VERSION,
        "environment": settings.APP_ENV,
        "read_only_investigation_mode": settings.READ_ONLY_INVESTIGATION_MODE,
        "database_backend": "postgresql" if "postgresql" in settings.DATABASE_URL else "sqlite",
        "hindsight": hindsight_health,
        "llm": llm_status,
        "sigma_rules_loaded": sigma_count,
        "max_upload_size_mb": settings.MAX_UPLOAD_SIZE_MB,
    }


@router.get("/audit-logs", tags=["Audit Logs"])
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=300),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_ENGINEER, UserRole.SOC_ANALYST)),
):
    return (
        db.query(AuditLog)
        .filter((AuditLog.organization_id == current_user.organization_id) | (AuditLog.organization_id.is_(None)))
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
        .all()
    )
