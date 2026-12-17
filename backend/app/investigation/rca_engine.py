"""Evidence-backed Root Cause Analysis (RCA) Engine."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models.entities import (
    Alert,
    AttackTechnique,
    Incident,
    IncidentEvent,
    SecurityEvent,
)


def build_incident_timeline(db: Session, incident: Incident) -> list[dict[str, Any]]:
    """Reconstruct chronological timeline of events, alerts, and actions for an incident."""
    linked_events = (
        db.query(SecurityEvent)
        .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
        .filter(IncidentEvent.incident_id == incident.id)
        .order_by(SecurityEvent.timestamp.asc())
        .all()
    )
    alerts = (
        db.query(Alert)
        .filter(Alert.incident_id == incident.id)
        .order_by(Alert.timestamp.asc())
        .all()
    )

    timeline: list[dict[str, Any]] = []
    for ev in linked_events:
        phase = "initial_suspicious_activity"
        if ev.event_category == "authentication":
            phase = "authentication_event"
        elif ev.event_category in {"privilege_escalation", "account_management"}:
            phase = "privilege_event"
        elif ev.event_category in {"process_execution", "defense_evasion"}:
            phase = "execution_or_evasion"
        elif ev.source_format == "webserver":
            phase = "suspicious_web_access"

        timeline.append(
            {
                "timestamp": ev.timestamp.isoformat(),
                "phase": phase,
                "entry_type": "security_event",
                "reference_id": ev.id,
                "severity": ev.severity,
                "source_ip": ev.source_ip,
                "destination_ip": ev.destination_ip,
                "username": ev.username,
                "summary": ev.description,
            }
        )

    for al in alerts:
        timeline.append(
            {
                "timestamp": al.timestamp.isoformat(),
                "phase": "detection_triggered",
                "entry_type": "alert",
                "reference_id": al.id,
                "severity": al.severity,
                "source_ip": al.source_ip,
                "destination_ip": al.destination_ip,
                "username": al.username,
                "summary": f"[{al.detection_rule}] {al.title}",
            }
        )

    timeline.sort(key=lambda item: item["timestamp"])
    return timeline


def analyze_root_cause(
    db: Session,
    *,
    incident: Incident,
    correlated_matches: list[dict[str, Any]] | None = None,
    recalled_memories: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate evidence-backed root cause hypotheses without presenting speculation as fact."""
    timeline = build_incident_timeline(db, incident)
    linked_events = (
        db.query(SecurityEvent)
        .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
        .filter(IncidentEvent.incident_id == incident.id)
        .order_by(SecurityEvent.timestamp.asc())
        .all()
    )
    techniques = (
        db.query(AttackTechnique)
        .filter(AttackTechnique.incident_id == incident.id)
        .all()
    )

    affected_users = sorted({e.username for e in linked_events if e.username} | ({incident.affected_username} if incident.affected_username else set()))
    affected_hosts = sorted({e.hostname for e in linked_events if e.hostname} | ({incident.affected_host} if incident.affected_host else set()))
    source_ips = sorted({e.source_ip for e in linked_events if e.source_ip} | ({incident.primary_source_ip} if incident.primary_source_ip else set()))

    initial_indicator = timeline[0] if timeline else None
    failed_auth_count = sum(1 for e in linked_events if e.event_category == "authentication" and e.outcome == "failure")
    success_auth_count = sum(1 for e in linked_events if e.event_category == "authentication" and e.outcome == "success")
    priv_events = [e for e in linked_events if e.event_category in {"privilege_escalation", "account_management"}]
    proc_events = [e for e in linked_events if e.event_category in {"process_execution", "defense_evasion"}]

    progression: list[str] = []
    if failed_auth_count:
        progression.append(f"Credential Access: {failed_auth_count} failed authentication event(s) observed.")
    if success_auth_count:
        progression.append(f"Initial Access / Valid Account Use: {success_auth_count} successful authentication event(s) observed.")
    if priv_events:
        progression.append(f"Privilege Escalation / Persistence: {len(priv_events)} privilege or account modification event(s).")
    if proc_events:
        progression.append(f"Execution / Defense Evasion: {len(proc_events)} suspicious process or audit log event(s).")
    if not progression and linked_events:
        progression.append(f"Observed {len(linked_events)} event(s) in category '{incident.category}'.")

    hypotheses: list[dict[str, Any]] = []
    ev_refs = [e.id for e in linked_events[:10]]

    if failed_auth_count >= 5 and success_auth_count >= 1:
        hypotheses.append(
            {
                "hypothesis": "Exposed or weak credentials enabled successful authentication after automated brute-force guessing.",
                "confidence": 0.84,
                "status": "evidence_backed_hypothesis",
                "supporting_event_ids": ev_refs,
                "reasoning": f"Observed {failed_auth_count} failed logins followed by {success_auth_count} successful login(s) from {', '.join(source_ips) or 'unknown IP'}.",
            }
        )
    elif failed_auth_count >= 5:
        hypotheses.append(
            {
                "hypothesis": "External credential-stuffing or password-guessing probe against exposed authentication service.",
                "confidence": 0.78,
                "status": "evidence_backed_hypothesis",
                "supporting_event_ids": ev_refs,
                "reasoning": f"Observed {failed_auth_count} failed login attempts with no confirmed successful logon in current logs.",
            }
        )

    if priv_events or proc_events:
        hypotheses.append(
            {
                "hypothesis": "Post-access privilege escalation or unauthorized administrative execution on target endpoint.",
                "confidence": 0.76,
                "status": "suspicious_indicator_hypothesis",
                "supporting_event_ids": [e.id for e in (priv_events + proc_events)[:10]],
                "reasoning": f"Detected {len(priv_events)} privilege event(s) and {len(proc_events)} execution/evasion event(s).",
            }
        )

    if incident.category == "web_attack":
        hypotheses.append(
            {
                "hypothesis": "Automated web vulnerability probing or injection attempt targeting public-facing HTTP endpoints.",
                "confidence": 0.79,
                "status": "evidence_backed_hypothesis",
                "supporting_event_ids": ev_refs,
                "reasoning": "Web server access logs contain exploit signature patterns in URI paths or User-Agent headers.",
            }
        )

    if not hypotheses:
        hypotheses.append(
            {
                "hypothesis": f"Anomalous activity in category '{incident.category}' requiring manual verification of baseline behavior.",
                "confidence": 0.55,
                "status": "preliminary_hypothesis",
                "supporting_event_ids": ev_refs,
                "reasoning": "Insufficient multi-stage correlation signals to establish root cause with high certainty.",
            }
        )

    # Compare with historical matches if present
    historical_comparison: list[str] = []
    for m in (correlated_matches or [])[:3]:
        if m.get("historical_root_cause"):
            historical_comparison.append(
                f"Similar incident {m['incident_code']} (score {m['similarity_score']}): {m['historical_root_cause']}"
            )
    if recalled_memories:
        historical_comparison.append(
            f"Hindsight recalled {len(recalled_memories)} historical memory item(s) providing additional context."
        )

    return {
        "incident_id": incident.id,
        "incident_code": incident.incident_code,
        "initial_access_indicator": initial_indicator,
        "affected_users": affected_users,
        "affected_hosts": affected_hosts,
        "source_ips": source_ips,
        "attack_progression": progression,
        "mitre_techniques": [
            {"technique_id": t.technique_id, "technique_name": t.technique_name, "tactic": t.tactic}
            for t in techniques
        ],
        "root_cause_hypotheses": hypotheses,
        "historical_comparison": historical_comparison,
        "timeline": timeline,
        "uncertainty_note": "Root cause entries represent evidence-backed analytical hypotheses and must be verified by an analyst before destructive containment.",
    }
