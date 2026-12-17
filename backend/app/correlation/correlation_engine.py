"""Transparent, deterministic Historical Incident Correlation Engine.

Computes an explainable weighted similarity score across:
- Source IP (0.20)
- Destination IP (0.10)
- Affected username (0.15)
- Event category / attack behavior (0.15)
- MITRE ATT&CK techniques Jaccard overlap (0.20)
- Shared IOC values Jaccard overlap (0.15)
- Event-sequence / temporal-hour proximity (0.05)

Clearly separates computed structural similarity from Hindsight contextual recall and LLM judgment.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models.entities import (
    AttackTechnique,
    Incident,
    IncidentEvent,
    IndicatorOfCompromise,
    RemediationAction,
    RemediationOutcome,
)

WEIGHTS = {
    "source_ip": 0.20,
    "destination_ip": 0.10,
    "username": 0.15,
    "category": 0.15,
    "mitre_techniques": 0.20,
    "iocs": 0.15,
    "temporal_sequence": 0.05,
}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 0.0
    union = a | b
    return len(a & b) / len(union) if union else 0.0


def _incident_profile(db: Session, incident: Incident) -> dict[str, Any]:
    mitre = {
        row[0]
        for row in db.query(AttackTechnique.technique_id)
        .filter(AttackTechnique.incident_id == incident.id)
        .all()
    }
    iocs = {
        f"{row[0]}:{row[1]}"
        for row in db.query(IndicatorOfCompromise.ioc_type, IndicatorOfCompromise.value)
        .filter(IndicatorOfCompromise.incident_id == incident.id)
        .all()
    }
    event_cats = [
        ie.event.event_category
        for ie in db.query(IncidentEvent).filter(IncidentEvent.incident_id == incident.id).all()
        if ie.event is not None
    ]
    return {
        "mitre": mitre,
        "iocs": iocs,
        "event_sequence": sorted(set(event_cats)),
        "hour": incident.detected_at.hour if incident.detected_at else 0,
    }


def correlate_incident(
    db: Session,
    *,
    target_incident: Incident,
    min_score: float = 0.15,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Compare target_incident against all other incidents in the same organization."""
    others = (
        db.query(Incident)
        .filter(
            Incident.organization_id == target_incident.organization_id,
            Incident.id != target_incident.id,
        )
        .order_by(Incident.created_at.desc())
        .all()
    )
    if not others:
        return []

    t_prof = _incident_profile(db, target_incident)
    matches: list[dict[str, Any]] = []

    for cand in others:
        c_prof = _incident_profile(db, cand)
        shared: list[str] = []
        different: list[str] = []

        # 1. Source IP
        if target_incident.primary_source_ip and cand.primary_source_ip:
            if target_incident.primary_source_ip == cand.primary_source_ip:
                s_src = 1.0
                shared.append(f"source_ip:{target_incident.primary_source_ip}")
            else:
                s_src = 0.0
                different.append(f"source_ip:{target_incident.primary_source_ip} vs {cand.primary_source_ip}")
        else:
            s_src = 0.0

        # 2. Destination IP
        if target_incident.primary_destination_ip and cand.primary_destination_ip:
            if target_incident.primary_destination_ip == cand.primary_destination_ip:
                s_dst = 1.0
                shared.append(f"destination_ip:{target_incident.primary_destination_ip}")
            else:
                s_dst = 0.0
                different.append(f"destination_ip:{target_incident.primary_destination_ip} vs {cand.primary_destination_ip}")
        else:
            s_dst = 0.0

        # 3. Username
        if target_incident.affected_username and cand.affected_username:
            if target_incident.affected_username.lower() == cand.affected_username.lower():
                s_user = 1.0
                shared.append(f"username:{target_incident.affected_username}")
            else:
                s_user = 0.0
                different.append(f"username:{target_incident.affected_username} vs {cand.affected_username}")
        else:
            s_user = 0.0

        # 4. Event category / attack behavior
        if target_incident.category == cand.category:
            s_cat = 1.0
            shared.append(f"category:{target_incident.category}")
        elif target_incident.category.split("_")[0] == cand.category.split("_")[0]:
            s_cat = 0.6
            shared.append(f"behavior_family:{target_incident.category.split('_')[0]}")
        else:
            s_cat = 0.0
            different.append(f"category:{target_incident.category} vs {cand.category}")

        # 5. MITRE overlap
        s_mitre = _jaccard(t_prof["mitre"], c_prof["mitre"])
        for tid in sorted(t_prof["mitre"] & c_prof["mitre"]):
            shared.append(f"mitre:{tid}")
        for tid in sorted((t_prof["mitre"] ^ c_prof["mitre"])):
            different.append(f"mitre_diff:{tid}")

        # 6. IOC overlap
        s_ioc = _jaccard(t_prof["iocs"], c_prof["iocs"])
        for ioc in sorted(t_prof["iocs"] & c_prof["iocs"]):
            if ioc not in shared:
                shared.append(f"ioc:{ioc}")

        # 7. Temporal & sequence proximity
        hour_diff = abs(t_prof["hour"] - c_prof["hour"])
        hour_sim = max(0.0, 1.0 - min(hour_diff, 24 - hour_diff) / 12.0)
        seq_sim = _jaccard(set(t_prof["event_sequence"]), set(c_prof["event_sequence"]))
        s_temp = 0.5 * hour_sim + 0.5 * seq_sim

        breakdown = {
            "source_ip": round(s_src * WEIGHTS["source_ip"], 3),
            "destination_ip": round(s_dst * WEIGHTS["destination_ip"], 3),
            "username": round(s_user * WEIGHTS["username"], 3),
            "category": round(s_cat * WEIGHTS["category"], 3),
            "mitre_techniques": round(s_mitre * WEIGHTS["mitre_techniques"], 3),
            "iocs": round(s_ioc * WEIGHTS["iocs"], 3),
            "temporal_sequence": round(s_temp * WEIGHTS["temporal_sequence"], 3),
        }
        total_score = round(sum(breakdown.values()), 3)

        if total_score < min_score:
            continue

        # Collect historical remediation outcomes for candidate incident
        rem_rows = (
            db.query(RemediationAction)
            .filter(RemediationAction.incident_id == cand.id)
            .all()
        )
        successful_rems: list[dict[str, Any]] = []
        failed_rems: list[dict[str, Any]] = []
        for rem in rem_rows:
            outcomes = (
                db.query(RemediationOutcome)
                .filter(RemediationOutcome.remediation_action_id == rem.id)
                .all()
            )
            for out in outcomes:
                item = {
                    "action_title": rem.action_title,
                    "action_type": rem.action_type,
                    "outcome_status": out.outcome_status,
                    "effectiveness_score": out.effectiveness_score,
                    "notes": out.notes,
                }
                if out.outcome_status == "successful":
                    successful_rems.append(item)
                elif out.outcome_status == "failed":
                    failed_rems.append(item)

        matches.append(
            {
                "incident_id": cand.id,
                "incident_code": cand.incident_code,
                "title": cand.title,
                "severity": cand.severity,
                "status": cand.status,
                "category": cand.category,
                "detected_at": cand.detected_at.isoformat() if cand.detected_at else None,
                "similarity_score": total_score,
                "scoring_methodology": "Deterministic weighted overlap (IP, username, category, MITRE ATT&CK Jaccard, IOC Jaccard, temporal/sequence)",
                "score_breakdown": breakdown,
                "shared_indicators": shared,
                "different_indicators": different,
                "historical_root_cause": cand.root_cause,
                "successful_remediations": successful_rems,
                "failed_remediations": failed_rems,
            }
        )

    matches.sort(key=lambda m: m["similarity_score"], reverse=True)
    return matches[:limit]
