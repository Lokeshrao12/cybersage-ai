"""Context-aware, strictly read-only Remediation Recommendation Engine."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models.entities import (
    AttackTechnique,
    Incident,
    RemediationAction,
)


def _historical_outcome_summary(
    action_type: str,
    correlated_matches: list[dict[str, Any]],
    recalled_memories: list[dict[str, Any]],
) -> tuple[str | None, float]:
    """Inspect historical successes/failures for an action_type to adjust priority and context."""
    successes: list[str] = []
    failures: list[str] = []

    for match in correlated_matches:
        for s in match.get("successful_remediations", []):
            if s.get("action_type") == action_type:
                successes.append(f"{match['incident_code']}: {s.get('notes', 'Succeeded')}")
        for f in match.get("failed_remediations", []):
            if f.get("action_type") == action_type:
                failures.append(f"{match['incident_code']}: {f.get('notes', 'Failed')}")

    for mem in recalled_memories:
        txt = (mem.get("text") or "").lower()
        if action_type.replace("_", " ") in txt or action_type in txt:
            if "failed" in txt or "ineffective" in txt or "unsuccessful" in txt:
                failures.append(f"Hindsight memory: {mem.get('text', '')[:160]}")
            elif "success" in txt or "effective" in txt or "contained" in txt:
                successes.append(f"Hindsight memory: {mem.get('text', '')[:160]}")

    parts: list[str] = []
    boost = 0.0
    if successes:
        parts.append(f"Previously EFFECTIVE ({len(successes)}x): {successes[0]}")
        boost += 0.15
    if failures:
        parts.append(f"Previously UNSUCCESSFUL ({len(failures)}x): {failures[0]}")
        boost -= 0.10
    return (" | ".join(parts) if parts else None), boost


def generate_remediation_recommendations(
    db: Session,
    *,
    incident: Incident,
    correlated_matches: list[dict[str, Any]],
    recalled_memories: list[dict[str, Any]],
) -> list[RemediationAction]:
    """Generate and persist read-only advisory remediation recommendations."""
    existing = {
        r.action_type: r
        for r in db.query(RemediationAction)
        .filter(RemediationAction.incident_id == incident.id)
        .all()
    }

    mitre_ids = {
        row[0]
        for row in db.query(AttackTechnique.technique_id)
        .filter(AttackTechnique.incident_id == incident.id)
        .all()
    }

    candidates: list[dict[str, Any]] = []
    src_ip = incident.primary_source_ip or "source host"
    user = incident.affected_username or "affected account"
    host = incident.affected_host or "affected endpoint"

    # Always recommend evidence verification first (read-only safe triage)
    candidates.append(
        {
            "action_title": f"Audit recent authentication & session history for {user}",
            "action_type": "review_account_activity",
            "reason": "Confirm whether observed events reflect unauthorized access or legitimate administrative activity.",
            "supporting_evidence": f"Incident {incident.incident_code} ({incident.category}) involving user '{user}' and IP '{src_ip}'.",
            "expected_outcome": "Establishes verified scope of compromise before disruptive containment.",
            "risk_level": "none",
            "requires_approval": False,
        }
    )

    if "brute_force" in incident.category or "T1110" in mitre_ids or "T1110.001" in mitre_ids:
        candidates.append(
            {
                "action_title": f"Investigate and block/rate-limit source IP {src_ip} at perimeter firewall",
                "action_type": "firewall_ip_block_review",
                "reason": "Mitigates ongoing credential guessing or brute-force attempts from an external source.",
                "supporting_evidence": f"Multiple failed authentication attempts from {src_ip}; MITRE {', '.join(sorted(mitre_ids)) or 'T1110'}.",
                "expected_outcome": "Stops automated brute-force traffic while preserving existing legitimate sessions.",
                "risk_level": "medium",
                "requires_approval": True,
            }
        )

    if incident.category == "brute_force_compromise" or "T1078" in mitre_ids or incident.severity == "critical":
        candidates.append(
            {
                "action_title": f"Enforce credential reset & MFA revocation for {user}",
                "action_type": "enforce_password_mfa_reset",
                "reason": "Successful login after failed attempts or high-confidence IOC match indicates possible credential compromise.",
                "supporting_evidence": f"User '{user}' associated with {incident.category} (confidence {incident.confidence:.2f}).",
                "expected_outcome": "Invalidates potentially compromised credentials and active session tokens.",
                "risk_level": "medium",
                "requires_approval": True,
            }
        )
        candidates.append(
            {
                "action_title": f"Temporarily suspend account {user} pending analyst sign-off",
                "action_type": "temporary_account_disable",
                "reason": "Prevents adversary persistence or lateral movement if credential compromise is confirmed.",
                "supporting_evidence": f"High-severity incident {incident.incident_code} affecting '{user}'.",
                "expected_outcome": "Halts unauthorized account usage immediately upon authorized IAM execution.",
                "risk_level": "high",
                "requires_approval": True,
            }
        )

    if "T1059" in mitre_ids or "T1548" in mitre_ids or "T1021" in mitre_ids or incident.category in {"suspicious_process", "lateral_movement", "privilege_escalation"}:
        candidates.append(
            {
                "action_title": f"Inspect running processes, scheduled tasks & privilege grants on {host}",
                "action_type": "examine_suspicious_processes",
                "reason": "Identify persistence mechanisms, encoded scripts, or unauthorized elevation artifacts.",
                "supporting_evidence": f"Execution/privilege indicators mapped to {', '.join(sorted(mitre_ids)) or incident.category}.",
                "expected_outcome": "Surfaces malicious binaries or parent-child process chains for forensic preservation.",
                "risk_level": "low",
                "requires_approval": True,
            }
        )
        candidates.append(
            {
                "action_title": f"Isolate endpoint {host} via authorized EDR integration",
                "action_type": "endpoint_isolation",
                "reason": "Contains suspected post-exploitation or lateral movement while preserving volatile memory.",
                "supporting_evidence": f"Endpoint '{host}' involved in {incident.category}.",
                "expected_outcome": "Cuts lateral spread while maintaining forensic management channel.",
                "risk_level": "high",
                "requires_approval": True,
            }
        )

    if incident.category == "web_attack" or "T1190" in mitre_ids:
        candidates.append(
            {
                "action_title": f"Deploy WAF virtual patch & inspect application logs for probes from {src_ip}",
                "action_type": "waf_rule_and_patch_review",
                "reason": "Blocks SQLi/XSS/Path Traversal vectors and verifies whether backend queries executed.",
                "supporting_evidence": f"Web exploit probe patterns observed from {src_ip} (MITRE T1190).",
                "expected_outcome": "Eliminates automated exploit probe exposure and confirms patch status.",
                "risk_level": "low",
                "requires_approval": True,
            }
        )

    # Enrich with historical outcomes and save
    saved: list[RemediationAction] = []
    for cand in candidates:
        hist_summary, _boost = _historical_outcome_summary(
            cand["action_type"], correlated_matches, recalled_memories
        )
        if cand["action_type"] in existing:
            rec = existing[cand["action_type"]]
            if hist_summary and not rec.historical_basis:
                rec.historical_basis = hist_summary
            saved.append(rec)
            continue

        rec = RemediationAction(
            organization_id=incident.organization_id,
            incident_id=incident.id,
            action_title=cand["action_title"],
            action_type=cand["action_type"],
            reason=cand["reason"],
            supporting_evidence=cand["supporting_evidence"],
            historical_basis=hist_summary or "No prior recorded outcome for this action type in current history.",
            expected_outcome=cand["expected_outcome"],
            risk_level=cand["risk_level"],
            requires_approval=cand["requires_approval"],
            execution_mode="read_only_advisory",
            approval_status="pending_review",
        )
        db.add(rec)
        saved.append(rec)

    db.commit()
    for rec in saved:
        db.refresh(rec)
    return saved
