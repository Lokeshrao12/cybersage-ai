"""Autonomous AI Incident Investigation Agent & Interactive SOC Assistant."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.agents.llm_service import LLMService
from app.correlation.correlation_engine import correlate_incident
from app.investigation.rca_engine import analyze_root_cause
from app.memory.hindsight_service import HindsightMemoryService
from app.models.entities import (
    Alert,
    AttackTechnique,
    Incident,
    IncidentEvent,
    IndicatorOfCompromise,
    Investigation,
    InvestigationStep,
    Organization,
    SecurityEvent,
)
from app.remediation.remediation_engine import generate_remediation_recommendations

INVESTIGATION_SYSTEM_PROMPT = """You are CyberSage AI, a senior autonomous SOC investigation agent.
Analyze the provided current evidence, Hindsight historical memories, and deterministic correlation matches.
Return a strict JSON object with keys:
- "incident_summary": string
- "attack_pattern": string
- "possible_root_cause": string (explicitly frame as evidence-backed hypothesis, never unproven fact)
- "historical_comparison": {"similarities": [string], "differences": [string], "avoided_blind_reuse_notes": string}
- "investigation_recommendations": [{"step": string, "basis": "current_evidence" | "historical_memory", "priority": "high" | "medium" | "low"}]
- "uncertainty_and_limitations": [string]
Never invent historical incidents or memory IDs that were not provided in the input payload."""


def _deterministic_report_fallback(payload: dict[str, Any]) -> dict[str, Any]:
    inc = payload["incident"]
    recalled = payload.get("recalled_memories", [])
    corr = payload.get("correlated_matches", [])
    rca = payload.get("rca", {})

    top_hyp = (rca.get("root_cause_hypotheses") or [{}])[0]
    similarities: list[str] = []
    differences: list[str] = []
    for match in corr[:3]:
        similarities.extend(match.get("shared_indicators", [])[:4])
        differences.extend(match.get("different_indicators", [])[:4])

    inv_recs = [
        {
            "step": f"Validate timeline of {payload.get('event_count', 0)} linked event(s) for {inc.get('affected_username') or 'affected account'} and IP {inc.get('primary_source_ip') or 'unknown'}.",
            "basis": "current_evidence",
            "priority": "high",
        },
        {
            "step": "Inspect authentication outcome transitions (failures vs subsequent successes) and host process creation logs.",
            "basis": "current_evidence",
            "priority": "high",
        },
    ]
    if recalled or corr:
        inv_recs.append(
            {
                "step": f"Cross-check against {len(recalled)} recalled Hindsight memory item(s) and {len(corr)} correlated incident(s) before applying containment.",
                "basis": "historical_memory",
                "priority": "high",
            }
        )
        for match in corr[:2]:
            for f_rem in match.get("failed_remediations", [])[:1]:
                inv_recs.append(
                    {
                        "step": f"Avoid repeating previously ineffective action '{f_rem.get('action_title')}' from {match['incident_code']}: {f_rem.get('notes', '')}",
                        "basis": "historical_memory",
                        "priority": "medium",
                    }
                )

    avoidance_note = (
        "Compared current indicators against historical matches to highlight differing hosts/IPs/usernames rather than copying prior conclusions."
        if differences
        else "No divergent historical indicators identified; evaluate current evidence independently."
    )

    return {
        "incident_summary": (
            f"Incident {inc['incident_code']} ({inc['title']}) classified at {inc['severity'].upper()} severity "
            f"across {payload.get('event_count', 0)} event(s) and {payload.get('alert_count', 0)} alert(s)."
        ),
        "attack_pattern": (
            f"Category '{inc['category']}' with MITRE techniques: "
            + (", ".join(t["technique_id"] for t in payload.get("mitre_techniques", [])) or "pending confirmation")
        ),
        "possible_root_cause": top_hyp.get(
            "hypothesis",
            "Insufficient evidence to confirm root cause; treated as preliminary hypothesis.",
        ),
        "historical_comparison": {
            "similarities": sorted(set(similarities)),
            "differences": sorted(set(differences)),
            "avoided_blind_reuse_notes": avoidance_note,
        },
        "investigation_recommendations": inv_recs,
        "uncertainty_and_limitations": [
            rca.get("uncertainty_note", "Root cause remains an analytical hypothesis until confirmed by analyst."),
            *(
                ["No prior Hindsight memories matched; recommendations rely solely on current evidence."]
                if not recalled
                else []
            ),
        ],
    }


class InvestigationAgent:
    """Orchestrates the 13-step autonomous incident investigation workflow with Hindsight."""

    def __init__(self) -> None:
        self.memory = HindsightMemoryService()
        self.llm = LLMService()

    async def investigate(
        self,
        db: Session,
        *,
        organization: Organization,
        incident: Incident,
        triggered_by_id: str | None = None,
        use_hindsight: bool = True,
        include_baseline_comparison: bool = True,
    ) -> Investigation:
        t_start = time.perf_counter()
        incident.status = "investigating"
        db.commit()

        steps_log: list[dict[str, Any]] = []

        def _add_step(name: str, basis: str, detail: str, artifacts: dict[str, Any] | None = None) -> None:
            steps_log.append(
                {
                    "step_order": len(steps_log) + 1,
                    "step_name": name,
                    "source_basis": basis,
                    "detail": detail,
                    "artifacts": artifacts or {},
                }
            )

        # Steps 1-4: Gather alerts, events, sequence, and IOCs
        alerts = db.query(Alert).filter(Alert.incident_id == incident.id).all()
        events = (
            db.query(SecurityEvent)
            .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
            .filter(IncidentEvent.incident_id == incident.id)
            .order_by(SecurityEvent.timestamp.asc())
            .all()
        )
        iocs = db.query(IndicatorOfCompromise).filter(IndicatorOfCompromise.incident_id == incident.id).all()
        mitre = db.query(AttackTechnique).filter(AttackTechnique.incident_id == incident.id).all()

        _add_step(
            "Retrieve Associated Alerts & Events",
            "current_evidence",
            f"Loaded {len(alerts)} alert(s) and {len(events)} normalized security event(s) for {incident.incident_code}.",
            {"alert_ids": [a.id for a in alerts], "event_ids": [e.id for e in events[:30]]},
        )

        _add_step(
            "Extract Indicators of Compromise",
            "current_evidence",
            f"Extracted {len(iocs)} IOC(s) and {len(mitre)} MITRE ATT&CK mapping(s).",
            {
                "iocs": [{"type": i.ioc_type, "value": i.value, "reputation": i.reputation} for i in iocs],
                "mitre": [m.technique_id for m in mitre],
            },
        )

        # Step 5: Query Hindsight Persistent Memory
        recalled_dicts: list[dict[str, Any]] = []
        memory_health: dict[str, Any] = {"mode": self.memory.mode, "available": False, "errors": {}}
        if use_hindsight:
            recall_query = (
                f"Incident category {incident.category} title {incident.title} "
                f"source_ip {incident.primary_source_ip or ''} "
                f"username {incident.affected_username or ''} "
                f"mitre {' '.join(m.technique_id for m in mitre)} "
                f"iocs {' '.join(i.value for i in iocs)}"
            ).strip()
            recalled_items, memory_health = await self.memory.recall(
                db,
                organization_id=organization.id,
                org_prefix=organization.hindsight_bank_prefix,
                query=recall_query,
                categories=[
                    "incident_memory",
                    "threat_pattern_memory",
                    "investigation_memory",
                    "remediation_memory",
                    "analyst_feedback_memory",
                ],
                incident_id=incident.id,
            )
            recalled_dicts = [
                {
                    "id": r.id,
                    "category": r.category,
                    "bank_id": r.bank_id,
                    "score": r.score,
                    "text": r.text,
                    "occurred_at": r.occurred_at,
                    "tags": r.tags,
                    "metadata": r.metadata,
                    "memory_mode": r.memory_mode,
                }
                for r in recalled_items
            ]
            _add_step(
                "Recall Historical Knowledge from Hindsight",
                "historical_memory",
                (
                    f"Recalled {len(recalled_dicts)} historical memory item(s) across Hindsight banks (mode: {memory_health.get('mode')})."
                    if memory_health.get("available")
                    else f"Hindsight recall unavailable ({memory_health.get('errors')}); continuing with current evidence only."
                ),
                {"memory_health": memory_health, "recalled_count": len(recalled_dicts)},
            )
        else:
            _add_step(
                "Hindsight Recall Skipped (Baseline Mode)",
                "current_evidence",
                "Investigation executed without historical Hindsight memory for baseline comparison.",
            )

        # Step 6-7: Deterministic Historical Correlation
        correlated_matches = correlate_incident(db, target_incident=incident, min_score=0.15, limit=5) if use_hindsight else []
        _add_step(
            "Correlate Against Historical Incidents",
            "historical_memory" if correlated_matches else "current_evidence",
            f"Deterministic correlation found {len(correlated_matches)} similar historical incident(s).",
            {"top_matches": [{"incident_code": m["incident_code"], "score": m["similarity_score"]} for m in correlated_matches]},
        )

        # Step 8-9: Root Cause Analysis & Timeline Reconstruction
        rca_result = analyze_root_cause(
            db,
            incident=incident,
            correlated_matches=correlated_matches,
            recalled_memories=recalled_dicts,
        )
        _add_step(
            "Root Cause Analysis & Attack Timeline",
            "current_evidence",
            f"Reconstructed {len(rca_result['timeline'])} timeline entries and {len(rca_result['root_cause_hypotheses'])} evidence-backed hypothesis/es.",
            {"hypotheses_count": len(rca_result["root_cause_hypotheses"])},
        )

        # Step 10: LLM Synthesis (with strict evidence/memory separation)
        llm_input = {
            "incident": {
                "incident_code": incident.incident_code,
                "title": incident.title,
                "severity": incident.severity,
                "category": incident.category,
                "primary_source_ip": incident.primary_source_ip,
                "primary_destination_ip": incident.primary_destination_ip,
                "affected_username": incident.affected_username,
                "affected_host": incident.affected_host,
                "confidence": incident.confidence,
            },
            "event_count": len(events),
            "alert_count": len(alerts),
            "observed_indicators": [{"type": i.ioc_type, "value": i.value, "reputation": i.reputation} for i in iocs],
            "mitre_techniques": rca_result["mitre_techniques"],
            "rca": rca_result,
            "recalled_memories": recalled_dicts[:8],
            "correlated_matches": correlated_matches[:4],
        }
        llm_synthesis, llm_mode, llm_warning = await self.llm.complete_json(
            system_prompt=INVESTIGATION_SYSTEM_PROMPT,
            user_payload=llm_input,
            fallback_builder=_deterministic_report_fallback,
        )

        # Baseline-without-memory snapshot for transparent comparison in UI
        baseline_snapshot: dict[str, Any] | None = None
        if include_baseline_comparison:
            baseline_rca = analyze_root_cause(db, incident=incident, correlated_matches=[], recalled_memories=[])
            baseline_payload = {
                **llm_input,
                "recalled_memories": [],
                "correlated_matches": [],
                "rca": baseline_rca,
            }
            baseline_synth = _deterministic_report_fallback(baseline_payload)
            baseline_snapshot = {
                "incident_summary": baseline_synth["incident_summary"],
                "possible_root_cause": baseline_synth["possible_root_cause"],
                "investigation_recommendations": baseline_synth["investigation_recommendations"],
                "historical_matches_count": 0,
                "recalled_memories_count": 0,
                "context_awareness": "Stateless (current batch evidence only; no prior attack pattern or remediation outcome context).",
            }

        # Step 11: Read-only Contextual Remediation Recommendations
        remediations = generate_remediation_recommendations(
            db,
            incident=incident,
            correlated_matches=correlated_matches,
            recalled_memories=recalled_dicts,
        )
        _add_step(
            "Generate Read-Only Remediation Recommendations",
            "historical_memory" if (recalled_dicts or correlated_matches) else "current_evidence",
            f"Generated {len(remediations)} read-only advisory remediation recommendation(s) requiring analyst authorization.",
            {"remediation_ids": [r.id for r in remediations]},
        )

        # Update incident summary & root cause hypothesis
        incident.summary = llm_synthesis.get("incident_summary", incident.summary)
        if not incident.root_cause:
            incident.root_cause = llm_synthesis.get("possible_root_cause")

        # Step 13: Retain Investigation Findings in Hindsight
        retain_status: dict[str, Any] = {"retained": False, "details": []}
        if use_hindsight:
            incident_memory_text = (
                f"Incident {incident.incident_code} ({incident.title}) detected on {incident.detected_at.isoformat()}. "
                f"Severity: {incident.severity}. Category: {incident.category}. "
                f"Source IP: {incident.primary_source_ip or 'n/a'}, Destination IP: {incident.primary_destination_ip or 'n/a'}, "
                f"Username: {incident.affected_username or 'n/a'}, Host: {incident.affected_host or 'n/a'}. "
                f"MITRE: {', '.join(t['technique_id'] for t in rca_result['mitre_techniques']) or 'none'}. "
                f"Root cause hypothesis: {llm_synthesis.get('possible_root_cause', '')}."
            )
            r_inc = await self.memory.retain(
                db,
                organization_id=organization.id,
                org_prefix=organization.hindsight_bank_prefix,
                category="incident_memory",
                content=incident_memory_text,
                incident_id=incident.id,
                context=f"Incident investigation {incident.incident_code}",
                tags=[incident.category, incident.severity, *(t["technique_id"] for t in rca_result["mitre_techniques"])],
                metadata={
                    "incident_code": incident.incident_code,
                    "source_ip": incident.primary_source_ip or "",
                    "username": incident.affected_username or "",
                    "category": incident.category,
                },
                timestamp=incident.detected_at,
            )

            pattern_text = (
                f"Threat Pattern for {incident.incident_code}: {llm_synthesis.get('attack_pattern', incident.category)}. "
                f"Progression: {' -> '.join(rca_result['attack_progression'])}. "
                f"Observed IOCs: {', '.join(f'{i.ioc_type}={i.value}' for i in iocs)}."
            )
            r_pat = await self.memory.retain(
                db,
                organization_id=organization.id,
                org_prefix=organization.hindsight_bank_prefix,
                category="threat_pattern_memory",
                content=pattern_text,
                incident_id=incident.id,
                context="Attack pattern synthesis",
                tags=[incident.category, *(t["technique_id"] for t in rca_result["mitre_techniques"])],
                metadata={"incident_code": incident.incident_code, "category": incident.category},
                timestamp=incident.detected_at,
            )

            inv_text = (
                f"Investigation workflow for {incident.incident_code}: "
                f"Recalled {len(recalled_dicts)} prior memories, correlated {len(correlated_matches)} similar incident(s). "
                f"Recommended {len(remediations)} read-only remediations: "
                + "; ".join(r.action_title for r in remediations[:4])
            )
            r_inv = await self.memory.retain(
                db,
                organization_id=organization.id,
                org_prefix=organization.hindsight_bank_prefix,
                category="investigation_memory",
                content=inv_text,
                incident_id=incident.id,
                context="Investigation workflow summary",
                tags=["investigation", incident.category],
                metadata={"incident_code": incident.incident_code},
                timestamp=datetime.now(UTC),
            )

            retain_results = [r_inc, r_pat, r_inv]
            any_success = any(r.success for r in retain_results)
            retain_status = {
                "retained": any_success,
                "memory_mode": self.memory.mode,
                "details": [
                    {
                        "category": r.category,
                        "bank_id": r.bank_id,
                        "success": r.success,
                        "deduplicated": r.deduplicated,
                        "operation_id": r.operation_id,
                        "document_id": r.document_id,
                        "error": r.error,
                    }
                    for r in retain_results
                ],
            }
            _add_step(
                "Retain Investigation Knowledge in Hindsight",
                "historical_memory",
                (
                    f"Retained validated findings in Hindsight across 3 memory banks ({self.memory.mode})."
                    if any_success
                    else "Hindsight retain did not succeed; incident remains recorded in PostgreSQL without claiming memory retention."
                ),
                retain_status,
            )

        elapsed_ms = max(1, int((time.perf_counter() - t_start) * 1000))

        structured_report = {
            "incident_summary": llm_synthesis.get("incident_summary"),
            "severity": incident.severity,
            "confidence": incident.confidence,
            "observed_indicators": [{"type": i.ioc_type, "value": i.value, "reputation": i.reputation, "confidence": i.confidence} for i in iocs],
            "historical_matches": correlated_matches,
            "attack_pattern": llm_synthesis.get("attack_pattern"),
            "possible_root_cause": llm_synthesis.get("possible_root_cause"),
            "historical_comparison": llm_synthesis.get("historical_comparison"),
            "mitre_techniques": rca_result["mitre_techniques"],
            "investigation_recommendations": llm_synthesis.get("investigation_recommendations", []),
            "remediation_recommendations": [
                {
                    "id": r.id,
                    "action_title": r.action_title,
                    "action_type": r.action_type,
                    "reason": r.reason,
                    "supporting_evidence": r.supporting_evidence,
                    "historical_basis": r.historical_basis,
                    "expected_outcome": r.expected_outcome,
                    "risk_level": r.risk_level,
                    "requires_approval": r.requires_approval,
                    "execution_mode": r.execution_mode,
                    "approval_status": r.approval_status,
                }
                for r in remediations
            ],
            "evidence_references": {
                "alert_ids": [a.id for a in alerts],
                "event_ids": [e.id for e in events],
                "timeline": rca_result["timeline"],
            },
            "memory_references": {
                "memory_mode": self.memory.mode,
                "hindsight_available": memory_health.get("available", False),
                "recalled_items": recalled_dicts,
                "retain_status": retain_status,
            },
            "uncertainty_and_limitations": llm_synthesis.get("uncertainty_and_limitations", []),
            "llm_metadata": {"mode": llm_mode, "warning": llm_warning},
        }

        investigation = Investigation(
            organization_id=organization.id,
            incident_id=incident.id,
            triggered_by_id=triggered_by_id,
            status="completed",
            used_hindsight_memory=bool(use_hindsight and memory_health.get("available", False)),
            memory_mode=self.memory.mode,
            llm_mode=llm_mode,
            llm_model=self.llm.settings.GROQ_MODEL if "groq:" in llm_mode else llm_mode,
            recalled_memories_count=len(recalled_dicts),
            duration_ms=elapsed_ms,
            structured_report=structured_report,
            baseline_without_memory=baseline_snapshot,
            completed_at=datetime.now(UTC),
        )
        db.add(investigation)
        db.flush()

        for st in steps_log:
            db.add(
                InvestigationStep(
                    investigation_id=investigation.id,
                    step_order=st["step_order"],
                    step_name=st["step_name"],
                    source_basis=st["source_basis"],
                    status="completed",
                    detail=st["detail"],
                    artifacts=st["artifacts"],
                )
            )

        db.commit()
        db.refresh(investigation)
        return investigation
