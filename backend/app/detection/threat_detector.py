"""Intelligent Threat Detection Engine combining Sigma rules, behavioral correlation, and IOC feeds."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.detection.sigma_engine import evaluate_sigma_rule, load_sigma_rules
from app.models.entities import (
    Alert,
    AttackTechnique,
    Incident,
    IncidentEvent,
    IndicatorOfCompromise,
    SecurityEvent,
)

# Built-in synthetic threat intelligence IOCs (RFC 5737 / TEST-NET / clearly synthetic ranges)
BUILTIN_MALICIOUS_IPS: dict[str, dict[str, Any]] = {
    "198.51.100.44": {"threat_actor": "SYNTH-APT-CRED", "feed": "CyberSage Synthetic Threat Feed", "reputation": "malicious", "confidence": 0.92},
    "203.0.113.77": {"threat_actor": "SYNTH-BOTNET-07", "feed": "CyberSage Synthetic Threat Feed", "reputation": "malicious", "confidence": 0.90},
    "198.51.100.89": {"threat_actor": "SYNTH-WEB-SCANNER", "feed": "CyberSage Synthetic Threat Feed", "reputation": "malicious", "confidence": 0.88},
    "192.0.2.150": {"threat_actor": "SYNTH-LATERAL-C2", "feed": "CyberSage Synthetic Threat Feed", "reputation": "malicious", "confidence": 0.91},
}

SUSPICIOUS_WEB_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("SQL Injection Attempt", re.compile(r"(\bunion\s+select\b|'\s*or\s+1\s*=\s*1|--\s*$|\bsleep\(\d+\))", re.I), "T1190"),
    ("Path Traversal Attempt", re.compile(r"(\.\./\.\./|/etc/passwd|/etc/shadow|boot\.ini)", re.I), "T1190"),
    ("XSS Probe", re.compile(r"(<script|onerror\s*=|javascript:)", re.I), "T1190"),
    ("Automated Web Scanner", re.compile(r"(sqlmap|nikto|nuclei|gobuster|dirbuster|masscan)", re.I), "T1046"),
]

SUSPICIOUS_PROC_RE = re.compile(
    r"(powershell.*(-enc|-encodedcommand|frombase64string)|mimikatz|certutil.*-urlcache|nc\s+-e|bash\s+-i|/dev/tcp|whoami\s*/priv)",
    re.I,
)


def _next_incident_code(db: Session, organization_id: str) -> str:
    count = db.query(Incident).filter(Incident.organization_id == organization_id).count()
    return f"INC-{2026}-{count + 1:04d}"


def _load_external_threat_feed() -> dict[str, dict[str, Any]]:
    feed = dict(BUILTIN_MALICIOUS_IPS)
    settings = get_settings()
    feed_path = Path(settings.SAMPLE_DATA_DIR) / "threat_intel_iocs.json"
    if feed_path.exists():
        try:
            data = json.loads(feed_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for ip, info in data.items():
                    feed[str(ip)] = info
        except Exception:
            pass
    return feed


def _severity_rank(sev: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(sev, 0)


def _attach_or_create_incident(
    db: Session,
    *,
    organization_id: str,
    alert: Alert,
    events: list[SecurityEvent],
) -> Incident | None:
    """Group related alerts into an open/investigating incident or create a new one."""
    # Look for an existing open/investigating incident sharing source_ip + category or username + category
    existing: Incident | None = None
    candidates = (
        db.query(Incident)
        .filter(
            Incident.organization_id == organization_id,
            Incident.status.in_(["open", "investigating"]),
        )
        .order_by(Incident.created_at.desc())
        .all()
    )
    for inc in candidates:
        same_ip = alert.source_ip and inc.primary_source_ip == alert.source_ip
        same_user = alert.username and inc.affected_username == alert.username
        if (same_ip or same_user) and inc.category == alert.event_category:
            existing = inc
            break

    if existing is None:
        inc_sev = alert.severity if alert.severity in {"critical", "high", "medium", "low"} else "medium"
        existing = Incident(
            organization_id=organization_id,
            incident_code=_next_incident_code(db, organization_id),
            title=alert.title,
            summary=f"Detected via {alert.detection_rule} ({alert.classification.replace('_', ' ')}).",
            severity=inc_sev,
            status="open",
            category=alert.event_category,
            primary_source_ip=alert.source_ip,
            primary_destination_ip=alert.destination_ip,
            affected_username=alert.username,
            affected_host=next((e.hostname for e in events if e.hostname), None),
            confidence=alert.confidence,
            detected_at=alert.timestamp,
        )
        db.add(existing)
        db.flush()
        created = True
    else:
        if _severity_rank(alert.severity) > _severity_rank(existing.severity):
            existing.severity = alert.severity if alert.severity in {"critical", "high", "medium", "low"} else existing.severity
        existing.confidence = max(existing.confidence, alert.confidence)
        created = False

    alert.incident_id = existing.id

    # Link events safely
    existing_event_ids = {
        row[0]
        for row in db.query(IncidentEvent.event_id).filter(IncidentEvent.incident_id == existing.id).all()
    }
    for ev in events:
        if ev.id not in existing_event_ids:
            db.add(IncidentEvent(incident_id=existing.id, event_id=ev.id, relevance_role="triggering_event"))
            existing_event_ids.add(ev.id)

    # Extract IOCs safely
    existing_iocs = {
        (row[0], row[1])
        for row in db.query(IndicatorOfCompromise.ioc_type, IndicatorOfCompromise.value)
        .filter(IndicatorOfCompromise.incident_id == existing.id)
        .all()
    }
    threat_feed = _load_external_threat_feed()
    for ioc_type, val in [
        ("ip_address", alert.source_ip),
        ("destination_ip", alert.destination_ip),
        ("username", alert.username),
    ]:
        if val and (ioc_type, val) not in existing_iocs:
            feed_match = threat_feed.get(val) if ioc_type == "ip_address" else None
            db.add(
                IndicatorOfCompromise(
                    organization_id=organization_id,
                    incident_id=existing.id,
                    ioc_type=ioc_type,
                    value=val,
                    reputation=feed_match["reputation"] if feed_match else ("suspicious" if alert.confidence >= 0.7 else "observed"),
                    confidence=feed_match["confidence"] if feed_match else alert.confidence,
                    enrichment=feed_match or {"source": alert.detection_rule},
                )
            )
            existing_iocs.add((ioc_type, val))

    # Persist MITRE ATT&CK mappings
    existing_mitre = {
        row[0]
        for row in db.query(AttackTechnique.technique_id)
        .filter(AttackTechnique.incident_id == existing.id)
        .all()
    }
    for tech in alert.mitre_techniques or []:
        tid = tech.get("technique_id")
        if tid and tid not in existing_mitre:
            db.add(
                AttackTechnique(
                    incident_id=existing.id,
                    technique_id=tid,
                    technique_name=tech.get("technique_name", tid),
                    tactic=tech.get("tactic", "Unknown"),
                    confidence=alert.confidence,
                    evidence_summary=f"Observed by rule {alert.detection_rule} across {len(events)} event(s).",
                )
            )
            existing_mitre.add(tid)

    return existing if created else None


def analyze_events_for_threats(
    db: Session,
    *,
    organization_id: str,
    events: list[SecurityEvent],
) -> tuple[list[Alert], list[Incident]]:
    """Run Sigma rules and behavioral threat detection over newly ingested events."""
    if not events:
        return [], []

    settings = get_settings()
    threat_feed = _load_external_threat_feed()
    generated_alerts: list[Alert] = []
    created_incidents: list[Incident] = []

    def _emit_alert(
        *,
        title: str,
        category: str,
        severity: str,
        rule_name: str,
        rule_source: str,
        classification: str,
        confidence: float,
        matched_events: list[SecurityEvent],
        mitre: list[dict[str, str]],
        evidence_details: dict[str, Any],
    ) -> None:
        primary = matched_events[0]
        alert = Alert(
            organization_id=organization_id,
            timestamp=max(e.timestamp for e in matched_events),
            source_ip=primary.source_ip or next((e.source_ip for e in matched_events if e.source_ip), None),
            destination_ip=primary.destination_ip or next((e.destination_ip for e in matched_events if e.destination_ip), None),
            username=primary.username or next((e.username for e in matched_events if e.username), None),
            event_category=category,
            severity=severity,
            status="open",
            title=title,
            detection_rule=rule_name,
            rule_source=rule_source,
            classification=classification,
            confidence=round(min(max(confidence, 0.0), 1.0), 2),
            mitre_techniques=mitre,
            evidence={
                "classification": classification,
                "confirmed_facts": evidence_details.get("confirmed_facts", []),
                "suspicious_indicators": evidence_details.get("suspicious_indicators", []),
                "hypotheses": evidence_details.get("hypotheses", []),
                "event_ids": [e.id for e in matched_events[:50]],
                "event_count": len(matched_events),
            },
        )
        db.add(alert)
        db.flush()
        new_inc = _attach_or_create_incident(db, organization_id=organization_id, alert=alert, events=matched_events)
        if new_inc is not None:
            created_incidents.append(new_inc)
        generated_alerts.append(alert)

    # 1. Behavioral Rule: Brute-Force / Repeated Failed Logins grouped by source_ip
    failed_by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
    success_by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
    for ev in events:
        if ev.event_category == "authentication" and ev.source_ip:
            if ev.outcome == "failure" or ev.event_id in {"4625", "SSH_AUTH_FAIL"}:
                failed_by_ip[ev.source_ip].append(ev)
            elif ev.outcome == "success" or ev.event_id in {"4624", "SSH_AUTH_SUCCESS"}:
                success_by_ip[ev.source_ip].append(ev)

    for src_ip, fail_evs in failed_by_ip.items():
        if len(fail_evs) >= 5:
            usernames = sorted({e.username for e in fail_evs if e.username})
            has_followup_success = bool(success_by_ip.get(src_ip))
            combined = fail_evs + success_by_ip.get(src_ip, [])
            is_known_bad = src_ip in threat_feed

            if has_followup_success:
                _emit_alert(
                    title=f"Brute-Force Followed by Successful Login from {src_ip}",
                    category="brute_force_compromise",
                    severity="critical",
                    rule_name="behavioral_bruteforce_then_success",
                    rule_source="behavioral",
                    classification="confirmed_evidence" if is_known_bad else "suspicious_indicator",
                    confidence=0.93 if is_known_bad else 0.88,
                    matched_events=combined,
                    mitre=[
                        {"technique_id": "T1110.001", "technique_name": "Password Guessing", "tactic": "Credential Access"},
                        {"technique_id": "T1078", "technique_name": "Valid Accounts", "tactic": "Initial Access"},
                    ],
                    evidence_details={
                        "confirmed_facts": [
                            f"{len(fail_evs)} failed authentication events recorded from {src_ip}.",
                            f"Subsequent successful authentication observed from {src_ip} for user(s): {', '.join(usernames) or 'unknown'}.",
                        ],
                        "suspicious_indicators": [
                            f"Rapid authentication failure burst preceding a successful login.",
                            *(["Source IP matches known synthetic threat feed."] if is_known_bad else []),
                        ],
                        "hypotheses": [
                            "Potential credential compromise via password guessing; verify whether the successful login was legitimate."
                        ],
                    },
                )
            else:
                _emit_alert(
                    title=f"Potential Brute-Force Authentication Attack from {src_ip}",
                    category="brute_force",
                    severity="high" if len(fail_evs) >= 8 or is_known_bad else "medium",
                    rule_name="behavioral_repeated_failed_logins",
                    rule_source="behavioral",
                    classification="suspicious_indicator",
                    confidence=0.86 if is_known_bad else 0.78,
                    matched_events=fail_evs,
                    mitre=[
                        {"technique_id": "T1110", "technique_name": "Brute Force", "tactic": "Credential Access"},
                    ],
                    evidence_details={
                        "confirmed_facts": [
                            f"{len(fail_evs)} failed authentication attempts from {src_ip} targeting account(s): {', '.join(usernames) or 'unknown'}."
                        ],
                        "suspicious_indicators": [
                            "Failure count exceeds brute-force threshold (>= 5 attempts).",
                        ],
                        "hypotheses": [
                            "Automated credential guessing or password spraying attempt; no successful login observed in this batch."
                        ],
                    },
                )

    # 2. Behavioral Rule: Known Malicious IP IOC Match (Confirmed Evidence)
    ioc_events_by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
    for ev in events:
        if ev.source_ip and ev.source_ip in threat_feed:
            ioc_events_by_ip[ev.source_ip].append(ev)

    for mal_ip, matched in ioc_events_by_ip.items():
        info = threat_feed[mal_ip]
        _emit_alert(
            title=f"Traffic/Activity from Known Malicious Indicator {mal_ip}",
            category="threat_intel_match",
            severity="high",
            rule_name="ioc_known_malicious_ip",
            rule_source="threat_intel",
            classification="confirmed_evidence",
            confidence=float(info.get("confidence", 0.9)),
            matched_events=matched,
            mitre=[{"technique_id": "T1078", "technique_name": "Valid Accounts", "tactic": "Initial Access"}],
            evidence_details={
                "confirmed_facts": [
                    f"Source IP {mal_ip} matched threat intelligence feed ({info.get('feed', 'Threat Feed')}, actor {info.get('threat_actor', 'N/A')}).",
                    f"Observed in {len(matched)} normalized event(s).",
                ],
                "suspicious_indicators": ["External actor interaction with enterprise boundary or identity plane."],
                "hypotheses": [],
            },
        )

    # 3. Behavioral Rule: Lateral Movement (multiple destination hosts or remote admin ports 445/3389/5985/22)
    lateral_by_src: dict[str, list[SecurityEvent]] = defaultdict(list)
    for ev in events:
        if ev.source_ip and ev.destination_ip and ev.source_ip != ev.destination_ip:
            if ev.destination_port in {22, 445, 3389, 5985, 5986} or (ev.event_id == "4624" and (ev.raw_payload or {}).get("LogonType") in {3, "3", 10, "10"}):
                lateral_by_src[ev.source_ip].append(ev)

    for src_ip, lat_evs in lateral_by_src.items():
        distinct_targets = {e.destination_ip for e in lat_evs if e.destination_ip}
        if len(distinct_targets) >= 3 or len(lat_evs) >= 4:
            _emit_alert(
                title=f"Potential Lateral Movement / Remote Service Probing from {src_ip}",
                category="lateral_movement",
                severity="high",
                rule_name="behavioral_lateral_movement_remote_services",
                rule_source="behavioral",
                classification="hypothesis" if len(distinct_targets) < 3 else "suspicious_indicator",
                confidence=0.79 if len(distinct_targets) >= 3 else 0.65,
                matched_events=lat_evs,
                mitre=[{"technique_id": "T1021", "technique_name": "Remote Services", "tactic": "Lateral Movement"}],
                evidence_details={
                    "confirmed_facts": [
                        f"{len(lat_evs)} remote service connection/auth events from {src_ip} across {len(distinct_targets)} destination host(s)."
                    ],
                    "suspicious_indicators": [
                        f"Targeted remote management ports: {sorted({e.destination_port for e in lat_evs if e.destination_port})}"
                    ],
                    "hypotheses": [
                        "Could represent lateral movement or authorized administrative scanning; verify host role and change tickets."
                    ],
                },
            )

    # 4. Behavioral Rule: Suspicious Web Requests (SQLi / XSS / Path Traversal / Scanners)
    web_attacks_by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
    web_attack_labels: dict[str, set[str]] = defaultdict(set)
    for ev in events:
        if ev.source_format == "webserver":
            target_text = f"{(ev.raw_payload or {}).get('path', '')} {(ev.raw_payload or {}).get('user_agent', '')} {ev.description}"
            for label, pat, _tid in SUSPICIOUS_WEB_PATTERNS:
                if pat.search(target_text):
                    key = ev.source_ip or "unknown"
                    web_attacks_by_ip[key].append(ev)
                    web_attack_labels[key].add(label)
                    break

    for src_ip, web_evs in web_attacks_by_ip.items():
        labels = sorted(web_attack_labels[src_ip])
        _emit_alert(
            title=f"Suspicious Web Application Probes ({', '.join(labels[:2])}) from {src_ip}",
            category="web_attack",
            severity="high" if any("SQL" in lb or "Traversal" in lb for lb in labels) else "medium",
            rule_name="behavioral_suspicious_web_requests",
            rule_source="behavioral",
            classification="suspicious_indicator",
            confidence=0.84,
            matched_events=web_evs,
            mitre=[{"technique_id": "T1190", "technique_name": "Exploit Public-Facing Application", "tactic": "Initial Access"}],
            evidence_details={
                "confirmed_facts": [f"Matched web exploit/probe signature(s): {', '.join(labels)} across {len(web_evs)} HTTP request(s)."],
                "suspicious_indicators": ["Malicious payload syntax detected in URI/query/User-Agent."],
                "hypotheses": ["Check HTTP response status codes and application logs to determine whether exploitation succeeded."],
            },
        )

    # 5. Sigma Rules Evaluation (from sigma_rules/*.yml)
    sigma_rules = load_sigma_rules(settings.SIGMA_RULES_DIR)
    for rule in sigma_rules:
        matches = evaluate_sigma_rule(rule, events)
        for matched_rule, matched_evs in matches:
            _emit_alert(
                title=matched_rule.title,
                category=matched_rule.logsource.get("category") or matched_evs[0].event_category,
                severity=matched_rule.level,
                rule_name=f"sigma:{matched_rule.id}",
                rule_source="sigma",
                classification=matched_rule.classification,
                confidence=matched_rule.confidence,
                matched_events=matched_evs,
                mitre=matched_rule.mitre_techniques,
                evidence_details={
                    "confirmed_facts": [
                        f"Sigma rule '{matched_rule.title}' matched {len(matched_evs)} normalized event(s).",
                        *(f"Sample: {e.description[:140]}" for e in matched_evs[:3]),
                    ],
                    "suspicious_indicators": [matched_rule.description] if matched_rule.description else [],
                    "hypotheses": ["Requires analyst verification against baseline authorized activity."],
                },
            )

    # 6. Suspicious Command/Process fallback if no Sigma rule already flagged those exact events
    flagged_event_ids = {eid for a in generated_alerts for eid in (a.evidence or {}).get("event_ids", [])}
    suspicious_procs = [
        e
        for e in events
        if e.id not in flagged_event_ids and SUSPICIOUS_PROC_RE.search(f"{e.process_name or ''} {e.description}")
    ]
    if suspicious_procs:
        _emit_alert(
            title="Suspicious Process or Encoded Command Execution",
            category="suspicious_process",
            severity="high",
            rule_name="behavioral_suspicious_process_cmdline",
            rule_source="behavioral",
            classification="suspicious_indicator",
            confidence=0.81,
            matched_events=suspicious_procs,
            mitre=[{"technique_id": "T1059", "technique_name": "Command and Scripting Interpreter", "tactic": "Execution"}],
            evidence_details={
                "confirmed_facts": [f"Detected suspicious process/command string in {len(suspicious_procs)} event(s)."],
                "suspicious_indicators": [suspicious_procs[0].description[:180]],
                "hypotheses": ["May indicate post-exploitation execution or administrative script; inspect parent process."],
            },
        )

    db.commit()
    for a in generated_alerts:
        db.refresh(a)
    for inc in created_incidents:
        db.refresh(inc)

    return generated_alerts, created_incidents
