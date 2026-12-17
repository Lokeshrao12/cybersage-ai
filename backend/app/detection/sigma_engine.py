"""YAML Sigma rule loader and evaluator for normalized security events."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from app.models.entities import SecurityEvent

logger = logging.getLogger(__name__)


@dataclass
class SigmaRule:
    id: str
    title: str
    description: str
    level: str
    status: str
    logsource: dict[str, Any]
    detection: dict[str, Any]
    tags: list[str] = field(default_factory=list)
    mitre_techniques: list[dict[str, str]] = field(default_factory=list)
    classification: str = "suspicious_indicator"
    confidence: float = 0.75


_MITRE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_MITRE_NAMES: dict[str, tuple[str, str]] = {
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.001": ("Password Guessing", "Credential Access"),
    "T1110.003": ("Password Spraying", "Credential Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.001": ("PowerShell", "Execution"),
    "T1059.004": ("Unix Shell", "Execution"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1136": ("Create Account", "Persistence"),
    "T1070": ("Indicator Removal", "Defense Evasion"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1046": ("Network Service Discovery", "Discovery"),
}


def _extract_mitre_from_tags(tags: list[str]) -> list[dict[str, str]]:
    techniques: list[dict[str, str]] = []
    seen: set[str] = set()
    for tag in tags:
        m = _MITRE_TAG_RE.match(str(tag).strip())
        if m:
            tid = m.group(1).upper()
            if tid not in seen:
                seen.add(tid)
                name, tactic = _MITRE_NAMES.get(tid, (f"MITRE Technique {tid}", "Unknown"))
                techniques.append({"technique_id": tid, "technique_name": name, "tactic": tactic})
    return techniques


def load_sigma_rules(rules_dir: str | Path) -> list[SigmaRule]:
    """Load and validate Sigma YAML rules from directory."""
    path = Path(rules_dir)
    if not path.exists():
        return []

    rules: list[SigmaRule] = []
    for yml_file in sorted(path.glob("*.yml")) + sorted(path.glob("*.yaml")):
        try:
            data = yaml.safe_load(yml_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or "detection" not in data:
                continue
            tags = [str(t) for t in data.get("tags", [])]
            level = str(data.get("level", "medium")).lower()
            confidence_map = {"critical": 0.9, "high": 0.82, "medium": 0.72, "low": 0.55, "informational": 0.4}
            rules.append(
                SigmaRule(
                    id=str(data.get("id") or yml_file.stem),
                    title=str(data.get("title") or yml_file.stem),
                    description=str(data.get("description") or ""),
                    level=level if level in {"critical", "high", "medium", "low", "info"} else "medium",
                    status=str(data.get("status", "experimental")),
                    logsource=data.get("logsource", {}) or {},
                    detection=data.get("detection", {}) or {},
                    tags=tags,
                    mitre_techniques=_extract_mitre_from_tags(tags),
                    classification=str(data.get("classification", "suspicious_indicator")),
                    confidence=float(data.get("confidence") or confidence_map.get(level, 0.7)),
                )
            )
        except Exception as exc:
            logger.warning("Failed to parse Sigma rule %s: %s", yml_file, exc)
    return rules


def _get_event_field(ev: SecurityEvent, field_name: str) -> Any:
    """Resolve a Sigma field name against normalized SecurityEvent attributes or raw_payload."""
    attr_map = {
        "EventID": ev.event_id,
        "event_id": ev.event_id,
        "source_format": ev.source_format,
        "event_category": ev.event_category,
        "category": ev.event_category,
        "source_ip": ev.source_ip,
        "destination_ip": ev.destination_ip,
        "destination_port": ev.destination_port,
        "username": ev.username,
        "User": ev.username,
        "TargetUserName": ev.username,
        "process_name": ev.process_name,
        "Image": ev.process_name,
        "action": ev.action,
        "outcome": ev.outcome,
        "description": ev.description,
        "CommandLine": (ev.raw_payload or {}).get("CommandLine") or ev.description,
        "path": (ev.raw_payload or {}).get("path"),
        "user_agent": (ev.raw_payload or {}).get("user_agent"),
        "status_code": (ev.raw_payload or {}).get("status_code"),
    }
    if field_name in attr_map and attr_map[field_name] is not None:
        return attr_map[field_name]
    if hasattr(ev, field_name):
        return getattr(ev, field_name)
    if isinstance(ev.raw_payload, dict) and field_name in ev.raw_payload:
        return ev.raw_payload[field_name]
    return None


def _match_value(actual: Any, expected: Any, modifier: str | None) -> bool:
    if actual is None:
        return False
    actual_str = str(actual)
    actual_low = actual_str.lower()
    expected_items = expected if isinstance(expected, list) else [expected]

    for item in expected_items:
        exp_str = str(item)
        exp_low = exp_str.lower()
        if modifier == "contains":
            if exp_low in actual_low:
                return True
        elif modifier == "startswith":
            if actual_low.startswith(exp_low):
                return True
        elif modifier == "endswith":
            if actual_low.endswith(exp_low):
                return True
        elif modifier == "re":
            if re.search(exp_str, actual_str, re.IGNORECASE):
                return True
        else:
            if actual_low == exp_low:
                return True
    return False


def _match_selection(ev: SecurityEvent, selection: Any) -> bool:
    if isinstance(selection, list):
        return any(_match_selection(ev, sub) for sub in selection)
    if not isinstance(selection, dict):
        return False

    for key, expected in selection.items():
        if "|" in key:
            field_name, modifier = key.split("|", 1)
            modifiers = modifier.split("|")
            # Handle Sigma "|contains|all"
            if "all" in modifiers and isinstance(expected, list):
                base_mod = next((m for m in modifiers if m != "all"), None)
                actual = _get_event_field(ev, field_name)
                if not all(_match_value(actual, item, base_mod) for item in expected):
                    return False
                continue
            mod = modifiers[0]
        else:
            field_name, mod = key, None

        actual = _get_event_field(ev, field_name)
        if not _match_value(actual, expected, mod):
            return False
    return True


def evaluate_sigma_rule(rule: SigmaRule, events: list[SecurityEvent]) -> list[tuple[SigmaRule, list[SecurityEvent]]]:
    """Evaluate a Sigma rule against a batch of normalized events."""
    # Filter by logsource product/category if specified
    ls_product = rule.logsource.get("product")
    ls_category = rule.logsource.get("category")

    candidate_events: list[SecurityEvent] = []
    for ev in events:
        if ls_product and ls_product != ev.source_format:
            # Allow linux_auth for product=linux
            if not (ls_product == "linux" and ev.source_format == "linux_auth"):
                continue
        if ls_category and ls_category != ev.event_category:
            continue
        candidate_events.append(ev)

    if not candidate_events:
        return []

    detection = rule.detection
    condition = str(detection.get("condition", "selection")).strip()
    sel_names = [k for k in detection.keys() if k not in {"condition", "timeframe"}]

    matched_events: list[SecurityEvent] = []
    for ev in candidate_events:
        results = {name: _match_selection(ev, detection[name]) for name in sel_names}
        # Support basic Sigma conditions: "selection", "sel1 and sel2", "sel1 or sel2", "sel1 and not filter"
        if condition in results:
            ok = results[condition]
        else:
            expr = condition
            # Replace "not <name>" and "<name>" safely using token lookup
            ok = _eval_condition_expr(expr, results)
        if ok:
            matched_events.append(ev)

    if not matched_events:
        return []

    # Check optional count threshold e.g. threshold: 5 in rule detection or condition
    threshold = int(detection.get("threshold", 1) or 1)
    if len(matched_events) < threshold:
        return []

    return [(rule, matched_events)]


def _eval_condition_expr(expr: str, results: dict[str, bool]) -> bool:
    """Safely evaluate boolean Sigma condition expressions without eval()."""
    tokens = re.findall(r"\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_]+", expr)
    pos = 0

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and tokens[pos] == "or":
            pos += 1
            val = val or parse_and()
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_not()
        while pos < len(tokens) and tokens[pos] == "and":
            pos += 1
            val = val and parse_not()
        return val

    def parse_not() -> bool:
        nonlocal pos
        if pos < len(tokens) and tokens[pos] == "not":
            pos += 1
            return not parse_not()
        return parse_primary()

    def parse_primary() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            return False
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                pos += 1
            return val
        pos += 1
        return bool(results.get(tok, False))

    return parse_or()
