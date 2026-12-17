"""Log Ingestion, Normalization, Deduplication, and Safe Parsing Engine."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from dateutil import parser as dateutil_parser
from sqlalchemy.orm import Session

from app.models.entities import SecurityEvent

ALLOWED_EXTENSIONS = {".log", ".txt", ".json", ".jsonl", ".ndjson", ".csv", ".syslog"}
MAX_LINE_LENGTH = 32768

# Regex patterns for standard cybersecurity log formats
APACHE_NGINX_RE = re.compile(
    r'^(?P<src_ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>.+?)(?:\s+HTTP/[^"]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

LINUX_AUTH_RE = re.compile(
    r'^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}T\S+))\s+'
    r'(?P<host>\S+)\s+(?P<proc>[^\[:]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.+)$'
)

SYSLOG_RFC3164_RE = re.compile(
    r'^(?:<\d+>)?(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}T\S+))\s+'
    r'(?P<host>\S+)\s+(?P<tag>[^\[:\s]+)(?:\[\d+\])?:\s+(?P<msg>.+)$'
)

IPV4_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
KV_RE = re.compile(r'([A-Za-z0-9_.-]+)=("[^"]*"|\S+)')


@dataclass
class NormalizedEventData:
    source_format: str
    timestamp: datetime
    event_category: str
    severity: str
    description: str
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    username: str | None = None
    hostname: str | None = None
    process_name: str | None = None
    event_id: str | None = None
    action: str | None = None
    outcome: str | None = None
    raw_payload: dict[str, Any] = field(default_factory=dict)
    is_malformed: bool = False


def _parse_timestamp(raw_ts: Any) -> datetime:
    if isinstance(raw_ts, datetime):
        return raw_ts.astimezone(UTC) if raw_ts.tzinfo else raw_ts.replace(tzinfo=UTC)
    if not raw_ts:
        return datetime.now(UTC)
    ts_str = str(raw_ts).strip()
    # Handle Apache format e.g. 16/Dec/2026:10:15:22 +0000
    if re.match(r"^\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}", ts_str):
        ts_str = ts_str.replace(":", " ", 1)
    dt = dateutil_parser.parse(ts_str, fuzzy=False)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt


def _safe_int(val: Any) -> int | None:
    if val is None or val == "" or val == "-":
        return None
    try:
        return int(val)
    except (ValueError, TypeError):
        return None


def _normalize_severity(val: str | None) -> str:
    if not val:
        return "info"
    v = str(val).strip().lower()
    mapping = {
        "emerg": "critical",
        "alert": "critical",
        "crit": "critical",
        "critical": "critical",
        "err": "high",
        "error": "high",
        "high": "high",
        "warn": "medium",
        "warning": "medium",
        "medium": "medium",
        "notice": "low",
        "low": "low",
        "info": "info",
        "informational": "info",
        "debug": "info",
    }
    return mapping.get(v, "info")


def _compute_event_hash(ev: NormalizedEventData) -> str:
    canonical = json.dumps(
        {
            "ts": ev.timestamp.isoformat(),
            "fmt": ev.source_format,
            "src": ev.source_ip,
            "dst": ev.destination_ip,
            "user": ev.username,
            "eid": ev.event_id,
            "cat": ev.event_category,
            "desc": ev.description,
        },
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _detect_format(filename: str, content: str, format_hint: str | None = None) -> str:
    if format_hint and format_hint != "auto":
        return format_hint.lower()

    ext = Path(filename).suffix.lower()
    stripped = content.lstrip()
    if ext in {".json", ".jsonl", ".ndjson"} or stripped.startswith("{") or stripped.startswith("["):
        return "json"
    if ext == ".csv":
        return "csv"

    sample_lines = [ln.strip() for ln in content.splitlines()[:10] if ln.strip()]
    for ln in sample_lines:
        if APACHE_NGINX_RE.match(ln):
            return "webserver"
        if ("SRC=" in ln and "DST=" in ln) or ("ACTION=" in ln and ("SRC=" in ln or "src=" in ln)):
            return "firewall"
        if "EventID" in ln or "Security-Auditing" in ln or re.search(r"\b(4624|4625|4672|4688|4720|1102)\b", ln):
            return "windows"
        if any(tok in ln for tok in ("sshd[", "sudo:", "pam_unix", "su[", "useradd[", "usermod[")):
            return "linux_auth"
        if "," in ln and ("timestamp" in sample_lines[0].lower() or "source_ip" in sample_lines[0].lower()):
            return "csv"
    return "syslog"


def _normalize_json_record(record: dict[str, Any], default_format: str = "json") -> NormalizedEventData:
    if not isinstance(record, dict):
        raise ValueError("JSON event entry must be an object.")

    ts = _parse_timestamp(
        record.get("timestamp")
        or record.get("@timestamp")
        or record.get("TimeCreated")
        or record.get("time")
        or record.get("event_time")
    )
    event_id = str(record.get("event_id") or record.get("EventID") or record.get("id") or "") or None
    source_format = str(record.get("source_format") or record.get("log_source") or default_format)
    if event_id in {"4624", "4625", "4672", "4688", "4720", "4732", "4697", "4698", "1102"}:
        source_format = "windows"

    src_ip = record.get("source_ip") or record.get("src_ip") or record.get("IpAddress") or record.get("client_ip")
    dst_ip = record.get("destination_ip") or record.get("dst_ip") or record.get("dest_ip")
    username = record.get("username") or record.get("user") or record.get("TargetUserName") or record.get("SubjectUserName")
    hostname = record.get("hostname") or record.get("Computer") or record.get("host")
    process_name = record.get("process_name") or record.get("NewProcessName") or record.get("process")
    action = record.get("action") or record.get("Action")
    outcome = record.get("outcome") or record.get("status")
    description = str(
        record.get("description")
        or record.get("message")
        or record.get("Message")
        or record.get("CommandLine")
        or json.dumps(record)[:400]
    )

    category = str(record.get("event_category") or record.get("category") or "")
    if not category:
        if event_id in {"4624", "4625", "4648"}:
            category = "authentication"
        elif event_id in {"4672", "4720", "4728", "4732"}:
            category = "privilege_escalation"
        elif event_id in {"4688", "4697", "4698"}:
            category = "process_execution"
        elif event_id == "1102":
            category = "defense_evasion"
        else:
            category = "security_event"

    severity = _normalize_severity(record.get("severity") or record.get("Level") or record.get("level"))
    if event_id == "4625" and severity == "info":
        severity = "medium"
        outcome = outcome or "failure"
    elif event_id == "4624" and not outcome:
        outcome = "success"
    elif event_id in {"4672", "4720", "1102"} and severity == "info":
        severity = "high"

    return NormalizedEventData(
        source_format=source_format,
        timestamp=ts,
        event_category=category,
        severity=severity,
        description=description,
        source_ip=str(src_ip) if src_ip else None,
        destination_ip=str(dst_ip) if dst_ip else None,
        source_port=_safe_int(record.get("source_port") or record.get("src_port")),
        destination_port=_safe_int(record.get("destination_port") or record.get("dst_port")),
        username=str(username) if username else None,
        hostname=str(hostname) if hostname else None,
        process_name=str(process_name) if process_name else None,
        event_id=event_id,
        action=str(action) if action else None,
        outcome=str(outcome) if outcome else None,
        raw_payload=record,
    )


def _parse_linux_auth_line(line: str) -> NormalizedEventData:
    m = LINUX_AUTH_RE.match(line)
    if not m:
        raise ValueError("Line does not match Linux auth log format.")
    ts = _parse_timestamp(m.group("ts"))
    host = m.group("host")
    proc = m.group("proc").strip()
    msg = m.group("msg").strip()

    ips = IPV4_RE.findall(msg)
    src_ip = ips[0] if ips else None
    port_m = re.search(r"port\s+(\d+)", msg)
    src_port = int(port_m.group(1)) if port_m else None

    username = None
    for pat in (
        r"for invalid user (\S+)",
        r"for (\S+) from",
        r"user=(\S+)",
        r"USER=(\S+)",
        r"new user: name=([^,\s]+)",
        r"user (\S+)",
    ):
        um = re.search(pat, msg)
        if um:
            username = um.group(1).strip("'\"")
            break

    category = "authentication"
    action = "login"
    outcome = "unknown"
    severity = "info"
    event_id = None

    low = msg.lower()
    if "failed password" in low or "authentication failure" in low or "invalid user" in low:
        outcome = "failure"
        severity = "medium"
        event_id = "SSH_AUTH_FAIL"
    elif "accepted password" in low or "accepted publickey" in low:
        outcome = "success"
        severity = "low"
        event_id = "SSH_AUTH_SUCCESS"
    elif proc == "sudo" or "session opened for user root" in low or "usermod" in low:
        category = "privilege_escalation"
        action = "sudo_exec" if proc == "sudo" else "privilege_change"
        outcome = "failure" if "not in sudoers" in low or "incorrect password" in low else "success"
        severity = "high" if ("root" in low or "sudo" in low or "not in sudoers" in low) else "medium"
        event_id = "LINUX_PRIV_ESC"
    elif "useradd" in proc:
        category = "account_management"
        action = "user_created"
        outcome = "success"
        severity = "high"
        event_id = "LINUX_USERADD"

    return NormalizedEventData(
        source_format="linux_auth",
        timestamp=ts,
        event_category=category,
        severity=severity,
        description=f"[{proc}] {msg}",
        source_ip=src_ip,
        source_port=src_port,
        username=username,
        hostname=host,
        process_name=proc,
        event_id=event_id,
        action=action,
        outcome=outcome,
        raw_payload={"raw": line, "process": proc, "message": msg},
    )


def _parse_firewall_line(line: str) -> NormalizedEventData:
    kvs = {k.upper(): v.strip('"') for k, v in KV_RE.findall(line)}
    if not kvs:
        raise ValueError("Line does not contain firewall key-value fields.")

    ts_raw = kvs.get("TIMESTAMP") or kvs.get("TIME")
    if not ts_raw:
        ts_prefix = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", line)
        ts_raw = ts_prefix.group(1) if ts_prefix else None
    ts = _parse_timestamp(ts_raw)

    action = (kvs.get("ACTION") or kvs.get("ACT") or ("DROP" if "DROP" in line else "ALLOW")).upper()
    src_ip = kvs.get("SRC") or kvs.get("SRC_IP") or kvs.get("SOURCE_IP")
    dst_ip = kvs.get("DST") or kvs.get("DST_IP") or kvs.get("DEST_IP")
    spt = _safe_int(kvs.get("SPT") or kvs.get("SRC_PORT"))
    dpt = _safe_int(kvs.get("DPT") or kvs.get("DST_PORT"))
    proto = kvs.get("PROTO") or "TCP"

    if not src_ip and not dst_ip:
        raise ValueError("Firewall record missing SRC and DST IP.")

    outcome = "blocked" if action in {"DENY", "DROP", "REJECT", "BLOCK"} else "allowed"
    severity = "medium" if outcome == "blocked" else "info"
    if dpt in {22, 3389, 445, 5985, 5986, 1433, 3306} and outcome == "blocked":
        severity = "high"

    return NormalizedEventData(
        source_format="firewall",
        timestamp=ts,
        event_category="network_firewall",
        severity=severity,
        description=f"Firewall {action} {proto} {src_ip}:{spt or '*'} -> {dst_ip}:{dpt or '*'}",
        source_ip=src_ip,
        destination_ip=dst_ip,
        source_port=spt,
        destination_port=dpt,
        hostname=kvs.get("HOST") or kvs.get("DEVICE"),
        event_id=f"FW_{action}",
        action=action,
        outcome=outcome,
        raw_payload={"raw": line, "fields": kvs},
    )


def _parse_webserver_line(line: str) -> NormalizedEventData:
    m = APACHE_NGINX_RE.match(line)
    if not m:
        raise ValueError("Line does not match Apache/Nginx access log format.")
    ts = _parse_timestamp(m.group("ts"))
    src_ip = m.group("src_ip")
    user = None if m.group("user") == "-" else m.group("user")
    method = m.group("method")
    path = m.group("path")
    status_code = int(m.group("status"))
    ua = m.group("ua") or ""

    severity = "info"
    if status_code >= 500:
        severity = "medium"
    elif status_code in {401, 403}:
        severity = "low"

    return NormalizedEventData(
        source_format="webserver",
        timestamp=ts,
        event_category="web_access",
        severity=severity,
        description=f'{method} {path} -> HTTP {status_code} (UA: {ua[:80]})',
        source_ip=src_ip,
        username=user,
        event_id=f"HTTP_{status_code}",
        action=method,
        outcome="success" if status_code < 400 else "failure",
        raw_payload={
            "raw": line,
            "method": method,
            "path": path,
            "status_code": status_code,
            "user_agent": ua,
            "referer": m.group("referer") or "",
        },
    )


def _parse_windows_text_line(line: str) -> NormalizedEventData:
    kvs = {k: v.strip('"') for k, v in KV_RE.findall(line)}
    if kvs and ("EventID" in kvs or "event_id" in kvs):
        return _normalize_json_record(kvs, default_format="windows")
    ts_m = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*)", line)
    eid_m = re.search(r"(?:EventID|Event\s*ID)[:=\s]+(\d{3,5})", line, re.IGNORECASE)
    if not eid_m:
        raise ValueError("Unrecognized Windows event log text format.")
    eid = eid_m.group(1)
    ips = IPV4_RE.findall(line)
    user_m = re.search(r"(?:Account Name|TargetUserName|User)[:=\s]+(\S+)", line, re.IGNORECASE)
    return _normalize_json_record(
        {
            "timestamp": ts_m.group(1) if ts_m else datetime.now(UTC).isoformat(),
            "event_id": eid,
            "source_ip": ips[0] if ips else None,
            "username": user_m.group(1) if user_m else None,
            "description": line,
            "raw": line,
        },
        default_format="windows",
    )


def _parse_syslog_line(line: str) -> NormalizedEventData:
    m = SYSLOG_RFC3164_RE.match(line)
    if not m:
        raise ValueError("Line does not match RFC syslog format.")
    ts = _parse_timestamp(m.group("ts"))
    host = m.group("host")
    tag = m.group("tag")
    msg = m.group("msg")
    ips = IPV4_RE.findall(msg)
    severity = "medium" if any(k in msg.lower() for k in ("fail", "denied", "error", "unauthorized", "attack")) else "info"
    return NormalizedEventData(
        source_format="syslog",
        timestamp=ts,
        event_category="syslog",
        severity=severity,
        description=f"[{tag}] {msg}",
        source_ip=ips[0] if ips else None,
        hostname=host,
        process_name=tag,
        event_id=f"SYSLOG_{tag.upper()[:24]}",
        raw_payload={"raw": line, "tag": tag, "message": msg},
    )


def parse_log_content(
    *,
    filename: str,
    raw_bytes: bytes,
    format_hint: str | None = None,
) -> tuple[str, list[NormalizedEventData], list[str], int]:
    """Safely parse uploaded log bytes into normalized events and error diagnostics."""
    if b"\x00" in raw_bytes:
        raise ValueError("Uploaded file contains null bytes and was rejected for security.")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Uploaded file must be valid UTF-8 text.") from exc

    detected_fmt = _detect_format(filename, text, format_hint)
    events: list[NormalizedEventData] = []
    errors: list[str] = []
    total_lines = 0

    if detected_fmt == "json":
        stripped = text.strip()
        if stripped.startswith("["):
            try:
                arr = json.loads(stripped)
                if not isinstance(arr, list):
                    raise ValueError("Expected JSON array.")
                total_lines = len(arr)
                for idx, item in enumerate(arr, start=1):
                    try:
                        events.append(_normalize_json_record(item))
                    except Exception as exc:
                        errors.append(f"JSON item #{idx}: {exc}")
                return detected_fmt, events, errors, total_lines
            except json.JSONDecodeError as exc:
                errors.append(f"Invalid JSON array: {exc}")
                return detected_fmt, events, errors, 1
        elif stripped.startswith("{") and "\n" not in stripped:
            total_lines = 1
            try:
                obj = json.loads(stripped)
                if "events" in obj and isinstance(obj["events"], list):
                    total_lines = len(obj["events"])
                    for idx, item in enumerate(obj["events"], start=1):
                        try:
                            events.append(_normalize_json_record(item))
                        except Exception as exc:
                            errors.append(f"JSON event #{idx}: {exc}")
                else:
                    events.append(_normalize_json_record(obj))
            except Exception as exc:
                errors.append(f"JSON parse error: {exc}")
            return detected_fmt, events, errors, total_lines

    if detected_fmt == "csv":
        reader = csv.DictReader(io.StringIO(text))
        for idx, row in enumerate(reader, start=1):
            total_lines += 1
            try:
                events.append(_normalize_json_record(dict(row), default_format="csv"))
            except Exception as exc:
                errors.append(f"CSV row #{idx}: {exc}")
        return detected_fmt, events, errors, total_lines

    lines = text.splitlines()
    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue
        total_lines += 1
        if len(line) > MAX_LINE_LENGTH:
            errors.append(f"Line {idx}: exceeds maximum length ({MAX_LINE_LENGTH} chars).")
            continue
        try:
            if detected_fmt == "json":
                events.append(_normalize_json_record(json.loads(line)))
            elif detected_fmt == "webserver":
                events.append(_parse_webserver_line(line))
            elif detected_fmt == "firewall":
                events.append(_parse_firewall_line(line))
            elif detected_fmt == "linux_auth":
                events.append(_parse_linux_auth_line(line))
            elif detected_fmt == "windows":
                if line.startswith("{"):
                    events.append(_normalize_json_record(json.loads(line), default_format="windows"))
                else:
                    events.append(_parse_windows_text_line(line))
            else:
                # Fallback chain for mixed syslog streams
                if APACHE_NGINX_RE.match(line):
                    events.append(_parse_webserver_line(line))
                elif "SRC=" in line and "DST=" in line:
                    events.append(_parse_firewall_line(line))
                elif any(tok in line for tok in ("sshd[", "sudo:", "pam_unix", "useradd[")):
                    events.append(_parse_linux_auth_line(line))
                else:
                    events.append(_parse_syslog_line(line))
        except Exception as exc:
            errors.append(f"Line {idx}: {exc}")

    return detected_fmt, events, errors, total_lines


def ingest_events_to_db(
    db: Session,
    *,
    organization_id: str,
    filename: str,
    raw_bytes: bytes,
    format_hint: str | None = None,
) -> tuple[str, str, list[SecurityEvent], int, int, list[str], int]:
    """Parse, deduplicate, and persist normalized events into PostgreSQL/SQLite."""
    batch_id = str(uuid.uuid4())
    detected_fmt, parsed_events, errors, total_lines = parse_log_content(
        filename=filename, raw_bytes=raw_bytes, format_hint=format_hint
    )

    candidate_hashes = [_compute_event_hash(ev) for ev in parsed_events]
    existing_hashes: set[str] = set()
    if candidate_hashes:
        existing_rows = (
            db.query(SecurityEvent.event_hash)
            .filter(
                SecurityEvent.organization_id == organization_id,
                SecurityEvent.event_hash.in_(candidate_hashes),
            )
            .all()
        )
        existing_hashes = {row[0] for row in existing_rows}

    seen_in_batch: set[str] = set()
    persisted: list[SecurityEvent] = []
    duplicate_count = 0

    for ev, ev_hash in zip(parsed_events, candidate_hashes):
        if ev_hash in existing_hashes or ev_hash in seen_in_batch:
            duplicate_count += 1
            continue
        seen_in_batch.add(ev_hash)
        row = SecurityEvent(
            organization_id=organization_id,
            batch_id=batch_id,
            source_format=ev.source_format,
            source_file=Path(filename).name[:255],
            timestamp=ev.timestamp,
            source_ip=ev.source_ip,
            destination_ip=ev.destination_ip,
            source_port=ev.source_port,
            destination_port=ev.destination_port,
            username=ev.username,
            hostname=ev.hostname,
            process_name=ev.process_name,
            event_id=ev.event_id,
            event_category=ev.event_category,
            action=ev.action,
            outcome=ev.outcome,
            severity=ev.severity,
            description=ev.description,
            raw_payload=ev.raw_payload,
            event_hash=ev_hash,
            is_malformed=ev.is_malformed,
        )
        db.add(row)
        persisted.append(row)

    db.commit()
    for row in persisted:
        db.refresh(row)

    return batch_id, detected_fmt, persisted, duplicate_count, len(errors), errors, total_lines
