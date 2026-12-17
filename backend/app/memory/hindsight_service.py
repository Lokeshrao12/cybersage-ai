"""Hindsight Persistent Memory Engine for CyberSage AI.

Integrates with Vectorize Hindsight via the official `hindsight-client` SDK:
- `acreate_bank`: initializes domain-tuned cybersecurity memory banks
- `acreate_mental_model` / `arefresh_mental_model`: maintains standing threat & remediation syntheses
- `aretain`: persists validated incident, pattern, investigation, remediation, and feedback memories
- `arecall`: retrieves historical context via Hindsight TEMPR multi-strategy search
- `areflect`: performs agentic synthesis across accumulated memories
- `aget_version` / `alist_memories`: inspects Hindsight server health and retained units

Never fabricates successful Hindsight operations when `MEMORY_MODE=hindsight` and the
Hindsight server is unreachable. For isolated automated tests without Docker,
`MEMORY_MODE=test_mock` provides an explicitly labeled disk-backed mock provider.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hindsight_client import Hindsight
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import MemoryReference

logger = logging.getLogger(__name__)

MEMORY_CATEGORIES: dict[str, dict[str, str]] = {
    "incident_memory": {
        "suffix": "incidents",
        "name": "CyberSage Incident Memory",
        "mission": "Retain validated cybersecurity incident summaries, affected assets, timelines, and confirmed IOCs.",
    },
    "threat_pattern_memory": {
        "suffix": "patterns",
        "name": "CyberSage Threat Pattern Memory",
        "mission": "Retain recurring attack sequences, MITRE ATT&CK behaviors, and adversary TTP patterns.",
    },
    "investigation_memory": {
        "suffix": "investigations",
        "name": "CyberSage Investigation Memory",
        "mission": "Retain effective investigation steps, root cause findings, and evidence verification workflows.",
    },
    "remediation_memory": {
        "suffix": "remediations",
        "name": "CyberSage Remediation Memory",
        "mission": "Retain remediation actions together with verified successful and unsuccessful outcomes.",
    },
    "analyst_feedback_memory": {
        "suffix": "feedback",
        "name": "CyberSage Analyst Feedback Memory",
        "mission": "Retain SOC analyst corrections, false-positive verdicts, and relevance ratings.",
    },
    "organizational_knowledge": {
        "suffix": "org-knowledge",
        "name": "CyberSage Organizational Security Knowledge",
        "mission": "Retain environment baseline knowledge, critical assets, authorized admin schedules, and policies.",
    },
}


class HindsightUnavailableError(RuntimeError):
    """Raised when MEMORY_MODE=hindsight cannot reach or complete a Hindsight operation."""


@dataclass
class MemoryItemDTO:
    id: str
    text: str
    category: str
    bank_id: str
    memory_type: str = "experience"
    score: float = 0.0
    context: str | None = None
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    occurred_at: str | None = None
    document_id: str | None = None
    memory_mode: str = "hindsight"


@dataclass
class RetainResultDTO:
    success: bool
    bank_id: str
    category: str
    items_count: int
    operation_id: str | None
    document_id: str
    deduplicated: bool
    memory_mode: str
    error: str | None = None


@dataclass
class ReflectResultDTO:
    success: bool
    bank_id: str
    text: str
    based_on: list[dict[str, Any]]
    memory_mode: str
    error: str | None = None


def _slugify(value: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", value.lower()).strip("-") or "default"


def bank_id_for_category(org_prefix: str, category: str) -> str:
    cfg = MEMORY_CATEGORIES.get(category)
    if not cfg:
        raise ValueError(f"Unsupported memory category: {category}")
    return f"{_slugify(org_prefix)}-{cfg['suffix']}"


def _content_hash(category: str, content: str) -> str:
    return hashlib.sha256(f"{category}::{content.strip()}".encode("utf-8")).hexdigest()


def _serialize_based_on(raw_based_on: Any) -> list[dict[str, Any]]:
    if not raw_based_on:
        return []
    out: list[dict[str, Any]] = []
    if isinstance(raw_based_on, list):
        for item in raw_based_on:
            if isinstance(item, dict):
                out.append(item)
            elif hasattr(item, "model_dump"):
                out.append(item.model_dump())
            else:
                out.append({"text": str(item)})
    elif isinstance(raw_based_on, dict):
        out.append(raw_based_on)
    return out


class _DiskBackedMockHindsight:
    """Explicitly labeled test-mode mock provider persisted to JSON for restart tests."""

    def __init__(self, store_path: str) -> None:
        self.path = Path(store_path)

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"banks": {}, "items": []}
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return {"banks": {}, "items": []}

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def create_bank(self, bank_id: str, name: str, mission: str) -> None:
        data = self._load()
        data["banks"][bank_id] = {"bank_id": bank_id, "name": name, "mission": mission}
        self._save(data)

    def retain(
        self,
        *,
        bank_id: str,
        category: str,
        content: str,
        document_id: str,
        context: str | None,
        tags: list[str],
        metadata: dict[str, str],
        timestamp: datetime,
    ) -> RetainResultDTO:
        data = self._load()
        item_id = f"mock-mem-{uuid.uuid4().hex[:12]}"
        data["items"].append(
            {
                "id": item_id,
                "bank_id": bank_id,
                "category": category,
                "text": content,
                "document_id": document_id,
                "context": context,
                "tags": tags,
                "metadata": metadata,
                "occurred_at": timestamp.isoformat(),
                "type": "experience",
            }
        )
        self._save(data)
        return RetainResultDTO(
            success=True,
            bank_id=bank_id,
            category=category,
            items_count=1,
            operation_id=f"mock-op-{uuid.uuid4().hex[:10]}",
            document_id=document_id,
            deduplicated=False,
            memory_mode="test_mock",
        )

    def recall(
        self,
        *,
        bank_id: str,
        category: str,
        query: str,
        tags: list[str] | None = None,
        limit: int = 8,
    ) -> list[MemoryItemDTO]:
        data = self._load()
        q_tokens = {tok for tok in re.findall(r"[a-z0-9_.:/-]+", query.lower()) if len(tok) >= 2}
        scored: list[tuple[float, dict[str, Any]]] = []

        for item in data.get("items", []):
            if item.get("bank_id") != bank_id:
                continue
            if tags and not any(t in (item.get("tags") or []) for t in tags):
                continue
            text_low = (item.get("text") or "").lower()
            meta_low = json.dumps(item.get("metadata") or {}).lower()
            haystack = f"{text_low} {meta_low} {' '.join(item.get('tags') or []).lower()}"
            if not q_tokens:
                score = 0.5
            else:
                hits = sum(1 for tok in q_tokens if tok in haystack)
                # Also extract IP/username exact matches
                ip_matches = [ip for ip in re.findall(r"(?:\d{1,3}\.){3}\d{1,3}", query) if ip in haystack]
                score = (hits / max(len(q_tokens), 1)) + (0.35 * len(ip_matches))
            if score > 0.08 or not q_tokens:
                scored.append((min(round(score, 3), 0.99), item))

        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [
            MemoryItemDTO(
                id=it["id"],
                text=it["text"],
                category=category,
                bank_id=bank_id,
                memory_type=it.get("type", "experience"),
                score=sc,
                context=it.get("context"),
                tags=it.get("tags", []),
                metadata=it.get("metadata", {}),
                occurred_at=it.get("occurred_at"),
                document_id=it.get("document_id"),
                memory_mode="test_mock",
            )
            for sc, it in scored[:limit]
        ]

    def reflect(self, *, bank_id: str, category: str, query: str) -> ReflectResultDTO:
        matches = self.recall(bank_id=bank_id, category=category, query=query, limit=6)
        if not matches:
            return ReflectResultDTO(
                success=True,
                bank_id=bank_id,
                text="No prior historical memories matched this query in the memory bank.",
                based_on=[],
                memory_mode="test_mock",
            )
        bullets = "\n".join(f"- [{m.occurred_at or 'n/a'}] {m.text[:260]}" for m in matches)
        return ReflectResultDTO(
            success=True,
            bank_id=bank_id,
            text=f"[TEST-MODE REFLECTION over {len(matches)} retained item(s)]\n{bullets}",
            based_on=[{"id": m.id, "text": m.text[:220], "score": m.score} for m in matches],
            memory_mode="test_mock",
        )


class HindsightMemoryService:
    """Unified Hindsight Persistent Memory service supporting real Hindsight server and explicit test mock."""

    def __init__(self) -> None:
        self.settings = get_settings()

    @property
    def mode(self) -> str:
        return self.settings.MEMORY_MODE

    def _build_client(self) -> Hindsight:
        return Hindsight(
            base_url=self.settings.HINDSIGHT_BASE_URL,
            api_key=self.settings.HINDSIGHT_API_KEY or None,
            timeout=self.settings.HINDSIGHT_TIMEOUT_SECONDS,
            user_agent="cybersage-ai/1.0.0",
        )

    def _mock_provider(self) -> _DiskBackedMockHindsight:
        return _DiskBackedMockHindsight(self.settings.MOCK_MEMORY_STORE_PATH)

    async def check_health(self) -> dict[str, Any]:
        """Verify live connectivity to Hindsight or report explicit setup/test_mock state."""
        if self.mode == "test_mock":
            mock = self._mock_provider()
            data = mock._load()
            return {
                "mode": "test_mock",
                "connected": True,
                "is_real_hindsight": False,
                "base_url": self.settings.HINDSIGHT_BASE_URL,
                "status": "test_mock_active",
                "message": "Running in explicit TEST_MOCK mode (disk-backed simulation). Set MEMORY_MODE=hindsight and run Hindsight server for live Vectorize Hindsight.",
                "stored_items": len(data.get("items", [])),
            }

        client = self._build_client()
        try:
            ver = await client.aget_version()
            return {
                "mode": "hindsight",
                "connected": True,
                "is_real_hindsight": True,
                "base_url": self.settings.HINDSIGHT_BASE_URL,
                "status": "connected",
                "version": ver.model_dump() if hasattr(ver, "model_dump") else str(ver),
                "message": "Connected to live Vectorize Hindsight memory engine.",
            }
        except Exception as exc:
            return {
                "mode": "hindsight",
                "connected": False,
                "is_real_hindsight": True,
                "base_url": self.settings.HINDSIGHT_BASE_URL,
                "status": "unavailable",
                "message": f"Hindsight server unreachable at {self.settings.HINDSIGHT_BASE_URL}: {exc}",
            }
        finally:
            await client.aclose()

    async def ensure_org_banks(self, org_prefix: str) -> dict[str, Any]:
        """Initialize the 6 cybersecurity memory banks and standing mental models in Hindsight."""
        results: dict[str, str] = {}
        if self.mode == "test_mock":
            mock = self._mock_provider()
            for cat, cfg in MEMORY_CATEGORIES.items():
                bid = bank_id_for_category(org_prefix, cat)
                mock.create_bank(bid, cfg["name"], cfg["mission"])
                results[cat] = bid
            return {"mode": "test_mock", "banks": results}

        client = self._build_client()
        try:
            for cat, cfg in MEMORY_CATEGORIES.items():
                bid = bank_id_for_category(org_prefix, cat)
                await client.acreate_bank(
                    bank_id=bid,
                    name=cfg["name"],
                    mission=cfg["mission"],
                    disposition_skepticism=4,
                    disposition_literalism=5,
                    disposition_empathy=2,
                )
                results[cat] = bid

            # Create standing mental models on Threat Pattern and Remediation banks
            await client.acreate_mental_model(
                bank_id=results["threat_pattern_memory"],
                id="recurring-attack-patterns",
                name="Recurring Attack Patterns",
                source_query="Summarize recurring attack patterns, source IPs, targeted accounts, and MITRE ATT&CK techniques.",
                trigger={"mode": "delta", "refresh_after_consolidation": True},
            )
            await client.acreate_mental_model(
                bank_id=results["remediation_memory"],
                id="remediation-effectiveness",
                name="Remediation Outcomes Playbook",
                source_query="Which remediation actions succeeded vs failed across historical incidents and why?",
                trigger={"mode": "delta", "refresh_after_consolidation": True},
            )
            return {"mode": "hindsight", "banks": results}
        except Exception as exc:
            raise HindsightUnavailableError(f"Failed to initialize Hindsight banks: {exc}") from exc
        finally:
            await client.aclose()

    async def retain(
        self,
        db: Session,
        *,
        organization_id: str,
        org_prefix: str,
        category: str,
        content: str,
        incident_id: str | None = None,
        context: str | None = None,
        tags: list[str] | None = None,
        metadata: dict[str, str] | None = None,
        timestamp: datetime | None = None,
    ) -> RetainResultDTO:
        """Retain validated security knowledge in Hindsight with deduplication and SQL traceability."""
        bid = bank_id_for_category(org_prefix, category)
        ts = timestamp or datetime.now(UTC)
        c_hash = _content_hash(category, content)
        doc_id = f"{category}:{incident_id or 'global'}:{c_hash[:16]}"
        clean_tags = sorted(set((tags or []) + [category] + ([f"incident:{incident_id}"] if incident_id else [])))
        clean_meta = {str(k): str(v) for k, v in (metadata or {}).items()}
        clean_meta["category"] = category
        if incident_id:
            clean_meta["incident_id"] = incident_id

        # Deduplicate: skip if already successfully retained with identical hash in this org
        existing = (
            db.query(MemoryReference)
            .filter(
                MemoryReference.organization_id == organization_id,
                MemoryReference.content_hash == c_hash,
                MemoryReference.operation == "retain",
                MemoryReference.success.is_(True),
            )
            .first()
        )
        if existing:
            return RetainResultDTO(
                success=True,
                bank_id=bid,
                category=category,
                items_count=0,
                operation_id=existing.hindsight_operation_id,
                document_id=existing.hindsight_document_id or doc_id,
                deduplicated=True,
                memory_mode=existing.memory_mode,
            )

        if self.mode == "test_mock":
            res = self._mock_provider().retain(
                bank_id=bid,
                category=category,
                content=content,
                document_id=doc_id,
                context=context,
                tags=clean_tags,
                metadata=clean_meta,
                timestamp=ts,
            )
            db.add(
                MemoryReference(
                    organization_id=organization_id,
                    incident_id=incident_id,
                    bank_id=bid,
                    category=category,
                    operation="retain",
                    hindsight_document_id=doc_id,
                    hindsight_operation_id=res.operation_id,
                    content_hash=c_hash,
                    summary_text=content[:1000],
                    memory_mode="test_mock",
                    success=True,
                    extra_metadata={"tags": clean_tags, **clean_meta},
                )
            )
            db.commit()
            return res

        # Live Hindsight server call
        client = self._build_client()
        try:
            await client.acreate_bank(
                bank_id=bid,
                name=MEMORY_CATEGORIES[category]["name"],
                mission=MEMORY_CATEGORIES[category]["mission"],
                disposition_skepticism=4,
                disposition_literalism=5,
                disposition_empathy=2,
            )
            resp = await client.aretain(
                bank_id=bid,
                content=content,
                timestamp=ts,
                context=context,
                document_id=doc_id,
                metadata=clean_meta,
                tags=clean_tags,
            )
            ok = bool(getattr(resp, "success", False))
            op_id = getattr(resp, "operation_id", None) or (
                resp.operation_ids[0] if getattr(resp, "operation_ids", None) else None
            )
            items_count = int(getattr(resp, "items_count", 0) or 0)
            db.add(
                MemoryReference(
                    organization_id=organization_id,
                    incident_id=incident_id,
                    bank_id=bid,
                    category=category,
                    operation="retain",
                    hindsight_document_id=doc_id,
                    hindsight_operation_id=op_id,
                    content_hash=c_hash,
                    summary_text=content[:1000],
                    memory_mode="hindsight",
                    success=ok,
                    error_message=None if ok else "Hindsight returned success=False",
                    extra_metadata={"tags": clean_tags, "items_count": items_count, **clean_meta},
                )
            )
            db.commit()
            return RetainResultDTO(
                success=ok,
                bank_id=bid,
                category=category,
                items_count=items_count,
                operation_id=op_id,
                document_id=doc_id,
                deduplicated=False,
                memory_mode="hindsight",
                error=None if ok else "Hindsight retain returned success=False.",
            )
        except Exception as exc:
            logger.warning("Hindsight retain failed for bank %s: %s", bid, exc)
            db.add(
                MemoryReference(
                    organization_id=organization_id,
                    incident_id=incident_id,
                    bank_id=bid,
                    category=category,
                    operation="retain",
                    hindsight_document_id=doc_id,
                    content_hash=c_hash,
                    summary_text=content[:1000],
                    memory_mode="hindsight",
                    success=False,
                    error_message=str(exc)[:1000],
                    extra_metadata={"tags": clean_tags, **clean_meta},
                )
            )
            db.commit()
            return RetainResultDTO(
                success=False,
                bank_id=bid,
                category=category,
                items_count=0,
                operation_id=None,
                document_id=doc_id,
                deduplicated=False,
                memory_mode="hindsight",
                error=str(exc),
            )
        finally:
            await client.aclose()

    async def recall(
        self,
        db: Session,
        *,
        organization_id: str,
        org_prefix: str,
        query: str,
        categories: list[str] | None = None,
        budget: str = "mid",
        max_tokens: int = 4096,
        tags: list[str] | None = None,
        incident_id: str | None = None,
        record_audit_ref: bool = True,
    ) -> tuple[list[MemoryItemDTO], dict[str, Any]]:
        """Recall relevant memories across one or more Hindsight category banks."""
        target_cats = categories or list(MEMORY_CATEGORIES.keys())
        all_items: list[MemoryItemDTO] = []
        errors: dict[str, str] = {}

        if self.mode == "test_mock":
            mock = self._mock_provider()
            for cat in target_cats:
                bid = bank_id_for_category(org_prefix, cat)
                all_items.extend(mock.recall(bank_id=bid, category=cat, query=query, tags=tags))
            all_items.sort(key=lambda m: m.score, reverse=True)
            if record_audit_ref:
                db.add(
                    MemoryReference(
                        organization_id=organization_id,
                        incident_id=incident_id,
                        bank_id=",".join(bank_id_for_category(org_prefix, c) for c in target_cats[:2]),
                        category=target_cats[0],
                        operation="recall",
                        content_hash=_content_hash("recall", query),
                        summary_text=f"Recalled {len(all_items)} items for query: {query[:240]}",
                        memory_mode="test_mock",
                        success=True,
                        extra_metadata={"result_count": len(all_items)},
                    )
                )
                db.commit()
            return all_items, {"mode": "test_mock", "available": True, "errors": {}}

        client = self._build_client()
        try:
            for cat in target_cats:
                bid = bank_id_for_category(org_prefix, cat)
                try:
                    resp = await client.arecall(
                        bank_id=bid,
                        query=query,
                        budget=budget,
                        max_tokens=max_tokens,
                        tags=tags or None,
                        tags_match="any",
                    )
                    for r in getattr(resp, "results", []) or []:
                        scores_dict = getattr(r, "scores", None) or {}
                        top_score = float(scores_dict.get("rrf", scores_dict.get("combined", 0.75))) if isinstance(scores_dict, dict) else 0.75
                        all_items.append(
                            MemoryItemDTO(
                                id=str(getattr(r, "id", "")),
                                text=str(getattr(r, "text", "")),
                                category=cat,
                                bank_id=bid,
                                memory_type=str(getattr(r, "type", "experience") or "experience"),
                                score=round(top_score, 3),
                                context=getattr(r, "context", None),
                                tags=list(getattr(r, "tags", None) or []),
                                metadata=dict(getattr(r, "metadata", None) or {}),
                                occurred_at=str(getattr(r, "occurred_start", None) or getattr(r, "mentioned_at", None) or ""),
                                document_id=getattr(r, "document_id", None),
                                memory_mode="hindsight",
                            )
                        )
                except Exception as exc:
                    errors[cat] = str(exc)

            all_items.sort(key=lambda m: m.score, reverse=True)
            available = len(errors) < len(target_cats)
            if record_audit_ref:
                db.add(
                    MemoryReference(
                        organization_id=organization_id,
                        incident_id=incident_id,
                        bank_id=",".join(bank_id_for_category(org_prefix, c) for c in target_cats[:2]),
                        category=target_cats[0],
                        operation="recall",
                        content_hash=_content_hash("recall", query),
                        summary_text=f"Recalled {len(all_items)} items for query: {query[:240]}",
                        memory_mode="hindsight",
                        success=available,
                        error_message="; ".join(f"{k}: {v}" for k, v in errors.items()) if errors else None,
                        extra_metadata={"result_count": len(all_items)},
                    )
                )
                db.commit()
            return all_items, {"mode": "hindsight", "available": available, "errors": errors}
        finally:
            await client.aclose()

    async def reflect(
        self,
        db: Session,
        *,
        organization_id: str,
        org_prefix: str,
        category: str,
        query: str,
        budget: str = "low",
        context: str | None = None,
        incident_id: str | None = None,
    ) -> ReflectResultDTO:
        """Synthesize insights across accumulated memories using Hindsight `areflect`."""
        bid = bank_id_for_category(org_prefix, category)
        if self.mode == "test_mock":
            res = self._mock_provider().reflect(bank_id=bid, category=category, query=query)
            db.add(
                MemoryReference(
                    organization_id=organization_id,
                    incident_id=incident_id,
                    bank_id=bid,
                    category=category,
                    operation="reflect",
                    content_hash=_content_hash("reflect", query),
                    summary_text=res.text[:1000],
                    memory_mode="test_mock",
                    success=True,
                )
            )
            db.commit()
            return res

        client = self._build_client()
        try:
            resp = await client.areflect(
                bank_id=bid,
                query=query,
                budget=budget,
                context=context,
                include_facts=True,
            )
            text = str(getattr(resp, "text", "") or "")
            based_on = _serialize_based_on(getattr(resp, "based_on", None))
            db.add(
                MemoryReference(
                    organization_id=organization_id,
                    incident_id=incident_id,
                    bank_id=bid,
                    category=category,
                    operation="reflect",
                    content_hash=_content_hash("reflect", query),
                    summary_text=text[:1000],
                    memory_mode="hindsight",
                    success=True,
                    extra_metadata={"based_on_count": len(based_on)},
                )
            )
            db.commit()
            return ReflectResultDTO(
                success=True,
                bank_id=bid,
                text=text,
                based_on=based_on,
                memory_mode="hindsight",
            )
        except Exception as exc:
            logger.warning("Hindsight reflect failed for bank %s: %s", bid, exc)
            db.add(
                MemoryReference(
                    organization_id=organization_id,
                    incident_id=incident_id,
                    bank_id=bid,
                    category=category,
                    operation="reflect",
                    content_hash=_content_hash("reflect", query),
                    summary_text=f"Reflect failed: {exc}"[:1000],
                    memory_mode="hindsight",
                    success=False,
                    error_message=str(exc)[:1000],
                )
            )
            db.commit()
            return ReflectResultDTO(
                success=False,
                bank_id=bid,
                text="",
                based_on=[],
                memory_mode="hindsight",
                error=str(exc),
            )
        finally:
            await client.aclose()
