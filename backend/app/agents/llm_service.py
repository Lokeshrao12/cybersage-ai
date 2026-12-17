"""Groq LLM Inference Service with structured JSON outputs and explicit test_mock support."""

from __future__ import annotations

import json
import logging
from typing import Any

from groq import AsyncGroq

from app.core.config import get_settings

logger = logging.getLogger(__name__)


class LLMService:
    """Configurable LLM wrapper supporting live Groq API and explicit test_mock mode."""

    def __init__(self) -> None:
        self.settings = get_settings()

    @property
    def status(self) -> dict[str, Any]:
        if self.settings.LLM_MODE == "test_mock":
            return {
                "mode": "test_mock",
                "configured": True,
                "model": "test-mock-deterministic",
                "message": "Running in explicit TEST_MOCK LLM mode.",
            }
        has_key = bool(self.settings.GROQ_API_KEY and self.settings.GROQ_API_KEY.strip())
        return {
            "mode": "groq" if has_key else "unconfigured",
            "configured": has_key,
            "model": self.settings.GROQ_MODEL,
            "message": (
                f"Groq API configured with model {self.settings.GROQ_MODEL}."
                if has_key
                else "GROQ_API_KEY is not set. Configure GROQ_API_KEY in .env or set LLM_MODE=test_mock for isolated testing."
            ),
        }

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_payload: dict[str, Any],
        fallback_builder: Any,
    ) -> tuple[dict[str, Any], str, str | None]:
        """Request structured JSON reasoning from Groq; falls back cleanly with explicit mode label."""
        if self.settings.LLM_MODE == "test_mock":
            return fallback_builder(user_payload), "test_mock", None

        if not self.settings.GROQ_API_KEY:
            return (
                fallback_builder(user_payload),
                "unconfigured_deterministic_fallback",
                "GROQ_API_KEY not configured; used deterministic evidence-only synthesis instead of Groq LLM.",
            )

        client = AsyncGroq(api_key=self.settings.GROQ_API_KEY)
        try:
            resp = await client.chat.completions.create(
                model=self.settings.GROQ_MODEL,
                temperature=self.settings.GROQ_TEMPERATURE,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": json.dumps(user_payload, default=str)},
                ],
            )
            content = resp.choices[0].message.content or "{}"
            parsed = json.loads(content)
            return parsed, f"groq:{self.settings.GROQ_MODEL}", None
        except Exception as exc:
            logger.warning("Groq completion failed: %s", exc)
            return (
                fallback_builder(user_payload),
                "groq_fallback_deterministic",
                f"Groq API error ({exc}); used deterministic evidence-only synthesis.",
            )
        finally:
            await client.close()

    async def answer_soc_question(
        self,
        *,
        question: str,
        recalled_memories: list[dict[str, Any]],
        reflection_text: str | None,
        incident_context: dict[str, Any] | None,
        recent_incidents: list[dict[str, Any]],
    ) -> tuple[str, str, str | None]:
        """Answer an analyst's question strictly grounded in Hindsight memories & PostgreSQL facts."""
        if self.settings.LLM_MODE == "groq" and self.settings.GROQ_API_KEY:
            client = AsyncGroq(api_key=self.settings.GROQ_API_KEY)
            try:
                system_prompt = (
                    "You are CyberSage AI, a senior SOC investigation assistant. "
                    "Answer strictly from the provided Hindsight memories, Hindsight reflection, and database incident records. "
                    "Never invent historical incidents, IPs, or remediation outcomes. "
                    "Explicitly distinguish (1) Hindsight Historical Memory vs (2) Current Database Evidence vs (3) Gaps/Uncertainty."
                )
                context_payload = {
                    "question": question,
                    "hindsight_reflection": reflection_text,
                    "hindsight_recalled_memories": recalled_memories[:8],
                    "focused_incident": incident_context,
                    "recent_incidents_summary": recent_incidents[:8],
                }
                resp = await client.chat.completions.create(
                    model=self.settings.GROQ_MODEL,
                    temperature=self.settings.GROQ_TEMPERATURE,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": json.dumps(context_payload, default=str)},
                    ],
                )
                return (
                    resp.choices[0].message.content or "",
                    f"groq:{self.settings.GROQ_MODEL}",
                    None,
                )
            except Exception as exc:
                logger.warning("Groq SOC assistant call failed: %s", exc)
                warning = f"Groq API unavailable ({exc}); returning structured grounded synthesis."
            finally:
                await client.close()
        elif self.settings.LLM_MODE == "test_mock":
            warning = None
        else:
            warning = "GROQ_API_KEY not configured; returning structured grounded synthesis."

        # Grounded deterministic synthesis (never fabricates history)
        lines: list[str] = []
        if recalled_memories:
            lines.append(f"**Hindsight Memory Findings ({len(recalled_memories)} recalled):**")
            for m in recalled_memories[:5]:
                lines.append(f"- [{m.get('category', 'memory')} | score {m.get('score', 0)}] {m.get('text', '')[:260]}")
        else:
            lines.append("**Hindsight Memory Findings:** No matching prior memories were found in Hindsight for this query.")

        if reflection_text:
            lines.append(f"\n**Hindsight Reflection Synthesis:**\n{reflection_text[:500]}")

        if incident_context:
            lines.append(
                f"\n**Focused Incident ({incident_context.get('incident_code')}):** "
                f"{incident_context.get('title')} (severity: {incident_context.get('severity')}, status: {incident_context.get('status')}, "
                f"source_ip: {incident_context.get('primary_source_ip') or 'n/a'}, user: {incident_context.get('affected_username') or 'n/a'})."
            )

        if recent_incidents and not recalled_memories:
            lines.append(f"\n**Current Workspace Incidents ({len(recent_incidents)}):**")
            for inc in recent_incidents[:4]:
                lines.append(f"- {inc['incident_code']}: {inc['title']} [{inc['severity']} / {inc['status']}]")

        mode_label = "test_mock" if self.settings.LLM_MODE == "test_mock" else "deterministic_grounded"
        return "\n".join(lines), mode_label, warning
