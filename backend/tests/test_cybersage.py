"""Comprehensive backend unit, integration, Hindsight, and E2E tests for CyberSage AI."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


@pytest.fixture()
def isolated_env(tmp_path, monkeypatch):
    db_path = tmp_path / "test_cybersage.db"
    mock_mem_path = tmp_path / "mock_hindsight.json"
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("MEMORY_MODE", "test_mock")
    monkeypatch.setenv("LLM_MODE", "test_mock")
    monkeypatch.setenv("MOCK_MEMORY_STORE_PATH", str(mock_mem_path))
    monkeypatch.setenv("SECRET_KEY", "test-secret-key-for-pytest-only-32-chars")
    monkeypatch.setenv("BOOTSTRAP_ADMIN_EMAIL", "admin@cybersage.local")
    monkeypatch.setenv("BOOTSTRAP_ADMIN_PASSWORD", "CyberSage!Admin2026")
    monkeypatch.setenv("SIGMA_RULES_DIR", str((REPO_ROOT / "sigma_rules").as_posix()))
    monkeypatch.setenv("SAMPLE_DATA_DIR", str((REPO_ROOT / "sample_data").as_posix()))

    from app.core.config import get_settings
    from app.core.database import reconfigure_database

    get_settings.cache_clear()
    reconfigure_database(f"sqlite:///{db_path.as_posix()}")
    yield {"db_path": db_path, "mock_mem_path": mock_mem_path}
    get_settings.cache_clear()


def test_log_parsers_and_security_validation(isolated_env):
    from app.services.log_ingestion import parse_log_content

    # Null byte rejection
    with pytest.raises(ValueError, match="null bytes"):
        parse_log_content(filename="bad.log", raw_bytes=b"hello\x00world")

    # Linux auth parsing + malformed line tracking
    linux_sample = (REPO_ROOT / "sample_data" / "linux" / "linux_auth.log").read_bytes()
    linux_sample += b"\nTHIS IS NOT A VALID SYSLOG LINE\n"
    fmt, events, errors, total = parse_log_content(filename="auth.log", raw_bytes=linux_sample)
    assert fmt == "linux_auth"
    assert len(events) == 9
    assert len(errors) == 1
    assert total == 10

    # Webserver access log parsing
    web_bytes = (REPO_ROOT / "sample_data" / "webserver" / "nginx_access.log").read_bytes()
    fmt_w, ev_w, err_w, _ = parse_log_content(filename="access.log", raw_bytes=web_bytes)
    assert fmt_w == "webserver"
    assert len(ev_w) == 5
    assert err_w == []

    # Firewall log parsing
    fw_bytes = (REPO_ROOT / "sample_data" / "firewall" / "firewall_perimeter.log").read_bytes()
    fmt_f, ev_f, err_f, _ = parse_log_content(filename="fw.log", raw_bytes=fw_bytes)
    assert fmt_f == "firewall"
    assert len(ev_f) == 5
    assert err_f == []


def test_sigma_rules_and_threat_detection(isolated_env):
    from app.core.database import SessionLocal, init_db
    from app.detection.threat_detector import analyze_events_for_threats
    from app.models.entities import Organization
    from app.services.log_ingestion import ingest_events_to_db

    init_db()
    db = SessionLocal()
    try:
        org = Organization(name="Test Org", slug="test-org", hindsight_bank_prefix="test")
        db.add(org)
        db.commit()
        db.refresh(org)

        win_bytes = (REPO_ROOT / "sample_data" / "windows" / "windows_security_events.json").read_bytes()
        _b, _f, events, dup, mal, _errs, _tot = ingest_events_to_db(
            db, organization_id=org.id, filename="win.json", raw_bytes=win_bytes
        )
        assert len(events) == 10
        assert dup == 0
        assert mal == 0

        # Re-ingesting exact same file must deduplicate all 10 events
        _b2, _f2, events2, dup2, _m2, _e2, _t2 = ingest_events_to_db(
            db, organization_id=org.id, filename="win.json", raw_bytes=win_bytes
        )
        assert len(events2) == 0
        assert dup2 == 10

        alerts, incidents = analyze_events_for_threats(db, organization_id=org.id, events=events)
        rule_names = {a.detection_rule for a in alerts}
        assert "behavioral_bruteforce_then_success" in rule_names
        assert "ioc_known_malicious_ip" in rule_names
        assert "sigma:sigma-win-encoded-powershell" in rule_names
        assert "sigma:sigma-win-audit-log-cleared" in rule_names
        assert len(incidents) >= 1
    finally:
        db.close()


@pytest.mark.asyncio
async def test_real_hindsight_sdk_wiring_and_honest_failure(isolated_env, monkeypatch):
    """Verify HindsightMemoryService calls official hindsight_client methods and never fakes success when unreachable."""
    from app.core.config import get_settings
    from app.core.database import SessionLocal, init_db
    from app.memory.hindsight_service import HindsightMemoryService
    from app.models.entities import Organization

    monkeypatch.setenv("MEMORY_MODE", "hindsight")
    monkeypatch.setenv("HINDSIGHT_BASE_URL", "http://127.0.0.1:18888")
    get_settings.cache_clear()

    init_db()
    db = SessionLocal()
    try:
        org = Organization(name="Real Hindsight Org", slug="real-hs", hindsight_bank_prefix="cybersage")
        db.add(org)
        db.commit()
        db.refresh(org)

        svc = HindsightMemoryService()

        # 1. When Hindsight server is unreachable, retain MUST report success=False
        fail_res = await svc.retain(
            db,
            organization_id=org.id,
            org_prefix=org.hindsight_bank_prefix,
            category="incident_memory",
            content="Test incident content that should not claim success when offline.",
        )
        assert fail_res.success is False
        assert fail_res.error is not None

        # 2. When Hindsight SDK succeeds, verify exact methods are called
        fake_client = SimpleNamespace(
            acreate_bank=AsyncMock(return_value=SimpleNamespace(bank_id="cybersage-incidents")),
            aretain=AsyncMock(return_value=SimpleNamespace(success=True, items_count=2, operation_id="op-123", operation_ids=["op-123"])),
            arecall=AsyncMock(
                return_value=SimpleNamespace(
                    results=[
                        SimpleNamespace(
                            id="fact-1",
                            text="Prior brute force from 198.51.100.44",
                            type="experience",
                            context="inc",
                            tags=["brute_force"],
                            metadata={"incident_code": "INC-2026-0001"},
                            occurred_start="2026-12-16T12:00:00Z",
                            document_id="doc-1",
                            scores={"rrf": 0.91},
                        )
                    ]
                )
            ),
            areflect=AsyncMock(return_value=SimpleNamespace(text="Synthesized reflection", based_on=[{"id": "fact-1"}])),
            aclose=AsyncMock(return_value=None),
        )
        with patch.object(svc, "_build_client", return_value=fake_client):
            ok_res = await svc.retain(
                db,
                organization_id=org.id,
                org_prefix="cybersage",
                category="incident_memory",
                content="Unique verified incident summary #2 for real SDK test.",
            )
            assert ok_res.success is True
            assert ok_res.operation_id == "op-123"
            fake_client.acreate_bank.assert_awaited()
            fake_client.aretain.assert_awaited_once()

            recalled, meta = await svc.recall(
                db,
                organization_id=org.id,
                org_prefix="cybersage",
                query="198.51.100.44",
                categories=["incident_memory"],
            )
            assert meta["available"] is True
            assert len(recalled) == 1
            assert recalled[0].id == "fact-1"

            ref = await svc.reflect(
                db,
                organization_id=org.id,
                org_prefix="cybersage",
                category="incident_memory",
                query="Summarize brute force patterns",
            )
            assert ref.success is True
            assert ref.text == "Synthesized reflection"
    finally:
        db.close()


def test_end_to_end_learning_across_app_restart(isolated_env):
    """Full Definition-of-Done E2E test including restart persistence and 3-stage learning."""
    from app.core.config import get_settings
    from app.core.database import reconfigure_database
    from app.main import create_app

    # --- Session 1: Login, upload Stage 1, investigate, give feedback, retain in Hindsight ---
    with TestClient(create_app()) as client:
        login_res = client.post(
            "/api/auth/login",
            json={"email": "admin@cybersage.local", "password": "CyberSage!Admin2026"},
        )
        assert login_res.status_code == 200
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Upload Stage 1 logs
        stage1_bytes = (REPO_ROOT / "sample_data" / "demo_scenario" / "stage1_bruteforce_initial.log").read_bytes()
        up1 = client.post(
            "/api/events/upload",
            headers=headers,
            files={"file": ("stage1_bruteforce_initial.log", stage1_bytes, "text/plain")},
        )
        assert up1.status_code == 200
        up1_data = up1.json()
        assert up1_data["ingested_count"] == 6
        assert up1_data["alerts_generated"] >= 1
        inc1_id = up1_data["created_incident_ids"][0]

        # Investigate Stage 1
        inv1 = client.post(
            "/api/investigations/start",
            headers=headers,
            json={"incident_id": inc1_id, "use_hindsight": True},
        )
        assert inv1.status_code == 200
        inv1_data = inv1.json()["investigation"]
        assert inv1_data["recalled_memories_count"] == 0

        # Verify read-only recommendations exist & approve with successful outcome
        recs1 = client.get(f"/api/incidents/{inc1_id}/recommendations", headers=headers).json()
        assert recs1["read_only_mode"] is True
        action_id = recs1["recommendations"][0]["id"]
        app_res = client.post(
            f"/api/remediation/{action_id}/approve",
            headers=headers,
            json={"decision": "approved", "outcome_status": "successful", "effectiveness_score": 5, "notes": "Blocked attacker IP and audited account."},
        )
        assert app_res.status_code == 200
        assert app_res.json()["hindsight_retain"]["success"] is True

        # Submit analyst feedback
        fb_res = client.post(
            f"/api/investigations/{inv1_data['id']}/feedback",
            headers=headers,
            json={
                "verdict": "confirmed_true_positive",
                "recommendation_relevance": 5,
                "memory_helpfulness": 4,
                "comments": "Confirmed brute force from 198.51.100.44 against svc-backup.",
            },
        )
        assert fb_res.status_code == 200
        assert fb_res.json()["hindsight_retain"]["success"] is True

    # --- Simulate Application Restart ---
    get_settings.cache_clear()
    reconfigure_database(f"sqlite:///{isolated_env['db_path'].as_posix()}")

    with TestClient(create_app()) as client2:
        login_res2 = client2.post(
            "/api/auth/login",
            json={"email": "admin@cybersage.local", "password": "CyberSage!Admin2026"},
        )
        assert login_res2.status_code == 200
        headers2 = {"Authorization": f"Bearer {login_res2.json()['access_token']}"}

        # Upload Stage 2 similar incident after restart
        stage2_bytes = (REPO_ROOT / "sample_data" / "demo_scenario" / "stage2_bruteforce_repeat.log").read_bytes()
        up2 = client2.post(
            "/api/events/upload",
            headers=headers2,
            files={"file": ("stage2_bruteforce_repeat.log", stage2_bytes, "text/plain")},
        )
        assert up2.status_code == 200
        inc2_id = up2.json()["created_incident_ids"][0]

        inv2 = client2.post(
            "/api/investigations/start",
            headers=headers2,
            json={"incident_id": inc2_id, "use_hindsight": True},
        )
        assert inv2.status_code == 200
        inv2_data = inv2.json()["investigation"]
        assert inv2_data["used_hindsight_memory"] is True
        assert inv2_data["recalled_memories_count"] >= 1
        assert len(inv2_data["structured_report"]["historical_matches"]) >= 1

        # Upload Stage 3 related incident with different IP & username
        stage3_bytes = (REPO_ROOT / "sample_data" / "demo_scenario" / "stage3_related_lateral_diff_ioc.json").read_bytes()
        up3 = client2.post(
            "/api/events/upload",
            headers=headers2,
            files={"file": ("stage3.json", stage3_bytes, "application/json")},
        )
        assert up3.status_code == 200
        inc3_id = up3.json()["created_incident_ids"][0]

        inv3 = client2.post(
            "/api/investigations/start",
            headers=headers2,
            json={"incident_id": inc3_id, "use_hindsight": True},
        )
        assert inv3.status_code == 200
        inv3_data = inv3.json()["investigation"]
        assert inv3_data["recalled_memories_count"] >= 1
        hist_comp = inv3_data["structured_report"]["historical_comparison"]
        assert len(hist_comp["differences"]) >= 1

        # Verify RBAC blocks viewer from uploading logs
        reg_viewer = client2.post(
            "/api/auth/register",
            json={
                "email": "viewer@cybersage.local",
                "full_name": "Read Only Viewer",
                "password": "ViewerPassword!123",
                "role": "viewer",
            },
        )
        assert reg_viewer.status_code == 201
        v_headers = {"Authorization": f"Bearer {reg_viewer.json()['access_token']}"}
        denied = client2.post(
            "/api/events/upload",
            headers=v_headers,
            files={"file": ("test.log", stage1_bytes, "text/plain")},
        )
        assert denied.status_code == 403
