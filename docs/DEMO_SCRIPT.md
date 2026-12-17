# CyberSage AI — Hackathon Live Demo Script

**Tagline:** *Investigate Once. Remember Forever. Defend Smarter.*

## 1. Prerequisites
1. Start the full stack via Docker Compose (`docker compose up --build -d`) **or** run locally with `MEMORY_MODE=test_mock` / live Hindsight (`http://localhost:8888`) and `GROQ_API_KEY` set in `.env`.
2. Open the SOC Console at `http://localhost:5173` (dev) or `http://localhost:3000` (Docker).
3. Sign in with `admin@cybersage.local`.

## 2. 3-Stage Self-Learning Demonstration Walkthrough

### Stage 1 — Initial Incident (No Historical Memory)
- **Action:** Navigate to **Reports & Demo** (or upload `sample_data/demo_scenario/stage1_bruteforce_initial.log` via **Events**).
- **What happens:**
  - The log parser normalizes 6 failed SSH authentication attempts targeting `svc-backup` from `198.51.100.44`.
  - The threat detector creates an alert (`T1110` Brute Force) and incident `INC-2026-0001`.
  - The AI Investigation Agent queries Hindsight (`arecall`), finds `0` prior memories, generates baseline investigation and read-only remediation recommendations, and retains the validated findings (`aretain`) across `incident_memory`, `threat_pattern_memory`, and `investigation_memory`.
  - Analyst feedback and successful remediation outcome are also retained in `remediation_memory` and `analyst_feedback_memory`.

### Stage 2 — Repeat Attack with Shared Indicators (Hindsight Recall & Correlation)
- **Action:** Restart the backend (optional, to prove persistence!) and upload `sample_data/demo_scenario/stage2_bruteforce_repeat.log`.
- **What happens:**
  - The attacker from `198.51.100.44` repeats the brute-force against `svc-backup` on `app-db-02` and **succeeds**.
  - Before investigating, the agent recalls Stage 1 memories from Hindsight (`recalled_memories_count >= 1`).
  - The Correlation Engine matches Stage 1 with shared `source_ip`, `username`, and `T1110`, surfaces which remediation succeeded previously, and elevates priority on credential/MFA reset.

### Stage 3 — Related Attack Pattern with Different Indicators (Context-Aware Reasoning)
- **Action:** Upload `sample_data/demo_scenario/stage3_related_lateral_diff_ioc.json` (source IP `203.0.113.99`, user `ops-deploy`, host `k8s-worker-04`).
- **What happens:**
  - Hindsight recalls prior brute-force & compromise patterns, while the Correlation Engine explicitly lists **Shared Indicators** (`category`, `T1110`, `T1078`) alongside **Different Indicators** (`source_ip`, `username`).
  - The agent avoids blindly copying Stage 1 conclusions and generates host/account-specific recommendations.

### Interactive SOC AI Assistant Check
- Navigate to **AI Assistant** and click:
  - *"Have we encountered IP 198.51.100.44 before?"*
  - *"Which remediation worked previously?"*
  - *"What knowledge has the agent learned?"*
- Point out the **Hindsight Provenance** block showing exact recalled memory items and scores.
