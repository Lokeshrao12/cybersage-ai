# CyberSage AI — System Architecture

## High-Level Architecture Diagram

```mermaid
flowchart TB
    subgraph UI["Frontend (React + Vite + TypeScript + Tailwind + Recharts)"]
        SOC["SOC Dashboard / Event Explorer / Incident Investigation / Memory Dashboard / AI Assistant"]
    end

    subgraph API["Backend (FastAPI + Python 3.12+ + WebSocket)"]
        AUTH["JWT Auth & RBAC (Admin, Analyst, Engineer, Viewer)"]
        INGEST["Log Ingestion & Normalization Engine"]
        DETECT["Sigma YAML + Behavioral Threat Detector"]
        AGENT["Autonomous 13-Step Investigation Agent"]
        CORR["Deterministic Incident Correlation Engine"]
        RCA["Root Cause Analysis & Timeline Engine"]
        REM["Read-Only Remediation Engine"]
    end

    subgraph DATA["Data, AI & Persistent Memory"]
        PG[("PostgreSQL (15 Normalized Tables)")]
        REDIS[("Redis Cache / Coordination")]
        HS[("Vectorize Hindsight Server (6 Memory Banks + Mental Models)")]
        GROQ["Groq LLM API (Structured JSON Reasoning)"]
    end

    SOC <-->|"REST API + JWT + WS /ws/events"| AUTH
    AUTH --> INGEST
    INGEST -->|"Normalized Events"| PG
    INGEST --> DETECT
    DETECT -->|"Alerts, Incidents, IOCs, MITRE"| PG
    AGENT -->|"Recall & Reflect"| HS
    AGENT --> CORR
    AGENT --> RCA
    AGENT --> REM
    AGENT <-->|"Structured Synthesis"| GROQ
    AGENT -->|"Retain Validated Findings & Outcomes"| HS
    CORR --> PG
    RCA --> PG
    REM --> PG
```

## Hindsight Memory Architecture

CyberSage AI organizes persistent memory into **6 isolated Hindsight banks** per organization (configured with skepticism=4, literalism=5, empathy=2 via `acreate_bank`) plus standing **Mental Models** (`acreate_mental_model`):

1. `*-incidents` (`incident_memory`) — Validated incident summaries, affected users/hosts, confirmed IOCs, root causes.
2. `*-patterns` (`threat_pattern_memory`) — Recurring attack sequences, MITRE ATT&CK behaviors.
3. `*-investigations` (`investigation_memory`) — Effective investigation steps and verification workflows.
4. `*-remediations` (`remediation_memory`) — Remediation actions and verified **successful vs failed** outcomes.
5. `*-feedback` (`analyst_feedback_memory`) — SOC analyst verdicts, corrections, and relevance scores.
6. `*-org-knowledge` (`organizational_knowledge`) — Environment baselines and authorized administrative context.

Every Hindsight `retain`, `recall`, and `reflect` operation is traced via `memory_references` in PostgreSQL without storing raw noisy log lines in memory.
