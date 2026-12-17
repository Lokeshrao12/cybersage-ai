# CyberSage AI

**Self-Learning Cybersecurity Incident Intelligence & Response Agent**  
*Investigate Once. Remember Forever. Defend Smarter.*

CyberSage AI is a full-stack SOC investigation platform powered by **Vectorize Hindsight** persistent memory, **Groq** LLM inference, **Sigma** detection rules, and **MITRE ATT&CK** mapping. Unlike stateless AI assistants, CyberSage AI retains validated investigation knowledge, attack patterns, analyst feedback, and remediation outcomes across sessions and restarts.

---

## Key Capabilities

- **Multi-Format Security Log Ingestion**: Windows Security Event Logs (JSON/text), Linux `auth.log`, Firewall logs, Apache/Nginx access logs, CSV, JSON/NDJSON, and RFC Syslog with SHA-256 deduplication and malformed-line diagnostics.
- **Intelligent Threat Detection Engine**: YAML Sigma rule evaluator (`sigma_rules/*.yml`) + behavioral correlation (brute-force, brute-force-then-compromise, privilege escalation, encoded PowerShell, audit log clearing, lateral movement, SQLi/XSS/path traversal, synthetic IOC threat feed). Explicitly separates `confirmed_evidence`, `suspicious_indicator`, and `hypothesis`.
- **Hindsight Persistent Memory Engine**: Real integration with `hindsight-client` (`acreate_bank`, `acreate_mental_model`, `aretain`, `arecall`, `areflect`, `aget_version`) organized into 6 cybersecurity memory banks (`incident_memory`, `threat_pattern_memory`, `investigation_memory`, `remediation_memory`, `analyst_feedback_memory`, `organizational_knowledge`). Never fakes Hindsight success when unreachable.
- **Autonomous AI Investigation Agent**: 13-step workflow with Groq structured JSON reasoning, side-by-side **Without Memory vs With Hindsight** comparison, and full evidence traceability.
- **Historical Incident Correlation & RCA**: Deterministic weighted similarity scoring (IPs, username, category, MITRE ATT&CK Jaccard, IOC Jaccard, temporal/sequence) and chronological timeline reconstruction.
- **Read-Only Safe Remediation**: Advisory remediation recommendations with historical success/failure context and mandatory analyst approval (`READ_ONLY_INVESTIGATION_MODE=true` by default—no automatic destructive actions).
- **Enterprise Dark SOC Dashboard**: React + Vite + TypeScript + Tailwind + Recharts + WebSocket live stream across 13 functional views.

---

## Project Structure

```text
cybersage-ai/
├── backend/
│   ├── alembic/                 # PostgreSQL/SQLAlchemy migrations
│   ├── app/
│   │   ├── agents/              # Autonomous Investigation Agent & Groq LLM service
│   │   ├── api/                 # FastAPI REST endpoints
│   │   ├── core/                # Config, database, JWT/bcrypt/RBAC/audit/rate-limiting
│   │   ├── correlation/         # Deterministic historical correlation engine
│   │   ├── detection/           # Sigma YAML evaluator & behavioral threat detector
│   │   ├── investigation/       # Root Cause Analysis & timeline engine
│   │   ├── memory/              # Vectorize Hindsight persistent memory integration
│   │   ├── models/              # 15 normalized SQLAlchemy tables
│   │   ├── remediation/         # Read-only remediation recommendation engine
│   │   ├── schemas/             # Pydantic validation schemas
│   │   └── services/            # Log ingestion & WebSocket broadcaster
│   ├── tests/                   # Unit, Sigma, Hindsight SDK, and E2E restart tests
│   └── requirements.txt
├── frontend/                    # React + Vite + TypeScript SOC Console
├── sample_data/                 # Synthetic Windows, Linux, Firewall, Nginx & 3-Stage Demo datasets
├── sigma_rules/                 # YAML Sigma detection rules
├── docs/                        # Architecture diagram & Hackathon demo script
├── docker-compose.yml           # Full stack: Postgres, pgvector, Hindsight, Redis, Backend, Frontend
└── .env.example
```

---

## Quick Start

### Option 1: Full Production Stack with Docker Compose (Recommended)

1. Copy `.env.example` to `.env` and add your `GROQ_API_KEY` and a strong `SECRET_KEY`:
   ```bash
   cp .env.example .env
   ```
2. Launch PostgreSQL, pgvector, Vectorize Hindsight (`:8888` / `:9999`), Redis, FastAPI Backend (`:8000`), and React Frontend (`:3000`):
   ```bash
   docker compose up --build -d
   ```
3. Open `http://localhost:3000` and sign in with the bootstrap admin credentials in `.env` (`admin@cybersage.local` / `CyberSage!Admin2026`).

### Option 2: Local Development (Bare Metal)

**Backend:**
```bash
cd backend
pip install -r requirements.txt
# Option A: With live Hindsight server running on http://localhost:8888 (MEMORY_MODE=hindsight)
# Option B: Isolated local mode without Docker (MEMORY_MODE=test_mock LLM_MODE=test_mock)
uvicorn app.main:app --reload --port 8000
```
API docs (Swagger/OpenAPI) are served at `http://127.0.0.1:8000/docs`.

**Frontend:**
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

---

## Running Automated Tests

**Backend (`pytest`):**
```bash
cd backend
pytest tests/test_cybersage.py -v
```

**Frontend (`vitest` & production build):**
```bash
cd frontend
npm run test
npm run build
```

---

## Documentation
- [System Architecture](docs/ARCHITECTURE.md)
- [3-Stage Hackathon Demo Script](docs/DEMO_SCRIPT.md)
