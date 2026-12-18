# Enterprise Quantum Readiness & Cryptographic Agility Platform

A **synthetic-data prototype** for planning post-quantum cryptography (PQC) migration in a bank: cryptographic
inventory, transparent risk scoring, PKI dependency and readiness assessment, fail-closed migration policy,
maintained-library PQC demonstrations, evidence-gated AI-assisted recommendations with human approval, a tamper-evident
audit log, and executive portfolio views.

> It supports decisions; it does **not** discover or change systems, certify anything, or declare any asset
> "quantum-safe". Scores and thresholds are project-defined, not NIST or regulatory requirements. All data is synthetic.

## Quick start
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q                  # 229+ tests
.venv/bin/python scripts/run_scenarios.py      # runs scenarios A-E, writes docs/demo/
```
Run the API (needs Keycloak settings or it fails closed with 503 - see `docs/keycloak.md`):
```bash
export KEYCLOAK_ADMIN_PASSWORD='choose-a-local-password'
docker compose up -d keycloak
export KEYCLOAK_ISSUER=http://localhost:8080/realms/pqc-capstone KEYCLOAK_AUDIENCE=pqc-api
.venv/bin/uvicorn app.main:app --reload       # API docs at http://127.0.0.1:8000/docs
```
Local quality and security gates: `scripts/check.sh`. Container: `docker build -t pqc-capstone .` (see `docs/devsecops.md`).

## Documentation map
| Topic | Document |
|---|---|
| Orientation, status, open issues | `docs/project-status.md` |
| Architecture (deliverables 1-12), decisions | `docs/enterprise-architecture.md` |
| Standards and concepts | `docs/nist-standards.md` |
| Threat model, risk and control matrix, NIST mapping | `docs/threat-model.md`, `docs/control-matrix.md` |
| Migration roadmap | `docs/migration-roadmap.md` |
| Identity | `docs/keycloak.md` |
| Audit and policy | `docs/audit-and-policy.md` |
| PKI | `docs/pki-migration.md` |
| PQC integration | `docs/pqc-integration.md` |
| AI-assisted assessment and analyst chat (RAG) | `docs/ai-assessment.md` |
| Encryption at rest, signed audit checkpoints, dependency graph | `docs/hardening.md` |
| Independent PQC cross-check (NIST ACVP vectors) | `docs/pqc-crosscheck.md` |
| DevSecOps and test strategy | `docs/devsecops.md` |
| Operations | `docs/operational-model.md` |
| Demonstration | `docs/demo-guide.md`, `docs/demo/scenarios.md`, `docs/demo/dashboard.html` |
| Executive presentation | `docs/executive-presentation.md` |

## Known limits (summary)
Audit protection needs exported signed checkpoints; encryption at rest covers five columns only; SQLite and
`create_all`; manual/CSV data entry and manually entered dependency edges; AI quality unmeasured and the external provider path tested only with a stand-in client;
GitHub workflows not yet run; liboqs/ACVP cross-checks absent. Full list: `docs/project-status.md`.
