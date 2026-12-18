# Architecture Overview

> **Superseded in detail by `docs/enterprise-architecture.md`** (all 20 deliverables, decisions and diagrams reflecting what is built). This early overview is kept for the principles and history.

> Synthetic banking context. Project-defined scoring and policies are assumptions, not NIST controls.

## 1. Architecture principles
1. **Visibility before action** - you cannot migrate what you have not inventoried.
2. **Evidence over assertion** - claims of readiness need configuration evidence.
3. **Transparent, configurable scoring** - every score is explainable and reproducible.
4. **Fail closed** - if mandatory policy cannot be satisfied, deny.
5. **Human approval** for material migration decisions; AI advises, never acts.
6. **No hand-rolled cryptography** - maintained libraries only.
7. **Auditability** - every material change is recorded in a tamper-evident log.
8. **Local-first, evolvable** - SQLite now, PostgreSQL later via configuration.

## 2. Context diagram

```mermaid
flowchart LR
  EA[Enterprise Architect] --> P
  CISO[CISO / Risk] --> P
  PKI[PKI Team] --> P
  Dev[DevSecOps] --> P
  P((PQC Readiness Platform))
  P <--> CMDB[(CMDB / Asset sources - CSV now)]
  P <--> CA[Certificate Authorities / trust stores - later]
  P <--> NIST[NIST publications - RAG corpus]
  P <--> LLM[LLM provider - provider independent]
```

## 3. Logical architecture

```mermaid
flowchart TB
  UI[Static executive dashboard - Streamlit not built] --> API[FastAPI API layer]
  API --> INV[Inventory service]
  API --> RISK[Risk engine]
  API --> POL[Policy engine]
  API --> AUD[Audit service]
  API --> AI[AI-assisted assessment]
  INV --> DB[(SQLite -> PostgreSQL)]
  RISK --> DB
  AUD --> DB
  AI --> RAG[(RAG knowledge base)]
  AI --> LLM[LLM provider]
  POL --> REG[PQC algorithm registry]
```

## 4. Component map (14 logical components)
Inventory, Discovery/Import, Risk Engine, Readiness Scoring, Dependency Mapping, PKI Assessment,
Policy Engine, Algorithm Registry, Migration Recommendations, AI Assessment, Audit/Evidence,
Dashboard/Reporting, API Integration, Security/Governance. Each is introduced in the phase noted
in the roadmap; the repository grows only as needed.

## 5. Data flow (Phase 2 scope)

```mermaid
flowchart LR
  CSV[CSV upload] --> V[Validate: size, type, columns, ranges, CSV-injection checks]
  V --> S[Inventory service]
  Manual[Manual registration] --> S
  S --> DB[(Assets table)]
  DB --> Q[List / filter / detail API]
```

## 6. Deployment (target)
Docker container running FastAPI + Streamlit, SQLite volume (prototype) -> PostgreSQL, GitHub
Actions CI, Terraform later. Secrets via environment/secret store, never source code.

## 7. Security architecture (target)
AuthN/Z with least-privilege roles, input validation (Pydantic), parameterised queries via the
ORM, secure upload handling, rate limiting, audit logging, dependency and container scanning,
prompt-injection controls for imported documents, human approval gates.

## 8. Phased roadmap

| Phase | Outcome |
|---|---|
| 1 Foundation | App, DB, health, tests |
| 2 Inventory | Asset model, API, CSV import, sample data |
| 3 Risk | Scoring engine, categories, summaries |
| 4 Audit and governance | Hash-chained audit, policy config, evidence refs |
| 5 PKI | CA/cert/trust model, lifecycle assessment |
| 6 PQC integration | Algorithm registry, maintained-library demos, benchmarks |
| 7 AI assessment | RAG, recommendations, human approval |
| 8 DevSecOps | Docker, CI, scanning |
| 9 Portfolio | Diagrams, threat model, dashboard, demo scenarios |

## 9. Expected final demonstration
Import the synthetic banking inventory; show ranked risk (payment API and customer database
Critical); evaluate a PQC pilot policy that fails closed in production; run ML-KEM / ML-DSA /
SLH-DSA demos via a maintained library with honest benchmarks; have the AI explain a priority with
cited sources; require and record a human approval; verify the audit chain and show it detecting
tampering.

## 10. Risks, assumptions and limitations
- Scoring weights/thresholds are project-defined, not NIST-prescribed.
- Hash-chained audit logs are tamper-*evident* only: an attacker who can rewrite the whole
  database and recompute the chain is not detected. Production needs external anchoring/WORM
  storage or signed checkpoints.
- PQC demos are not evidence of production security; protocol/PKI/HSM support varies and must be
  verified per product.
- AI output can be wrong or manipulated by hostile documents; it is advisory and logged.
- Authentication is implemented (Keycloak OIDC) but the prototype is not hardened for public exposure. CSV upload has size/type/injection checks but no virus scanning.
- No compliance is claimed; controls only supply evidence for an assessment.
