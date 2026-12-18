# Enterprise Architecture (Deliverables 1-12)

> Synthetic banking context. Scores, thresholds, wave rules and policy profiles are **project-defined
> prioritisation aids, not NIST or regulatory requirements**. Diagrams show what exists in this repository;
> items marked *target* are not built.

## 1. Business problem and solution overview
A bank's security depends on public-key cryptography (TLS, certificates, signatures, key exchange) that a
sufficiently large quantum computer could break. Two problems follow:
- **Harvest now, decrypt later (HNDL):** traffic or data captured today under quantum-vulnerable key
  establishment could be decrypted later. This matters most for data that must stay confidential for many years.
- **Forgery after the fact:** quantum-vulnerable signatures matter where trust must outlive the algorithm
  (roots, firmware, long-lived documents).

The hard part for an enterprise is not the algorithm - it is **knowing where cryptography is used, who depends on
it, what is safe to change first, and proving each step**. The platform is a decision-support system:

| Question | Where answered |
|---|---|
| What cryptography do we use and where? | Inventory (`/assets`, CSV import) |
| What matters most? | Transparent risk engine (`/risk`) |
| What depends on which CA / certificate? | PKI model and assessment (`/pki`) |
| What may we change, where, with what evidence? | Policy engine (`/policy`) |
| Can the algorithms actually run on maintained software? | PQC registry, demos, TLS check (`/pqc`) |
| What should we do next, and who decided? | AI-assisted assessment with human approval (`/ai`), roadmap (`/portfolio/roadmap`) |
| Can we prove what happened? | Hash-chained audit log (`/audit`) |

It does **not** discover cryptography automatically, change any system, or certify anything.

## 2. Business capability map
```mermaid
flowchart TB
  subgraph Discover
    A1[Cryptographic inventory]:::built
    A2[Automated discovery / scanning]:::target
  end
  subgraph Assess
    B1[Risk scoring and ranking]:::built
    B2[PKI lifecycle and dependency assessment]:::built
    B3[PQC readiness evidence per CA]:::built
  end
  subgraph Decide
    C1[Policy evaluation, fail closed]:::built
    C2[AI-assisted recommendations]:::built
    C3[Human approval, separation of duties]:::built
  end
  subgraph Prove
    D1[Hash-chained audit log]:::built
    D2[Evidence references]:::built
    D3[External audit anchoring / WORM]:::target
  end
  subgraph Plan
    E1[Evidence-gated roadmap]:::built
    E2[Executive dashboard]:::built
    E3[Change execution / orchestration]:::target
  end
  classDef built fill:#e6f4ea,stroke:#2e7d32;
  classDef target fill:#f5f5f5,stroke:#999,stroke-dasharray: 4 3;
```

## 3. Architecture principles
1. **Visibility before action.** 2. **Evidence over assertion** (no "ready" or "quantum-safe" without evidence).
3. **Transparent, reproducible scoring.** 4. **Fail closed.** 5. **Human approval** for material decisions; AI advises.
6. **No hand-rolled cryptography.** 7. **Tamper-evident auditability.** 8. **Least privilege** (viewer < analyst < admin).
9. **Local-first, evolvable.** 10. **Honest limits:** every document states what is not verified.

## 4. Context diagram
```mermaid
flowchart LR
  EA[Enterprise architect] --> P
  CISO[CISO / risk] --> P
  PKIT[PKI team] --> P
  SecEng[Security engineering] --> P
  P((PQC Readiness Platform))
  KC[Keycloak - OIDC identity]:::ext
  P -- validates tokens --> KC
  CMDB[(CMDB / asset sources - CSV today)]:::ext --> P
  LLM[External LLM - optional, off by default]:::opt
  P -. approved facts and passages only .-> LLM
  OSSL[OpenSSL 3.5 CLI / cryptography library] --- P
  classDef ext fill:#eef;
  classDef opt fill:#fff3cd,stroke:#c9a227,stroke-dasharray: 4 3;
```

## 5. Logical architecture
```mermaid
flowchart TB
  subgraph Edge
    SEC[Security middleware: headers, rate limit]
    AUTH[OIDC bearer validation + roles]
  end
  subgraph Services
    INV[Inventory] --- RISK[Risk engine]
    PKI[PKI assessment] --- POL[Policy engine]
    PQC[PQC registry, demos, TLS check, benchmarks]
    KB[Knowledge base RAG] --> AI[AI assessment + guardrails]
    PORT[Portfolio: dashboard, roadmap]
  end
  AUD[(Audit chain)]
  DB[(SQLite -> PostgreSQL target)]
  SEC --> AUTH --> Services
  Services --> DB
  Services --> AUD
  AUD --> DB
```

## 6. Application architecture
```mermaid
flowchart LR
  subgraph routes[app/routes]
    R1[inventory] & R2[risk] & R3[pki] & R4[pqc] & R5[governance] & R6[ai] & R7[portfolio]
  end
  R1 --> S1[inventory_service]
  R2 --> S2[assessment_service] --> E1[risk_engine]
  R3 --> S3[pki_service]
  R4 --> S4[pqc_demos / pqc_bench / pqc_matrix] --> P1[pqc_providers] --> REG[pqc_registry]
  R5 --> S5[audit_service + policy_engine]
  R6 --> S6[ai_service] --> C1[ai_context] & G1[ai_guardrails] & PR[ai_providers] & K1[knowledge_service]
  R7 --> S7[portfolio_service] --> S2 & S3 & C1
  S1 & S2 & S3 & S5 & S6 --> AUD[audit_service.record]
  AUTH[auth.py roles] -. gates .-> routes
```
| Module | Responsibility | Key files |
|---|---|---|
| API layer | Routers, validation, role checks | `app/routes/*.py`, `app/schemas.py`, `app/auth.py` |
| Inventory | Asset CRUD-lite, atomic CSV import | `app/inventory_service.py` |
| Risk | Weighted score (Decimal), categories, history | `app/risk_engine.py`, `app/assessment_service.py` |
| Governance | Audit chain, policy engine, evidence | `app/audit_service.py`, `app/policy_engine.py` |
| PKI | Hierarchy, profiles, certificates, trust, readiness | `app/pki_service.py` |
| PQC | Registry (18 parameter sets), providers, demos, benchmarks | `app/pqc_*.py` |
| AI | Fact base, retrieval, providers, guardrails, approval | `app/ai_*.py`, `app/knowledge_service.py` |
| Portfolio | Dashboard, roadmap | `app/portfolio_service.py` |
| Hardening | Headers, rate limiter | `app/security.py` |

## 7. Data architecture
```mermaid
erDiagram
  assets ||--o{ risk_assessments : "append-only history"
  assets ||--o{ evidence : "references"
  assets ||--o{ certificates : "uses"
  assets ||--o{ ai_recommendations : "assessed in"
  pki_components ||--o{ pki_components : "parent"
  pki_components ||--o{ certificates : "issues"
  pki_components ||--o{ pqc_readiness_records : "6 dimensions"
  pki_components ||--o{ trust_relationships : "trusts"
  pki_components ||--o{ certificate_profiles : "defines"
  certificate_profiles ||--o{ certificates : "profile"
  knowledge_documents ||--o{ knowledge_chunks : "chunks"
  assets ||--o{ asset_dependencies : "depends on / depended on by"
  audit_events ||--o{ audit_checkpoints : "signed head"
  audit_events }o--o{ assets : "entity_id (loose)"
  policy_settings }o--o{ audit_events : "changes audited"
```
- **No cryptographic keys or private material are stored in the database** (encryption keys and the signing seed come from the environment). Certificates are metadata only; evidence is a reference (optionally a SHA-256), not a file.
- `risk_assessments`, `audit_events` are append-only (ORM guard; raw SQL can bypass - see threat model).
- Classification: all data is synthetic here. For real use, the inventory itself is sensitive (it maps weaknesses).

## 8. Security architecture
```mermaid
flowchart LR
  U[User] -->|HTTPS, target| GW[Reverse proxy / ingress - target]
  GW --> SEC[Headers + rate limit]
  SEC --> AUTH[JWT: signature via JWKS, iss, aud, exp, sub; roles]
  AUTH --> ROUTES[Role-gated routes]
  ROUTES --> VAL[Pydantic validation, CSV-injection checks]
  VAL --> SVC[Services]
  SVC --> AUD[(Audit)]
  SVC --> DB[(DB)]
  KC[Keycloak] -. JWKS .-> AUTH
```
Trust boundaries: internet/user → proxy → app → database; app → Keycloak (JWKS); app → optional external LLM
(opt-in); container → host (non-root, read-only, no capabilities). Details: `docs/threat-model.md`,
`docs/control-matrix.md`, `docs/keycloak.md`.

## 9. PKI architecture
```mermaid
flowchart TB
  ROOT[ROOT-CA-01 offline root] --> INT[INT-CA-01 intermediate]
  INT --> ISS1[ISS-CA-TLS-01 issuing]
  INT --> ISS2[ISS-CA-LEGACY-02 issuing - legacy]
  ISS1 --> C1[payments certificate] & C2[customer-database certificate]
  ISS2 --> C3[HR / developer certificates]
```
The model records hierarchy, key storage, CRL/OCSP, certificate profiles, trust relationships and six PQC-readiness
dimensions (certificate algorithm, profile format, CA signing, client/server support, trust-chain interoperability,
HSM support). A change to a CA lists every descendant and dependent asset (blast radius). Readiness is **never
inferred**: each dimension needs recorded evidence, and the overall line counts only *validated* dimensions.

## 10. PQC migration architecture
```mermaid
flowchart LR
  W0[Wave 0: establish evidence] --> W1[Wave 1: pilot in Test / Development]
  W1 --> W2[Wave 2: pre-production validation]
  W2 --> W3[Wave 3: production change - separate approval]
  POL{{Policy engine: profile A / B / C}} -. gates .-> W1
  POL -. gates .-> W3
  EVID[(Evidence + readiness records)] -. unlocks .-> W0
```
- Profiles: **A** classical legacy (all environments), **B** PQC pilot, **C** algorithm-diversity pilot (B and C: Test/Development only).
- **No PQC to classical downgrade**; production PQC is a governed setting (admin plus an approval reference), off by default.
- ML-KEM (FIPS 203) key establishment, ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) signatures; hybrid key exchange
  only where a protocol specification defines it (the TLS check uses `X25519MLKEM768`). No ad-hoc hybrids.
- Algorithm demos use maintained software (PyCA `cryptography`, OpenSSL 3.5). They are library-level evidence, not
  production evidence.

## 11. AI-assisted assessment architecture
```mermaid
flowchart LR
  DB[(Inventory, risk, PKI, evidence, policy)] --> CTX[Fact base F1..Fn + assumptions + deterministic missing evidence]
  KB[(Approved knowledge only)] --> RET[BM25 retrieval K1..Kn]
  CTX & RET --> PRV{Provider}
  PRV -->|default / fallback| OFF[offline-rules]
  PRV -->|opt-in| LLM[Claude via official SDK]
  OFF & LLM --> GR[Guardrails]
  GR --> REC[Recommendation: pending_review]
  REC --> HUM[Human decision, different person]
  HUM --> AUD[(Audit)]
```
Details and limits: `docs/ai-assessment.md`.

## 12. Integration architecture
```mermaid
flowchart LR
  CSV[CSV inventory file] -->|POST /assets/import| API[Platform API]
  KC[Keycloak] <-->|JWKS, token validation| API
  API -->|subprocess, fixed args| OSSL[OpenSSL 3.5 CLI]
  API -->|in-process| CRY[PyCA cryptography]
  API -. opt-in, HTTPS .-> ANT[Anthropic API]
  API -->|export head hash| CHK[(External checkpoint store - operator managed)]
  API --> SIEM[SIEM / log shipping - target]:::target
  classDef target fill:#f5f5f5,stroke:#999,stroke-dasharray: 4 3;
```
| Integration | Direction | Today | Target |
|---|---|---|---|
| Keycloak (OIDC) | App reads JWKS, validates tokens | Verified live once (dev mode) | Production IdP, short token lifetimes, MFA at the IdP |
| Asset sources | Into platform | CSV upload (1 MB, 5,000 rows) | CMDB / scanner connectors |
| CAs / trust stores | Into platform | Manual entry | CA connectors, certificate parsing |
| LLM provider | Out of platform, opt-in | Off by default; mock-tested only | Reviewed data-classification, private endpoint |
| Evidence stores | References | Reference string + optional SHA-256 | Evidence vault with verification |
| Audit sink | Out of platform | Signed checkpoint documents exported by an operator | SIEM, WORM storage, scheduled export |

## 13. Architecture decisions
Each decision: **driver, decision, alternatives, security, operations, cost/complexity, risks and mitigations.**

### AD-1 Transparent, project-defined risk scoring
- **Driver:** a CISO panel must be able to explain why asset X outranks Y.
- **Decision:** weighted sum (0.35/0.30/0.20/0.15) with fixed thresholds; migration complexity reported separately; every assessment stores its inputs and model version.
- **Alternatives:** opaque ML score; qualitative RAG ratings only; an external vendor score.
- **Security:** reproducible and auditable; inputs are owner-supplied and can be gamed.
- **Operations:** weights are configurable and validated (must sum to 1).
- **Cost/complexity:** very low.
- **Risks / mitigations:** false precision - labelled "project-defined, not NIST"; inputs need independent verification (stated in every assumptions list).

### AD-2 Keycloak OIDC resource server
- **Driver:** enterprises already have an IdP; do not build credentials handling.
- **Decision:** validate JWT signature (JWKS), issuer, audience, expiry; asymmetric algorithms only; realm roles map to viewer/analyst/admin; fail closed (503) if unconfigured.
- **Alternatives:** API keys; local users; mTLS only.
- **Security:** no passwords in the app; relies on correct IdP configuration. The demo realm contains dev-only users and must not be used in production.
- **Operations:** needs JWKS reachability and clock sync.
- **Cost/complexity:** moderate (IdP to run).
- **Risks / mitigations:** JWKS outage - requests with unverifiable tokens are rejected; key rotation relies on PyJWT's cached `PyJWKClient` refetch behaviour, which was **not tested** here.

### AD-3 Hash-chained audit log
- **Driver:** evidence of who decided what.
- **Decision:** SHA-256 chain over canonical events, ORM-level append-only guard, verification endpoint with optional external checkpoint, and signed ML-DSA-65 checkpoints exported outside the application (`docs/hardening.md`).
- **Alternatives:** plain table; blockchain; managed WORM/ledger service.
- **Security:** the chain alone is tamper-evident only: a full rewrite is undetected without an external checkpoint; with a signed checkpoint held outside the app it is detected (both shown in tests). Raw SQL bypasses the ORM guard. Events after the latest checkpoint rely on the plain chain; a stolen signing seed can forge checkpoints.
- **Operations:** periodically store `/audit/head` somewhere the app cannot write.
- **Cost/complexity:** low.
- **Risks / mitigations:** truncation - external checkpoint; the dashboard reports internal validity only and says so.

### AD-4 Fail-closed policy engine with governed production flag
- **Driver:** prevent accidental PQC rollout to production and unreviewed downgrades.
- **Decision:** explicit profile selection per request; no PQC to classical downgrade; production PQC off unless an admin enables it with an approval reference; every decision audited.
- **Alternatives:** static config file; no policy layer.
- **Security:** approval references are **recorded, not verified** against a change-management system.
- **Operations:** profiles live in `policies/crypto-profiles.json` (change control needed).
- **Cost/complexity:** low.
- **Risks / mitigations:** a stolen admin token could flip the flag - audited, and admin role should require MFA at the IdP.

### AD-5 Maintained cryptographic libraries only
- **Driver:** never implement primitives by hand.
- **Decision:** PyCA `cryptography` (OpenSSL backend) for ML-KEM/ML-DSA; OpenSSL 3.5 CLI for SLH-DSA, ML-KEM-512 and TLS handshakes; cross-checks between the two.
- **Alternatives:** liboqs (evaluated, not installed: native build); pure-Python implementations (rejected).
- **Security:** both front-ends share OpenSSL, so the cross-check is not independent; no FIPS-validated module claim.
- **Operations:** container ships OpenSSL 3.5 (Debian 13); version drift must be tracked.
- **Cost/complexity:** low.
- **Risks / mitigations:** library bugs - dependency scanning and updates; no key material is returned by any endpoint.

### AD-6 SQLite behind SQLAlchemy
- **Driver:** zero-setup local prototype with a path to a server database.
- **Decision:** SQLite via `DATABASE_URL`; tables from `create_all`.
- **Alternatives:** PostgreSQL now; document store.
- **Security:** field-level AES-256-GCM on five free-text columns (opt-in, key in the environment); everything else is protected by file permissions only.
- **Operations:** single writer; no migrations (Alembic is a target); back up the file.
- **Cost/complexity:** lowest now, migration work later.
- **Risks / mitigations:** concurrency limits - single replica; move to PostgreSQL before multi-user use.

### AD-7 Provider-independent AI layer, offline by default
- **Driver:** useful explanation without sending bank data to a third party by default.
- **Decision:** deterministic `offline-rules` provider is the default and the fallback; Claude is opt-in (`PQC_AI_EXTERNAL_ENABLED=true`); retrieval is BM25 over *approved* documents; output validated by guardrails.
- **Alternatives:** LLM-only; embeddings + vector DB; autonomous agent.
- **Security:** prompt injection is bounded by approval gating, quarantine, untrusted-data framing and independent output validation; external calls send facts and passages (audited by hash and size).
- **Operations:** cost and latency only when the external provider is enabled.
- **Cost/complexity:** moderate.
- **Risks / mitigations:** wrong but well-formed advice - human approval, citations to facts; model quality **not measured** (no live call was made).

### AD-8 Human approval with separation of duties
- **Driver:** AI and analysts must not self-approve.
- **Decision:** recommendations and knowledge documents start pending; approvers must hold the admin role and differ from the requester; stale recommendations cannot be approved; approval applies nothing.
- **Alternatives:** auto-apply; single-person approval.
- **Security:** identity is the token's username; collusion and shared accounts are out of scope.
- **Operations:** needs at least two admins.
- **Cost/complexity:** low.
- **Risks / mitigations:** approval fatigue - facts and sources are shown with each recommendation.

### AD-9 Static executive dashboard instead of Streamlit
- **Driver:** the master prompt lists Streamlit "later"; a dashboard was needed without new runtime dependencies.
- **Decision:** `GET /portfolio/dashboard` (JSON) plus a self-contained, escaped, script-free HTML export (`docs/demo/dashboard.html`).
- **Alternatives:** Streamlit app; a JavaScript SPA.
- **Security:** no extra attack surface or authentication path; the HTML is a snapshot, not a live view.
- **Operations:** regenerate with `scripts/run_scenarios.py` or from the API.
- **Cost/complexity:** low; less interactive. A live UI behind Keycloak remains future work.
- **Risks / mitigations:** stale snapshots - the page states its generation date and synthetic status.

### AD-10 In-process rate limiting
- **Driver:** cheap protection for expensive PQC and AI endpoints.
- **Decision:** per-client fixed-window limiter; `X-Forwarded-For` trusted only by explicit opt-in.
- **Alternatives:** gateway/WAF only; Redis-backed limiter.
- **Security:** per-process, burst-tolerant; not a DoS defence.
- **Operations:** tune via environment variables; add a gateway limit in production.
- **Cost/complexity:** minimal.
- **Risks / mitigations:** multi-replica multiplication - documented; limiter table bounded and fails closed.
