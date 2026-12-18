# Project Status

## Completed
- Phase 1 – Foundation: FastAPI app, SQLite wiring, `/health`, tests.

- Phase 2 – Cryptographic Inventory: Asset model, registration API, filtering/search, detail API,
  atomic CSV import (size/encoding/header/row validation, CSV-injection rejection), synthetic sample data.

- Phase 3 – Risk Assessment + Keycloak auth: transparent risk engine (project-defined weights/thresholds),
  append-only assessment history, ranking, summary metrics; OIDC bearer-token validation with viewer/analyst/admin roles.
- Phase 4 – Audit and Governance: hash-chained audit log + verification (with external-checkpoint demo),
  policy profiles A/B/C with fail-closed engine, governed production-PQC setting, evidence references.
- Phase 5 – PKI Architecture: CA hierarchy, profiles, certificate dependency model (linked to assets), trust
  relationships, lifecycle assessment, six-dimension evidence-based PQC readiness, dependency impact.
- Phase 6 – PQC Integration: algorithm registry (18 FIPS parameter sets), provider evaluation, ML-KEM/ML-DSA/SLH-DSA
  demonstrations, cross-front-end check, real loopback TLS 1.3 PQC handshakes, indicative benchmarks, interoperability matrix.
- Phase 7 – AI-Assisted Assessment: approved-only RAG knowledge base with injection scanning, fact/assumption/
  recommendation separation, guardrails, offline-rules + opt-in Claude provider, human approval with separation of duties.
- Phase 8 – DevSecOps: ruff/bandit/pip-audit/coverage gates (`scripts/check.sh`), security headers and rate limiting,
  hardened non-root Docker image (built, run and Trivy-scanned locally), GitHub Actions CI/CodeQL/Dependabot (not yet run on GitHub).
- Phase 9 – Enterprise Portfolio: executive dashboard and evidence-gated roadmap APIs, scenarios A-E runner with generated
  output, all 20 architecture deliverables (architecture, threat model, control matrix, NIST mapping, roadmap, operations,
  presentation), and automated acceptance-criteria tests.
- AI providers: added a local Ollama provider (opt-in, loopback-only). Real run with llama3.1: guardrails accepted 1 of 7 outputs; the rest fell back to offline rules. A larger model, qwen2.5:14b, was accepted on 4 of 4 assessments at about 4x the latency (4 cases, one machine; docs/ai-assessment.md). A real Claude call reached the API but was rejected for lack of credits.
- Analyst chat (RAG): `POST /ai/chat` answers questions from recorded facts and approved reference documents with fact/document citations, guardrails (including a check that figures come from the evidence), opt-in model providers with offline fallback, and a stateless, hash-only audit trail. 30 tests; real run with qwen2.5:14b passed 3 of 4 questions as model output and correctly fell back on the out-of-scope one (smoke test, not an evaluation). Also `scripts/chat_cli.py` and a recorded Q&A pane in the dashboard. Claude chat path is tested with a stand-in client only (no credits).
- Independent cross-check: 170/170 NIST ACVP vectors (ML-KEM-768/1024 keyGen, ML-DSA-44/65/87 keyGen and sigVer external-pure) pass against `cryptography` (docs/pqc-crosscheck.md); not a FIPS validation; encap/decap, sigGen and SLH-DSA not covered.
- Live verification: all 57 routes (89 checks) passed against real Keycloak tokens via `scripts/live_verify.py` (2026-12-19).
- Follow-up hardening (branch followups-gaps-and-verification): field-level AES-256-GCM encryption, signed ML-DSA-65
  audit checkpoints, structured dependency graph (see docs/hardening.md).

## In progress
- All nine phases are built. Remaining work is review, the open issues below, and any real-world validation (live IdP for all endpoints, GitHub CI run).

## Outstanding issues / decisions
- Python 3.14 is in use; re-verify pins if the team standardises on another version.
- Authentication verified against live Keycloak 26.0.8 (dev mode) on 2026-12-18.
- All data is synthetic.
- No audit trail for asset changes/imports yet (Phase 4).
- No PUT/DELETE for assets yet; no dashboard yet (Phase 3).
- CSV upload has no malware scanning; table creation uses create_all (no migrations).
- Audit: signed checkpoints exist but must be exported and stored by the operator; no DB-level immutability or log shipping (see docs/hardening.md).
- Policy approval references are recorded, not verified.
- Evidence is a reference only; no file upload or content verification.
- PKI data is manually entered/asset-linked; no CA connectors, certificate parsing or scanning. scripts/load_sample_pki.py not run against a live server.
- PQC: liboqs not installed (no independent cross-check, no ACVP vectors); OpenSSL CLI required for SLH-DSA/ML-KEM-512; FIPS-validated module status not assessed.
- Rate limiting is per-process and fixed-window (see docs/devsecops.md); PQC endpoints also use an in-process lock.
- AI: Claude provider tested with a stand-in client only (the one real call was rejected for lack of credits); local llama3.1 measured at 1/7 accepted by guardrails; no official NIST text bundled; BM25 only (no embeddings).
- DevSecOps: GitHub workflows never executed (action versions unverified, not SHA-pinned); ~44 unfixed HIGH base-OS findings in the image; no signing/provenance, DAST or deployment pipeline.
- Portfolio: dependency edges are entered manually (no discovery); dashboard HTML is a static snapshot (no live UI/Streamlit); roadmap sequences waves but estimates no dates or costs.
- Docs: control-matrix evidence is test-based; C-24 (automated discovery) is not implemented; C-23, C-25, C-26 are partial.
- Encryption at rest covers five free-text columns only (key in the app environment); not whole-database encryption.
