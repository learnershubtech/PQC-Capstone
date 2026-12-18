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

## In progress
- Awaiting confirmation to start Phase 8 (DevSecOps).

## Outstanding issues / decisions
- Python 3.14 is in use; re-verify pins if the team standardises on another version.
- Rate limiting not yet implemented. Authentication verified against live Keycloak 26.0.8 (dev mode) on 2026-12-18.
- All data is synthetic.
- No audit trail for asset changes/imports yet (Phase 4).
- No PUT/DELETE for assets yet; no dashboard yet (Phase 3).
- CSV upload has no malware scanning; table creation uses create_all (no migrations).
- Audit: no signed checkpoints, DB-level immutability or log shipping (see docs/audit-and-policy.md).
- Policy approval references are recorded, not verified. Rate limiting still not implemented.
- Evidence is a reference only; no file upload or content verification.
- PKI data is manually entered/asset-linked; no CA connectors, certificate parsing or scanning. scripts/load_sample_pki.py not run against a live server.
- PQC: liboqs not installed (no independent cross-check, no ACVP vectors); OpenSSL CLI required for SLH-DSA/ML-KEM-512; FIPS-validated module status not assessed.
- PQC endpoints use an in-process lock, not real rate limiting.
- AI: Claude provider tested with a stand-in client only (no live call, model quality unmeasured); no official NIST text bundled; BM25 only (no embeddings).
