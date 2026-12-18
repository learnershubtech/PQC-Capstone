# Migration Roadmap (Deliverable 16)

> Sequencing and gates only. **No dates, durations, costs or staffing are estimated**: they depend on vendor
> support, change windows and organisational factors this platform cannot see. Wave rules are project-defined,
> not a NIST or regulatory timeline. The live version for your data is `GET /portfolio/roadmap`.

## 1. Principle
Evidence first, pilot outside production, validate before production, and treat any production change as a separate,
independently approved decision. The platform never places an asset in the production wave on its own.

## 2. Waves
```mermaid
flowchart LR
  W0["Wave 0<br/>Establish evidence"] --> W1["Wave 1<br/>Pilot in Test / Development"]
  W1 --> W2["Wave 2<br/>Pre-production validation"]
  W2 --> W3["Wave 3<br/>Production change<br/>(separately approved)"]
```

| Wave | Who is placed here | Exit criteria (all required) |
|---|---|---|
| 0 Establish evidence | Any asset with blocking evidence missing (no evidence reference, no linked certificate where TLS/X.509 is used, issuing-CA readiness not evidenced, no risk assessment); also assets with no quantum-vulnerable algorithm recorded (confirm the inventory) | Evidence attached; certificate dependencies linked; CA readiness evidence per dimension; risk assessment run and inputs reviewed |
| 1 Pilot | Test/Development assets with no blockers | Policy allows the pilot profile; interoperability evidence; performance measured on representative hardware |
| 2 Pre-production validation | Pre-Production and Production assets with no blockers (validation precedes any production change) | Rollback and classical fallback validated; HSM/KMS, monitoring and validation-library support evidenced; architecture decision approved by someone other than the requester |
| 3 Production change | **Nothing is placed here automatically** | Production setting enabled by an admin with an approval reference; independent approval; audit chain verified against an external checkpoint; runbooks updated |

Within a wave: higher risk score first, then lower migration complexity.

## 3. Portfolio-level actions (not per asset)
1. Record readiness evidence for every issuing CA that sits in a used chain (six dimensions each).
2. Decide, per protocol, the hybrid versus PQC-only position using the standards and vendor roadmaps current at the time.
3. Keep classical algorithms in place and monitored until a pilot is validated and approved.
4. Track vendor, HSM, library and third-party support as evidence, not assumptions (third-party endpoints stay in Wave 0 until support is evidenced).
5. Re-run assessments after any change; stale recommendations cannot be approved.

## 4. What the demonstration data shows
With the synthetic sample data and no evidence recorded, every asset sits in Wave 0, ordered by risk
(`PAY-API-001` 92.25, `CUST-DB-001` 86.50, ...). Recording evidence and validated CA readiness moves
non-production assets to Wave 1 and production assets to Wave 2, never Wave 3
(`tests/test_portfolio.py::test_evidence_moves_non_production_to_pilot_but_production_never_past_wave_two`).

## 5. Platform roadmap (what would be built next, in priority order)
| Priority | Item | Why |
|---|---|---|
| 1 | ~~Signed audit checkpoints~~ done (`docs/hardening.md`); log shipping and scheduled export remain | Closes the biggest integrity gap |
| 2 | PostgreSQL, Alembic migrations, whole-database encryption (field-level encryption exists for five columns) | Multi-user readiness |
| 3 | Automated discovery connectors (CMDB, scanners, CA exports) and certificate parsing | Replaces manual entry |
| 4 | ~~Dependency graph model~~ done; discovery of edges and cryptographic detail per edge remain | Real blast-radius analysis for applications |
| 5 | Live dashboard behind Keycloak; per-asset authorisation | Interactive executive and owner views |
| 6 | Independent cross-check (liboqs or ACVP vectors); measured AI evaluation with an eval set | Raises evidence level of PQC and AI claims |

Standards status (for example NIST IR 8547 finalisation, HQC, FN-DSA) must be re-checked against primary NIST
publications whenever this roadmap is revisited.
