# Audit, Policy and Evidence (Phase 4)

> Project-defined controls for a synthetic prototype. Nothing here is a NIST requirement, and
> implementing a control is not a claim of regulatory compliance - it produces evidence an
> assessor can examine.

## Audit log
Every material action appends an event in the **same database transaction** as the change:

| Action | Recorded when |
|---|---|
| `asset.created` | manual registration |
| `csv.imported` / `csv.import_rejected` | CSV import (file SHA-256, counts; rejected files too) |
| `risk.assessed` | each risk assessment (score, category, model version) |
| `policy.decision` | every policy evaluation, allowed or denied, with reasons |
| `policy.production_pqc_changed` | production-PQC setting changes (from, to, approval reference) |
| `evidence.added` | evidence reference attached to an asset |

Event: `seq, occurred_at (UTC), actor, action, entity, details, prev_hash, hash` where
`hash = SHA-256(prev_hash + canonical event JSON)`; the first `prev_hash` is 64 zeros.
Actor is the Keycloak `preferred_username`. Events contain no tokens or secrets.

Endpoints (admin only): `GET /audit/events`, `GET /audit/verify`, `GET /audit/head`.

### What it detects
| Attack | Detected by chain alone? |
|---|---|
| Edit an event | Yes (first broken seq reported) |
| Delete or insert a middle event | Yes (gap / prev_hash mismatch) |
| Delete the **latest** events (truncation) | **No** - needs an external checkpoint |
| Rewrite the whole database and recompute every hash | **No** - needs an external checkpoint |

### Limitations and the mitigation
A hash chain is tamper-**evident**, not tamper-**proof**. Mitigation implemented as a
demonstration: `GET /audit/head` returns `(head_seq, head_hash)`; store it somewhere an
attacker with database access cannot rewrite (WORM/object-lock storage, a ticket, a signed
checkpoint, a separate system) and pass it back to `/audit/verify?expected_head_seq=..&expected_head_hash=..`.
Production would also need: signed checkpoints (KMS/HSM key), database-level append-only
permissions, centralised log shipping, and retention policy. The ORM guard that rejects
updates/deletes of audit rows is application-level only; raw SQL bypasses it, which is exactly
what verification is for. Tests (`tests/test_audit.py`) demonstrate each row of the table above.

## Policy engine
Profiles live in `policies/crypto-profiles.json` (changed through code review, not the API):
**A** Classical Legacy, **B** PQC Pilot (ML-KEM-768 + ML-DSA-65, Test/Development only),
**C** Algorithm Diversity Pilot (ML-KEM-768 + SLH-DSA, Test/Development only).

Rules: explicit algorithm selection; PQC to classical downgrade denied; production PQC denied
unless the governed setting is enabled **and** the profile permits Production; unknown profile,
malformed input or any internal error **denies** (fail closed). Every decision is audited.
`PUT /policy/production-pqc` is admin-only and requires an approval reference. The prototype
records the reference; it does **not** verify the approval - independent approval is a human
process. No hybrid protocol is implemented: combining two certificates or concatenating outputs
is not hybrid cryptography.

## Evidence references
`POST/GET /assets/{id}/evidence` stores a **reference** (ticket, report, config export), a
description and an optional submitter-supplied SHA-256. We do not store or verify the evidence
file itself. Evidence presence is not proof of quantum readiness.
