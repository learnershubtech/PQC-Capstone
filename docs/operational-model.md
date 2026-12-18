# Operational Model (Deliverable 19)

> Prototype operating notes. A production service would need its own runbooks, SLOs and on-call design.

## 1. Roles
| Role | Holds Keycloak role | Responsibilities |
|---|---|---|
| Executive / reviewer | `pqc-viewer` | Read dashboard, roadmap, rankings |
| Security / PKI analyst | `pqc-analyst` | Import inventory, run assessments, record PKI data and evidence, submit documents, request recommendations |
| Approver / platform admin | `pqc-admin` | Approve documents and recommendations (never their own), change the production PQC setting, read the audit log |
| Platform operator | (infrastructure) | Run the container, secrets, backups, upgrades |
| IdP administrator | (Keycloak) | Users, MFA, token lifetimes, key rotation |

At least **two** admins are needed for separation of duties to work.

## 2. Configuration (environment variables)
| Variable | Purpose | Default |
|---|---|---|
| `DATABASE_URL` | Database | `sqlite:///./data/pqc_capstone.db` |
| `KEYCLOAK_ISSUER`, `KEYCLOAK_AUDIENCE`, `KEYCLOAK_JWKS_URL` | Token validation | none: **API fails closed (503)** without an issuer |
| `RATE_LIMIT_ENABLED`, `RATE_LIMIT_DEFAULT_PER_MIN`, `RATE_LIMIT_EXPENSIVE_PER_MIN` | Rate limits | on, 300, 30 |
| `TRUST_FORWARDED_FOR` | Honour `X-Forwarded-For` (only behind a trusted proxy) | off |
| `ENABLE_HSTS` | HSTS header (only when served over TLS) | off |
| `PQC_OPENSSL_BIN` | OpenSSL executable for the CLI provider | `openssl` on PATH |
| `PQC_AI_EXTERNAL_ENABLED`, `PQC_AI_MODEL` | Opt in to the external AI provider; model | off; `claude-opus-5-5` |
| `PQC_AI_LOCAL_ENABLED`, `PQC_OLLAMA_MODEL`, `PQC_OLLAMA_URL`, `PQC_OLLAMA_ALLOW_REMOTE`, `PQC_OLLAMA_NUM_CTX` | Opt in to a local Ollama model; model name; endpoint (loopback by default); allow a non-loopback endpoint; context window (2048-32768) | off; unset; `http://127.0.0.1:11434`; off; 8192 |
| `PQC_DATA_KEY` / `PQC_DATA_KEYS`, `PQC_ENCRYPTION_REQUIRED` | Field-level encryption keys and enforcement (`docs/hardening.md`) | off (plaintext) |
| `PQC_AUDIT_SIGNING_SEED`, `PQC_AUDIT_PUBLIC_KEY` | Sign / verify audit checkpoints | unset: checkpoints return 503 |
| Anthropic credentials | `ant auth login` or `ANTHROPIC_API_KEY`, read by the SDK only | none |

Never put credentials in source or in the image; supply them through the platform's secret store.

## 3. Runbooks
**Start (container).** Build the image, mount a volume at `/app/data`, set the Keycloak variables, run with a read-only
filesystem and dropped capabilities (see `docs/devsecops.md`). Check `/health`; a protected route returning 503 means auth is unconfigured.

**Onboard data.** Analyst imports CSV; run `POST /risk/assess`; attach evidence; record PKI components, certificates and readiness; review the dashboard.

**Verify audit integrity (routine).** Preferred: an admin calls `POST /audit/checkpoints` on a schedule and stores the signed
document where the application cannot write; later `POST /audit/checkpoints/verify` with that document (a verifier needs only
`PQC_AUDIT_PUBLIC_KEY`). Fallback without signing: store `GET /audit/head` and compare with
`GET /audit/verify?expected_head_seq=...&expected_head_hash=...`.

**Rotate the data key.** Back up the database; set `PQC_DATA_KEYS=new:<key>,old:<key>`; run `python scripts/reencrypt_data.py`;
confirm reads work; then drop the old key. Keep key backups separate from database backups.

**Record dependencies.** Analysts add edges with `POST /assets/{id}/dependencies`; check `GET /assets/{id}/impact` before any change.

**Change the production PQC setting.** Obtain the independent approval first; an admin calls `PUT /policy/production-pqc`
with the approval reference; confirm the `policy.production_pqc_changed` audit event.

**Handle a recommendation.** Analyst requests; a different admin reviews facts, assumptions and sources, then approves or
rejects with a note. If facts changed, regenerate. Approval changes nothing in any system.

**Add reference material.** Submit as `nist-publication`, `enterprise-policy` etc.; an admin other than the submitter
reviews scan findings and approves. Quarantined documents need an explicit acknowledgement.

**Back up and restore.** Stop writes, copy the SQLite file, store the audit head separately. Restore, then run verification
against the stored head.

## 4. Incident cues
| Cue | Likely meaning | First actions |
|---|---|---|
| `audit_chain_valid: false` on the dashboard | Event modified or removed | Preserve the database, compare with the external checkpoint, investigate access |
| Sudden 429s | Abuse or an automation loop | Identify client, adjust limits, add gateway controls |
| 503 on protected routes | Auth unconfigured or IdP unreachable | Check Keycloak variables and JWKS reachability |
| Quarantined documents appearing | Hostile or malformed submissions | Review findings, find the submitter, do not approve without reading |
| `ai.external_call` events unexpectedly | External AI enabled | Confirm the operator intended it; review what was sent (hashes and sizes are recorded) |
| Guardrail fallbacks increasing | Model drifting or being manipulated | Review `fallback_reason` and guardrail reports |

## 5. Monitoring (target)
Ship application logs and audit events to a SIEM; alert on the cues above; track rate-limit hits, authentication failures,
approval latency and recommendation fallback rates. None of this is built; the prototype only exposes the data.

## 6. Limits of this model
Single node, single database file, no high availability, no tested disaster recovery, no data-retention policy and no
privacy review (the data here is synthetic).
