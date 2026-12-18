# Hardening follow-ups: encryption at rest, signed audit checkpoints, dependency graph

> These close three gaps recorded after Phase 9. Each is **partial** by design; the limits are stated below.
> Data is synthetic. Keys shown in docs are never real; generate your own.

## 1. Field-level encryption at rest (`app/encryption.py`)
**What:** AES-256-GCM (via the maintained `cryptography` library) on five free-text columns that describe weaknesses or
advice: `assets.dependencies`, `evidence.description`, `knowledge_chunks.text`, `ai_recommendations.content_json`,
`ai_recommendations.guardrail_json`. Stored as `enc1:<key id>:<base64url(nonce || ciphertext+tag)>`. Each value is bound
(AAD) to its table.column; tampering, a wrong key, or moving ciphertext between columns **fails closed** with an error.

**Configure (environment only, never in source):**
| Variable | Meaning |
|---|---|
| `PQC_DATA_KEY` | one base64 32-byte key (id `k1`) |
| `PQC_DATA_KEYS` | `new:<key>,old:<key>`: first entry encrypts, all entries decrypt (rotation) |
| `PQC_ENCRYPTION_REQUIRED=true` | refuse to start or write without a key |

Generate a key: `python -c "import os,base64;print(base64.urlsafe_b64encode(os.urandom(32)).decode())"`.

**Migrate or rotate:** back up the database, set the keys (keep the old key while rotating), then run
`python scripts/reencrypt_data.py`. It rewrites every encrypted column with the active key, is idempotent and is audited.
Remove the old key only afterwards.

**Does not do:** whole-database encryption (identifiers, scores, environments, algorithm names, timestamps and the audit
log stay readable: they are needed for filtering and for the hash chain); protect against someone who can read both the
application's environment and the database; bind a ciphertext to a specific row (swapping two values within the same
column is not detected); replace disk or database encryption. If a key is lost, the data it protected is unrecoverable.
Use a secrets manager/KMS/HSM for the key in real use. No FIPS-validated module claim.
Without a key the platform stores plaintext (prototype default) and the dashboard says so.

## 2. Signed audit checkpoints (`app/checkpoint_service.py`)
**Problem closed:** a plain hash chain cannot detect someone who rewrites the whole log and recomputes every hash.
**How:** `POST /audit/checkpoints` (admin) signs `{head_seq, head_hash, events, key_id, time}` with **ML-DSA-65**
(FIPS 204, via `cryptography`), refusing to sign a chain that does not currently verify. Export the returned document to
storage the application cannot write. Later, `POST /audit/checkpoints/verify` with that document checks: the key id and
algorithm, the signature, the chain's internal consistency, and that the event at the checkpoint's sequence still has the
signed hash. A rewrite, a truncation or an altered checkpoint is reported with a reason.

**Configure:** `PQC_AUDIT_SIGNING_SEED` (base64, 32 bytes) signs; a verifier that should not be able to sign sets
`PQC_AUDIT_PUBLIC_KEY` (from `GET /audit/signing-key`) instead. Unconfigured means HTTP 503, never an unsigned "checkpoint".

**Does not do:** protect events written after the latest checkpoint beyond the plain chain (checkpoint frequency is a risk
decision); stop an attacker who steals the signing seed from forging checkpoints; ship logs to a SIEM or WORM store (the
operator must store the exported documents); the copies kept inside the database are convenience only.
Routine: schedule a checkpoint (for example daily), store it externally, verify the stored copy on a schedule.

## 3. Structured dependency graph (`app/dependency_service.py`)
**Semantics:** edge `A depends_on B` (kinds: calls, authenticates-with, trusts, stores-data-in, third-party) means a change
to B can affect A. `GET /assets/{id}/impact` returns transitive dependents and dependencies with depth and path;
`GET /dependencies/graph` returns nodes, edges, circular dependencies (reported, allowed) and the most depended-on assets,
or a Mermaid diagram with `?format=mermaid`.
**Used by:** the AI fact base (a `dependency-graph:` fact; adding an edge changes the context hash so earlier pending
recommendations become stale), the dashboard and the roadmap (`transitive_dependents`).
**Does not do:** discover dependencies (they are entered by people; the free-text field is kept but not parsed); say HOW a
dependency uses cryptography; represent systems that are not registered as assets. An empty graph means "not recorded",
not "no dependencies".

## 4. Verification summary
All three are covered by tests (`tests/test_encryption.py`, `tests/test_checkpoints.py`, `tests/test_dependencies.py`),
including the attack the old audit tests documented as undetectable
(`tests/test_checkpoints.py::test_full_rewrite_with_recomputed_chain_IS_detected_with_a_signed_checkpoint`).
They were not load-tested, and key handling (storage, rotation procedures, loss recovery) is the operator's responsibility.
