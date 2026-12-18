# Threat Model (Deliverable 13)

> Method: STRIDE over the data flows in `docs/enterprise-architecture.md`. This is a design-level model of a
> **prototype with synthetic data**. It is not a penetration test and not an assurance of security.
> Residual risk is stated, not hidden. Test references use the form `tests/<file>::<test>`.

## 1. Assets worth protecting
| Asset | Why it matters |
|---|---|
| Cryptographic inventory and PKI map | In real use it is a map of the bank's weaknesses |
| Audit log | Evidence of who decided what; integrity is the point |
| Policy settings (production PQC flag) | Controls what may be changed in production |
| Approved knowledge base and recommendations | Steers migration decisions |
| Tokens and Keycloak configuration | Gate every operation |
| Data sent to an external LLM (if enabled) | Leaves the trust boundary |

## 2. Actors
Authenticated viewer / analyst / admin; compromised analyst or admin account; unauthenticated network attacker; malicious
document author (knowledge base); malicious or manipulated model output; insider with database access; compromised dependency.

## 3. Trust boundaries
User ↔ app (HTTP, TLS terminated at a proxy in the target design); app ↔ Keycloak (JWKS); app ↔ database file;
app ↔ OpenSSL subprocess; app ↔ external LLM (opt-in); container ↔ host; CI ↔ repository.

## 4. Threats and mitigations
| ID | STRIDE | Threat | Mitigation in this repo | Test evidence | Residual risk |
|---|---|---|---|---|---|
| T-01 | S | Request without or with forged credentials | JWT signature via JWKS, `iss`, `aud`, `exp`; asymmetric algorithms only; fail closed | `tests/test_auth.py::test_missing_token_is_401`, `tests/test_auth.py::test_hs256_and_none_algorithms_rejected`, `tests/test_auth.py::test_token_signed_by_unknown_key_rejected` | IdP compromise or weak IdP config; key-rotation behaviour untested |
| T-02 | S | Auth misconfiguration silently opens the API | Missing issuer returns 503, never "allow" | `tests/test_auth.py::test_unconfigured_auth_fails_closed` | Operator error in the opposite direction (wrong audience accepted) is mitigated only by the audience check |
| T-03 | E | Viewer performs analyst/admin actions | Role dependency on every route; inheritance viewer < analyst < admin | `tests/test_auth.py::test_viewer_cannot_write_analyst_can`, `tests/test_assessment.py::test_viewer_can_read_but_not_assess` | Coarse roles; no per-asset authorisation |
| T-04 | T | Tampering with audit events | Hash chain; ORM refuses update/delete; verification endpoint | `tests/test_audit.py::test_modified_event_is_detected`, `tests/test_audit.py::test_deleted_middle_event_is_detected`, `tests/test_audit.py::test_orm_refuses_to_update_or_delete_events` | The plain chain does not detect a full rewrite (`tests/test_audit.py::test_full_rewrite_with_recomputed_chain_is_NOT_detected_without_checkpoint`); a signed checkpoint held outside the app does (`tests/test_checkpoints.py::test_full_rewrite_with_recomputed_chain_IS_detected_with_a_signed_checkpoint`). Raw SQL bypasses the ORM guard; events after the latest checkpoint rely on the plain chain |
| T-05 | T | Truncating the audit log | External checkpoint comparison | `tests/test_audit.py::test_truncation_only_detected_with_external_checkpoint` | Requires operators to store checkpoints outside the app |
| T-06 | T | CSV / form input carrying spreadsheet formulas | Reject text starting `=`, `+`, `-`, `@`, tab, CR | `tests/test_inventory.py::test_formula_injection_rejected`, `tests/test_inventory.py::test_csv_formula_injection_rejected` | Exports are not produced, but downstream tools are out of scope |
| T-07 | D | Oversized or malformed uploads | 1 MB / 5,000 rows / UTF-8 / strict columns; atomic import | `tests/test_inventory.py::test_csv_oversized_rejected`, `tests/test_inventory.py::test_import_is_atomic_on_bad_row` | No malware scanning of uploads |
| T-08 | D | Request floods, expensive PQC/AI endpoints | Per-client rate limit, stricter on expensive routes; PQC runs serialised by a lock | `tests/test_security.py::test_api_returns_429_with_retry_after`, `tests/test_pqc.py::test_exclusive_lock_refuses_overlapping_runs` | Per-process, fixed window; forged `X-Forwarded-For` ignored unless opted in; needs a gateway in production |
| T-09 | T | Unauthorised enabling of production PQC | Admin-only, approval reference required, audited, default off | `tests/test_policy.py::test_production_pqc_default_disabled_and_change_is_admin_audited`, `tests/test_policy.py::test_enabling_requires_approval_reference` | Approval reference is not verified against a change system; a stolen admin token can flip it (audited) |
| T-10 | T | Crypto downgrade or unapproved algorithm | Explicit selection, no PQC to classical downgrade, fail closed on unknown profile or internal error | `tests/test_policy.py::test_downgrade_denied`, `tests/test_policy.py::test_internal_error_fails_closed` | Policy governs requests, not what systems actually run |
| T-11 | T/E | Prompt injection through knowledge documents | Sanitise, scan, quarantine; approval by a different admin; untrusted-data framing | `tests/test_knowledge.py::test_injection_document_is_quarantined_and_needs_acknowledgement`, `tests/test_ai.py::test_malicious_document_text_is_quoted_as_untrusted_data` | Heuristics can be evaded; relies on layers below |
| T-12 | T | A manipulated model invents facts, overclaims or recommends action | Guardrails on every provider; fallback to offline rules; nothing is applied automatically | `tests/test_ai.py::test_prompt_injected_model_output_is_blocked_and_falls_back`, `tests/test_ai_guardrails.py::test_text_guardrails` | Wrong-but-well-formed advice passes; human review is the control |
| T-13 | R | Approver denies or self-approves | Separation of duties; decisions audited with hashes; stale drafts blocked | `tests/test_ai.py::test_analyst_cannot_decide_and_requester_cannot_self_approve`, `tests/test_ai.py::test_stale_recommendation_cannot_be_approved` | Shared accounts or collusion; identity is the token username |
| T-14 | I | Sensitive data sent to an external LLM | Off by default; env opt-in; audited payload hash and size | `tests/test_ai.py::test_external_provider_disabled_by_default` | Once enabled, facts and passages leave the boundary; classify data first |
| T-15 | I | Key material leaks from demos | Endpoints return sizes and booleans only | `tests/test_pqc.py::test_demo_never_returns_key_material` | Process memory and temp files during runs (private temp dir, deleted) |
| T-16 | I | Error responses leak internals | Domain errors mapped to HTTP errors without chaining | (design; B904 lint clean) | Unhandled exceptions return a generic 500 |
| T-17 | S/I | Overclaiming readiness misleads decision makers | Evidence-based readiness; dashboard and roadmap never say "ready" or "quantum-safe" | `tests/test_pki.py::test_default_is_incomplete_not_ready`, `tests/test_portfolio.py::test_dashboard_never_claims_readiness`, `tests/test_pqc.py::test_matrix_does_not_overclaim` | Owner-supplied inventory may itself be wrong |
| T-18 | T | Roadmap schedules a production change on its own | No asset is placed in the production wave | `tests/test_portfolio.py::test_even_with_production_pqc_enabled_no_asset_enters_wave_three` | A person must still plan and approve production change elsewhere |
| T-19 | E | Command injection via OpenSSL subprocess | Fixed argument lists, no shell, registry-validated names, minimal environment, timeouts | `tests/test_pqc.py::test_unknown_algorithm_and_wrong_provider_rejected`, `tests/test_pqc.py::test_benchmark_clamps_subprocess_iterations` | Bandit notes suppressed with justification |
| T-20 | T | Compromised dependency or base image | Pinned requirements, `pip-audit`, Dependabot, Trivy image scan, SBOM, non-root read-only container | (CI gates; see `docs/devsecops.md`) | Workflows have not yet run on GitHub; ~44 unfixed base-OS findings; actions not SHA-pinned |
| T-21 | I | Secrets in source or images | `.env` ignored, env-var configuration, gitleaks and Trivy secret scan | (CI gates) | Demo realm file contains dev-only credentials by design; never reuse |
| T-22 | I | Database file or backup read by an insider or thief | Field-level AES-256-GCM on five free-text columns (opt-in via key) | `tests/test_encryption.py::test_sensitive_columns_are_ciphertext_in_the_database_but_plain_through_the_api` | Other columns and the audit log are plaintext; key in the app environment; use disk/database encryption and a KMS |
| T-23 | D/T | Encryption key lost, or wrong key configured | Fail-closed decryption (no garbage returned); keyring rotation; re-encryption script | `tests/test_encryption.py::test_wrong_key_fails_not_garbage`, `tests/test_encryption.py::test_rotation_keeps_old_rows_readable_and_new_writes_use_new_key` | Lost key means lost data: back up keys separately |
| T-24 | S/T | Audit signing seed stolen, forged checkpoints | Seed outside the database; verifier can hold only the public key | `tests/test_checkpoints.py::test_verifier_can_use_only_the_public_key` | A stolen seed defeats checkpoint assurance; use a KMS/HSM and rotate |

## 5. Out of scope / not assessed
Network architecture, host hardening, IdP hardening, physical and personnel controls, the real bank's systems,
denial of service at scale, supply-chain attacks on the Python interpreter, and side channels in cryptographic libraries.

## 6. Top residual risks to raise with a reviewer
1. Audit integrity depends on operators exporting signed checkpoints outside the application and protecting the signing seed.
2. Inventory trust: all risk numbers are only as good as owner-supplied inputs.
3. Encryption at rest is partial (five columns, key in the app environment); single-node SQLite, no migrations.
4. AI quality is unmeasured and the external provider path has only been tested with a stand-in client.
5. CI pipeline unproven on GitHub; container base image carries unfixed OS findings.
