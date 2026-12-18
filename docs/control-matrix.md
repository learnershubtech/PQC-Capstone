# Risk and Control Matrix (Deliverable 14) and NIST PQC Standards Mapping (Deliverable 15)

> **No compliance is claimed.** This matrix lists the project's own controls and the tests that evidence them.
> It is not a mapping to SP 800-53, ISO 27001, PCI DSS or any regulator's framework, and passing these tests does
> not make a bank compliant. Test references use the form `tests/<file>::<test>` and are verified to exist by
> `tests/test_acceptance.py`.

## 1. Risk and control matrix
Status: **Implemented**, **Partial** (works, with a stated gap) or **Not implemented**.

| ID | Risk | Control | Type | Status | Test evidence | Gap |
|---|---|---|---|---|---|---|
| C-01 | Unauthenticated access | OIDC bearer validation, fail closed | Preventive | Implemented | `tests/test_auth.py::test_missing_token_is_401`, `tests/test_auth.py::test_unconfigured_auth_fails_closed` | Verified against live Keycloak once, for Phase 3 endpoints only |
| C-02 | Weak token algorithms / wrong audience | Asymmetric algorithms only; `iss`, `aud`, `exp` checked | Preventive | Implemented | `tests/test_auth.py::test_hs256_and_none_algorithms_rejected`, `tests/test_auth.py::test_wrong_audience_rejected`, `tests/test_auth.py::test_expired_token_rejected` | Key rotation untested |
| C-03 | Privilege escalation | Three roles with inheritance, enforced per route | Preventive | Partial | `tests/test_auth.py::test_viewer_cannot_write_analyst_can` | No per-asset authorisation; test routes use a stand-in user |
| C-04 | Bad or hostile inventory input | Pydantic validation, strict CSV, injection rejection, atomic import | Preventive | Implemented | `tests/test_inventory.py::test_csv_formula_injection_rejected`, `tests/test_inventory.py::test_import_is_atomic_on_bad_row`, `tests/test_inventory.py::test_score_range_validated` | No malware scanning |
| C-05 | Unexplainable prioritisation | Transparent weighted score, stored inputs and model version | Detective | Implemented | `tests/test_risk_engine.py::test_sample_assets_match_expected_scores`, `tests/test_assessment.py::test_history_is_append_only_and_records_assessor` | Weights are project-defined; inputs unverified |
| C-06 | Undetected log tampering | Hash-chained audit log, verification, external checkpoint, signed ML-DSA-65 checkpoints | Detective | Partial | `tests/test_audit.py::test_modified_event_is_detected`, `tests/test_audit.py::test_truncation_only_detected_with_external_checkpoint`, `tests/test_checkpoints.py::test_full_rewrite_with_recomputed_chain_IS_detected_with_a_signed_checkpoint` | Chain alone is tamper-evident only; protection needs checkpoints exported to storage the app cannot write; events after the latest checkpoint rely on the plain chain |
| C-07 | Unauthorised algorithm change or downgrade | Fail-closed policy engine, profiles A/B/C | Preventive | Implemented | `tests/test_policy.py::test_downgrade_denied`, `tests/test_policy.py::test_unknown_profile_fails_closed` | Governs requests, not deployed systems |
| C-08 | Premature production PQC | Governed flag, admin + approval reference, default off | Preventive | Partial | `tests/test_policy.py::test_production_pqc_default_disabled_and_change_is_admin_audited` | Approval reference not verified externally |
| C-09 | Every decision unrecorded | Audit of imports, assessments, policy decisions, AI actions, PQC runs | Detective | Implemented | `tests/test_audit.py::test_csv_import_assessment_and_rejection_are_audited`, `tests/test_policy.py::test_evaluate_api_audits_every_decision` | Some read operations are not logged |
| C-10 | Dependency on an unknown or weak CA | PKI model, lifecycle rules, blast radius | Detective | Partial | `tests/test_pki.py::test_dependency_impact`, `tests/test_pki.py::test_weak_rsa_and_storage_and_revocation_findings`, `tests/test_pki.py::test_expiry_findings` | Manual data entry; no connectors or certificate parsing |
| C-11 | False confidence in PQC readiness | Six-dimension evidence rule; never "ready" | Preventive | Implemented | `tests/test_pki.py::test_default_is_incomplete_not_ready`, `tests/test_pki.py::test_validated_requires_evidence`, `tests/test_pki.py::test_all_validated_is_pilot_eligible_never_quantum_safe` | Evidence is a reference, not verified content |
| C-12 | Hand-rolled or misrepresented crypto | Maintained libraries; provider report; cross-check; honest interoperability matrix | Preventive | Implemented | `tests/test_pqc.py::test_provider_report_is_honest`, `tests/test_pqc.py::test_cross_check_between_front_ends`, `tests/test_pqc.py::test_matrix_does_not_overclaim` | Front-ends share OpenSSL; no liboqs, ACVP or FIPS-validation evidence |
| C-13 | Real PQC handshake not demonstrated | Loopback TLS 1.3 hybrid key exchange check | Detective | Implemented | `tests/test_pqc.py::test_real_tls_handshake` | Loopback only; no peer interoperability |
| C-14 | Key material exposure from demos | Endpoints return sizes and booleans only | Preventive | Implemented | `tests/test_pqc.py::test_demo_never_returns_key_material` | - |
| C-15 | Hostile content in the AI knowledge base | Sanitise, scan, quarantine, admin approval by another person | Preventive | Implemented | `tests/test_knowledge.py::test_injection_document_is_quarantined_and_needs_acknowledgement`, `tests/test_knowledge.py::test_submitted_document_is_not_retrievable_until_approved` | Heuristic scanning is evadable |
| C-16 | Unsupported or manipulated AI output | Fact ids, citations, overclaim/identifier/algorithm guardrails, offline fallback | Preventive | Implemented | `tests/test_ai.py::test_prompt_injected_model_output_is_blocked_and_falls_back`, `tests/test_ai_guardrails.py::test_text_guardrails` | Well-formed but wrong advice is possible; quality unmeasured |
| C-17 | AI or analyst approves their own work | Separation of duties; stale-draft block; nothing applied automatically | Preventive | Implemented | `tests/test_ai.py::test_analyst_cannot_decide_and_requester_cannot_self_approve`, `tests/test_ai.py::test_approval_records_decision_and_applies_nothing` | Collusion and shared accounts out of scope |
| C-18 | Data sent to an external LLM unintentionally | Off by default, env opt-in, audited hash and size | Preventive | Implemented | `tests/test_ai.py::test_external_provider_disabled_by_default`, `tests/test_ai.py::test_valid_claude_output_is_used_after_guardrails` | Provider path tested with a stand-in client only |
| C-19 | Abuse of expensive endpoints | Rate limiting, serialised PQC runs | Preventive | Partial | `tests/test_security.py::test_api_returns_429_with_retry_after`, `tests/test_security.py::test_limiter_bounds_memory_and_fails_closed` | Per process; fixed window |
| C-20 | Browser-side and caching risks | Security headers, `no-store` | Preventive | Implemented | `tests/test_security.py::test_security_headers_on_every_response` | - |
| C-21 | Executive views overstate readiness | Dashboard and roadmap wording and structure | Preventive | Implemented | `tests/test_portfolio.py::test_dashboard_never_claims_readiness`, `tests/test_portfolio.py::test_even_with_production_pqc_enabled_no_asset_enters_wave_three` | Owner-supplied inputs |
| C-22 | Vulnerable code or dependencies shipped | ruff, bandit, pip-audit, coverage gate, Trivy, SBOM, Dependabot | Detective | Partial | (run locally; see `docs/devsecops.md`) | GitHub workflows unproven; unfixed base-OS findings |
| C-23 | Data at rest exposed | AES-256-GCM field-level encryption of five free-text columns, keyring rotation, fail-closed decryption | Preventive | Partial | `tests/test_encryption.py::test_sensitive_columns_are_ciphertext_in_the_database_but_plain_through_the_api`, `tests/test_encryption.py::test_tampering_is_detected`, `tests/test_encryption.py::test_rotation_via_reencrypt` | Not whole-database encryption; key sits in the app environment; off unless a key is configured; no row binding |
| C-24 | Real certificate/asset discovery | - | - | **Not implemented** | - | Manual and CSV only |
| C-25 | Audit anchoring and log shipping | Signed ML-DSA-65 checkpoints, exportable and verifiable with a public key | Detective | Partial | `tests/test_checkpoints.py::test_truncation_is_detected`, `tests/test_checkpoints.py::test_verifier_can_use_only_the_public_key` | No SIEM/WORM shipping; operator must store checkpoints externally; signing seed protection is the operator's job |
| C-26 | Unknown blast radius of a change | Structured dependency graph with transitive impact, cycle detection and third-party marking | Detective | Partial | `tests/test_dependencies.py::test_transitive_impact_with_depth_and_path`, `tests/test_dependencies.py::test_cycles_are_detected_and_do_not_hang` | Edges entered by people; nothing about how a dependency uses cryptography |

## 2. NIST PQC standards mapping
Facts about the standards are summarised in `docs/nist-standards.md` (a project-authored summary - consult the
primary NIST publications for normative text).

| Standard | Purpose | What this project implements | Where | Evidence level | Not claimed |
|---|---|---|---|---|---|
| FIPS 203 ML-KEM (-512/-768/-1024) | Key establishment | Registry entries, demonstrations (768/1024 via `cryptography`; 512 via OpenSSL CLI), size checks, hybrid TLS group check (`X25519MLKEM768`) | `app/pqc_registry.py`, `app/pqc_demos.py` | Library-level demonstration | FIPS-validated module; ACVP/CAVP vectors; production interoperability |
| FIPS 204 ML-DSA (-44/-65/-87) | Digital signatures | Registry, demonstrations, cross-check between front-ends, ML-DSA-65 certificate in a loopback TLS handshake | same | Library-level demonstration | Certificate profiles or CA support in any real PKI |
| FIPS 205 SLH-DSA (12 parameter sets) | Hash-based signatures | Registry; demonstrations via OpenSSL CLI | same | Library-level demonstration | Performance suitability (benchmarks are indicative, include process start-up) |
| Hybrid / composite constructions | Transition | Only protocol-defined hybrid key exchange in TLS 1.3 | `app/pqc_demos.py` (`tls_check`) | Loopback handshake | Any ad-hoc hybrid, composite certificates |
| NIST IR 8547 (draft transition guidance) | Timeline for deprecating quantum-vulnerable algorithms | Referenced only; the **2035 planning horizon is a project assumption** | `app/pki_service.py` | Assumption | That the draft is final or that dates are binding |
| HQC (backup KEM) and FN-DSA | Additional algorithms | Not implemented | - | - | Any support |

## 3. Reading this matrix honestly
- "Implemented" means the described behaviour exists and is tested, not that it is sufficient for production.
- A green test run shows the controls behave as designed; it does not show the design covers the bank's real threats.
- C-24 (automated discovery) is the one control not implemented. C-23, C-25 and C-26 are partial: read their gap column
  before relying on them. `docs/hardening.md` explains the three follow-up controls and their limits.
