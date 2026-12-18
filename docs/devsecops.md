# DevSecOps (Phase 8)

> Gates catch known classes of problems. They do not prove the platform is secure, and a green
> pipeline is not an assessment of the cryptography it reports on.

## 1. Gates and what each one actually checks
| Gate | Tool | Fails the build when | Run locally |
|---|---|---|---|
| Lint / bug patterns | ruff (E, F, I, B, UP) | any finding | `scripts/check.sh` |
| SAST | bandit, medium+ severity | any medium/high finding | `scripts/check.sh` |
| Dependency vulnerabilities | pip-audit on `requirements.txt` (`--strict`) | known advisory in a pinned package | `scripts/check.sh` |
| Tests + coverage | pytest-cov, floor 90% (`.coveragerc`) | test failure or coverage < 90% | `scripts/check.sh` |
| Secret scan (source + history) | gitleaks | secret pattern in any commit | CI only |
| Image vulnerabilities + secrets | Trivy (HIGH/CRITICAL, fixable only) | fixable HIGH/CRITICAL in OS or Python packages | see section 4 |
| Image smoke test | docker run | not non-root, health fails, auth does not fail closed, no OpenSSL | CI only |
| Deeper SAST | CodeQL (push, PR, weekly) | reports to the Security tab | CI only |
| Dependency freshness | Dependabot (pip, Actions, Docker) | opens PRs weekly | n/a |
| Supply chain record | CycloneDX SBOM of the image | uploaded as a CI artifact | CI only |

CI jobs run with read-only token permissions (`contents: read`); only CodeQL gets `security-events: write`.

## 2. Application hardening added this phase
- **Security headers** on every response, including errors: `nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Cache-Control: no-store` (responses contain inventory and audit
  data), a deny-all CSP for the JSON API (relaxed only for `/docs`, `/redoc`, `/openapi.json`),
  and HSTS only when `ENABLE_HSTS=true` (meaningful only behind TLS).
- **Rate limiting** (`app/security.py`): per client, fixed one-minute windows. Defaults: 300/min
  general, 30/min for expensive routes (PQC demos/benchmarks/TLS checks, AI generation, imports,
  risk assessment). `/health` is exempt. Returns 429 with `Retry-After`.
  Env: `RATE_LIMIT_ENABLED`, `RATE_LIMIT_DEFAULT_PER_MIN`, `RATE_LIMIT_EXPENSIVE_PER_MIN`.
  Limitations: counters are per process (multiple workers/replicas multiply the limit); fixed
  windows allow boundary bursts; the key is the TCP peer address, and `X-Forwarded-For` is honoured
  **only** when `TRUST_FORWARDED_FOR=true` because clients can forge it. Behind an ingress, rate-limit
  there too. The table is bounded (10,000 keys) and fails closed for new clients when full.
- **Bandit/ruff findings fixed**: the sample-loader script now rejects non-http(s) URLs (it could
  open `file:` URLs); API error re-raises no longer chain internal exceptions into responses.
  Seven bandit notes (subprocess use, one false positive on a byte size) are suppressed in place,
  each at the exact line with a code, because the calls use fixed argument lists, no shell and a
  minimal environment.

## 3. Container
- Multi-stage build; runtime has no compilers and **no pip** (removed so there is no package manager
  to abuse). Non-root user (UID 10001), `HEALTHCHECK`, no secrets baked in, `.dockerignore` excludes
  `.env`, databases, tests and Keycloak files.
- `openssl` from Debian 13 (OpenSSL 3.5) is installed so the CLI provider can run SLH-DSA and
  ML-KEM-512 and the TLS checks. ML-KEM-768/1024 and ML-DSA run through the bundled `cryptography`.
- Run it hardened: `--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges`
  (the `api` service in `docker-compose.yml` already sets these). Mount a volume at `/app/data`.
- Without `KEYCLOAK_ISSUER` the container starts but every protected route returns 503 (fail closed).
- Base image is pinned by tag, not digest. For reproducible production builds pin the digest.

## 4. What was actually run (2026-12-18, local)
| Check | Result |
|---|---|
| ruff | 190 initial findings: 137 were FastAPI's `Depends()` idiom (rule disabled with reason), the rest fixed or explicitly disabled style rules; now 0 |
| bandit | 7 notes (1 medium: `file:` URL in a script, fixed; others reviewed and suppressed in place); 0 open |
| pip-audit | no known vulnerabilities in pinned requirements |
| tests | 229 passed; coverage 95.31% (floor 90%) |
| image build | success, 471 MB; run as UID 10001 with read-only filesystem and all capabilities dropped; `/health` healthy; protected route 503 without auth config |
| PQC inside the container | ML-KEM-768 and ML-DSA-65 via `cryptography`, SLH-DSA-SHA2-128s via OpenSSL 3.5.10 CLI: demonstrations pass |
| Trivy (offline, cached vulnerability DB) | first scan: ~44 HIGH findings in Debian base packages (util-linux, ncurses, systemd, perl) with **no fix available**, 1 fixable HIGH (a `setuptools` entry from a bundled SBOM inside pip, resolved by removing pip), 11 CRITICAL secret hits that were masked placeholders in the `anthropic` SDK docstrings. After the changes the CI gate settings exit 0 |
| Allow-rule check | a planted fake GCP key outside the SDK path was still detected, so the rule does not blind the scanner |

Caveats on the scan: the vulnerability database was whatever was cached locally, and its date was
not displayed, so it may be stale; CI downloads a fresh one. The unfixed base-OS findings are
ignored by the gate by design (`ignore-unfixed`) but remain real exposure to track, not "clean".

## 5. Test strategy
| Layer | What | Where |
|---|---|---|
| Unit (business rules) | risk engine, policy engine, PKI assessment, guardrails, scanners, rate limiter | `tests/test_risk_engine.py`, `test_policy.py`, `test_pki.py`, `test_ai_guardrails.py`, `test_security.py` |
| API / integration | routes, roles, validation, workflows against an in-memory DB | most `tests/test_*.py` |
| Security | auth fails closed, forged/none/HS tokens rejected, injection scanning, separation of duties, CSV injection, rate limiting, headers | `test_auth.py`, `test_knowledge.py`, `test_ai.py`, `test_inventory.py`, `test_security.py` |
| Real-crypto | PQC round-trips, cross-checks, TLS handshakes (skipped when a capability is absent) | `test_pqc.py` |
| Live-IdP | Keycloak token flow | **manual**, verified once (see `docs/keycloak.md`); not automated |

Test routes use a stand-in authenticated user, so role enforcement is tested but the live IdP path
for Phases 4-7 endpoints was not re-run against Keycloak.

## 6. Not done / not verified
- **The GitHub workflows have never run.** They are YAML-valid and each command was run locally, but
  action versions (`actions/*@v4/v5`, `trivy-action@0.28.0`, `gitleaks-action@v2`, `codeql-action@v3`)
  were chosen from memory and not checked; expect to adjust on first run. Pin actions to full commit
  SHAs once confirmed. gitleaks-action may need a licence for organisation-owned repositories.
- No image signing or provenance attestation (cosign/SLSA), no DAST, no fuzzing, no load testing.
- Dependabot only proposes updates; nothing auto-merges.
- No staging/production deployment pipeline; docker-compose is for local development.
- Rate limiting is not distributed (see section 2).
- Python 3.14 is used in CI to match development; confirm it is your supported baseline.
