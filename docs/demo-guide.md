# Demonstration Guide (Deliverable 20 support)

> All data is synthetic. Time needed: about 15 minutes live, or 5 minutes using the generated output.

## Fastest: show the generated results
```bash
.venv/bin/python scripts/run_scenarios.py
```
Open `docs/demo/scenarios.md` (scenarios A-E with real API responses) and `docs/demo/dashboard.html` in a browser.
The script asserts the key expectations (scores 92.25 and 86.50, quarantine, self-approval blocked, valid audit chain).

## Live API demo
```bash
export KEYCLOAK_ADMIN_PASSWORD='choose-a-local-password'
docker compose up -d keycloak
export KEYCLOAK_ISSUER=http://localhost:8080/realms/pqc-capstone KEYCLOAK_AUDIENCE=pqc-api
.venv/bin/uvicorn app.main:app --port 8000
```
Open `http://127.0.0.1:8000/docs`, obtain a token as described in `docs/keycloak.md`, and follow the table below.

| Step | Call | What to point out |
|---|---|---|
| 1 | `POST /assets/import` with `data/sample_assets.csv` | Atomic import, validation, injection rejection |
| 2 | `POST /risk/assess`, `GET /risk/ranking` | Scores match 92.25 / 86.50 / 58.00 / 18.50; explanation shows arithmetic |
| 3 | `GET /pki/assessment` | CA findings, blast radius, readiness "Incomplete", never "ready" |
| 4 | `POST /policy/evaluate` profile B, Production vs Test | Fails closed in production; audited |
| 5 | `POST /pqc/demo` ML-KEM-768 / ML-DSA-65 / SLH-DSA | Maintained libraries; no key material returned |
| 6 | `POST /pqc/interoperability/tls-check` | Real loopback TLS 1.3 handshake with the hybrid group |
| 7 | `POST /ai/knowledge/seed`, `POST /ai/assess/PAY-API-001` | Facts with sources, assumptions, missing evidence, citations |
| 8 | Same user tries `POST /ai/recommendations/{id}/decision` | Separation of duties blocks self-approval |
| 9 | Different admin approves | "No change has been applied to any system" |
| 10 | `GET /audit/verify`, `GET /portfolio/dashboard`, `GET /portfolio/roadmap` | Chain valid; headline never claims quantum safety; Wave 0 until evidence exists |

## Questions to expect, and honest answers
- *"Is this quantum-safe?"* The platform never says so; it shows evidence gaps and gates change.
- *"Are the weights from NIST?"* No: project-defined and configurable.
- *"Could the AI approve something?"* No: pending until a different admin decides; approval applies nothing.
- *"What if a document attacks the AI?"* Quarantine, approval, untrusted framing and output guardrails; heuristics can be evaded, so the human gate matters.
- *"Is the audit log immutable?"* Tamper-evident only; needs external anchoring.
- *"Has it run against a real IdP or bank data?"* Keycloak once in dev mode, Phase 3 endpoints; no real bank data.
