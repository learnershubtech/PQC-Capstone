# Project Status

## Completed
- Phase 1 – Foundation: FastAPI app, SQLite wiring, `/health`, tests.

- Phase 2 – Cryptographic Inventory: Asset model, registration API, filtering/search, detail API,
  atomic CSV import (size/encoding/header/row validation, CSV-injection rejection), synthetic sample data.

- Phase 3 – Risk Assessment + Keycloak auth: transparent risk engine (project-defined weights/thresholds),
  append-only assessment history, ranking, summary metrics; OIDC bearer-token validation with viewer/analyst/admin roles.

## In progress
- Awaiting confirmation to start Phase 4 (Audit and Governance).

## Outstanding issues / decisions
- Python 3.14 is in use; re-verify pins if the team standardises on another version.
- Rate limiting not yet implemented. Authentication verified against live Keycloak 26.0.8 (dev mode) on 2026-12-18.
- All data is synthetic.
- No audit trail for asset changes/imports yet (Phase 4).
- No PUT/DELETE for assets yet; no dashboard yet (Phase 3).
- CSV upload has no malware scanning; table creation uses create_all (no migrations).
