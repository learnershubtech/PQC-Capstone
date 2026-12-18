# Project Status

## Completed
- Phase 1 – Foundation: FastAPI app, SQLite wiring, `/health`, tests.

- Phase 2 – Cryptographic Inventory: Asset model, registration API, filtering/search, detail API,
  atomic CSV import (size/encoding/header/row validation, CSV-injection rejection), synthetic sample data.

## In progress
- None. Awaiting confirmation to start Phase 3 (Risk Assessment).

## Outstanding issues / decisions
- Python 3.14 is in use; re-verify pins if the team standardises on another version.
- Authentication, rate limiting and secure upload are planned (Phase 2+), not yet implemented.
- All data is synthetic.
- No audit trail for asset changes/imports yet (Phase 4).
- No PUT/DELETE for assets yet; no dashboard yet (Phase 3).
- CSV upload has no malware scanning; table creation uses create_all (no migrations).
