# Keycloak authentication (Phase 3)

**Status:** token validation logic is unit-tested with a locally generated test key
(`tests/test_auth.py`). The realm file and Docker Compose setup were also verified end to end on
2026-12-18 against Keycloak 26.0.8 (dev mode): realm import, token audience/roles, 401 without or
with a bad token, 403 for a viewer write, 200/201 for analyst writes, and ranking scores matching
the expected values.

## Model
- Keycloak is the identity provider (OIDC). The API is a **resource server**: it only validates
  bearer access tokens; it never handles passwords.
- Validated per request: signature (Keycloak JWKS public keys, asymmetric algorithms only - `none`
  and HS* are rejected), `iss`, `aud` (= `pqc-api`), `exp`, `sub`.
- Roles come from realm roles in the token (`realm_access.roles`):

| Role | Can do |
|---|---|
| `pqc-viewer` | read assets, risk, ranking, summary |
| `pqc-analyst` | viewer + register/import assets, run assessments |
| `pqc-admin` | analyst + (later phases) policy and approval administration |

- Fail closed: if `KEYCLOAK_ISSUER` is unset, protected endpoints return 503. `/health` is public.

## Dev setup (local only)
1. Start Docker Desktop, then:
   ```bash
   export KEYCLOAK_ADMIN_PASSWORD='choose-a-local-password'
   docker compose up -d
   ```
2. Wait ~30-60 s; admin console at http://localhost:8080 (user `admin`).
3. Realm `pqc-capstone` is imported from `keycloak/pqc-capstone-realm.json` with demo users
   `viewer1`, `analyst1`, `admin1`. **Their passwords are demo values in that file; never use them
   outside local development.**
4. Run the API with the issuer configured:
   ```bash
   export KEYCLOAK_ISSUER=http://localhost:8080/realms/pqc-capstone
   .venv/bin/uvicorn app.main:app --reload
   ```
5. Get a token (dev-only password grant via the `pqc-cli` client) and call the API:
   ```bash
   TOKEN=$(curl -s -d client_id=pqc-cli -d grant_type=password -d username=analyst1 \
     --data-urlencode "password=<analyst1 password from the realm file>" \
     http://localhost:8080/realms/pqc-capstone/protocol/openid-connect/token | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
   curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/assets
   ```
   In Swagger (`/docs`) click **Authorize** and paste the token.

## Manual verification checklist
- No token -> 401. viewer1 token on `POST /assets` -> 403. analyst1 token -> 201.
- Token from another realm or an expired token -> 401.

## Known limitations / hardening before any real use
- Password grant, HTTP, `start-dev` and the demo users are development conveniences only.
  Production: TLS, an external database, real users/federation, MFA, Authorization Code + PKCE.
- Tokens are short-lived (5 min) and not revocable mid-lifetime without introspection.
- No per-asset (row-level) authorisation yet; roles are coarse.
- The API trusts the issuer URL from configuration; protect that setting.

## Live verification of every endpoint (2026-12-19)
`scripts/live_verify.py` was run against a real Keycloak 26.0.8 (dev mode, demo realm) and a separately started API
(`KEYCLOAK_ISSUER` set, throwaway SQLite file, encryption key and checkpoint seed set). Tokens came from real
password-grant calls for `viewer1`, `analyst1` and `admin1`.

**Result: 89 of 89 checks passed; 57 of 57 routes in the server's own OpenAPI document were exercised.** This includes:
no token and a malformed token -> 401; role boundaries (viewer/analyst/admin) -> 403 where expected; the sample scores
(92.25 / 86.5 / 18.5) through live auth; a real loopback TLS 1.3 handshake with X25519MLKEM768 + ML-DSA-65; the
hostile knowledge document quarantined; AI request by `analyst1` and approval by `admin1` (separation of duties under real
identities); audit events recorded under the real usernames; an ML-DSA-65 checkpoint created and verified; and ciphertext
(`enc1:`) confirmed in the database file.

**What this does not show:** production Keycloak (HTTPS, a real IdP, MFA, token lifetimes); load, concurrency or
long-running behaviour; the Claude provider path (not exercised, see `docs/ai-assessment.md`); the container image under
Keycloak (the API ran as a local process). Re-run it after any change to auth or routes:
`python scripts/live_verify.py [API_URL] [KEYCLOAK_URL]`.
