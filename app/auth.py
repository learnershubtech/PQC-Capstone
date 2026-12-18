"""Keycloak (OpenID Connect) bearer-token authentication and role-based authorisation.

The API is a *resource server*: it never sees passwords. Clients obtain an access token from
Keycloak and send `Authorization: Bearer <token>`. We verify, on every request:
  - signature (against Keycloak's published JWKS public keys; asymmetric algorithms only)
  - issuer, audience and expiry
and read realm roles from the token.

Fail closed: if Keycloak settings are missing, protected endpoints return 503, never "allow".

Roles (project-defined):
  pqc-viewer   read inventory, risk and reports
  pqc-analyst  viewer + register/import assets, run assessments
  pqc-admin    analyst + (later) policy and approval administration
"""
import os
from dataclasses import dataclass
from functools import lru_cache

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient

ALLOWED_ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "ES256", "ES384"]  # never "none"/HS*

VIEWER, ANALYST, ADMIN = "pqc-viewer", "pqc-analyst", "pqc-admin"
# Higher roles inherit lower ones.
_INHERITS = {VIEWER: {VIEWER, ANALYST, ADMIN}, ANALYST: {ANALYST, ADMIN}, ADMIN: {ADMIN}}

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthSettings:
    issuer: str | None
    audience: str | None
    jwks_url: str | None

    @property
    def configured(self) -> bool:
        return bool(self.issuer and self.audience and self.jwks_url)


@lru_cache
def get_auth_settings() -> AuthSettings:
    """Example issuer: http://localhost:8080/realms/pqc-capstone"""
    issuer = os.getenv("KEYCLOAK_ISSUER")
    jwks = os.getenv("KEYCLOAK_JWKS_URL") or (
        f"{issuer.rstrip('/')}/protocol/openid-connect/certs" if issuer else None
    )
    return AuthSettings(issuer=issuer, audience=os.getenv("KEYCLOAK_AUDIENCE", "pqc-api"), jwks_url=jwks)


@dataclass(frozen=True)
class Principal:
    subject: str
    username: str
    roles: frozenset[str]


@lru_cache
def _jwks_client(url: str) -> PyJWKClient:
    return PyJWKClient(url, cache_keys=True, lifespan=300)


def _signing_key(token: str, settings: AuthSettings):
    """Isolated so tests can supply a local test key instead of calling Keycloak."""
    return _jwks_client(settings.jwks_url).get_signing_key_from_jwt(token).key


def _unauthorised(detail: str) -> HTTPException:
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"}
    )


def get_current_principal(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    settings: AuthSettings = Depends(get_auth_settings),
) -> Principal:
    if not settings.configured:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "authentication is not configured")
    if creds is None:
        raise _unauthorised("missing bearer token")
    try:
        claims = jwt.decode(
            creds.credentials,
            _signing_key(creds.credentials, settings),
            algorithms=ALLOWED_ALGORITHMS,
            audience=settings.audience,
            issuer=settings.issuer,
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError:
        # Do not leak why validation failed.
        raise _unauthorised("invalid or expired token") from None
    roles = frozenset(claims.get("realm_access", {}).get("roles", []))
    return Principal(
        subject=claims["sub"],
        username=claims.get("preferred_username", claims["sub"]),
        roles=roles,
    )


def require_role(role: str):
    """Dependency factory: allow the principal if they hold `role` or a higher role."""
    accepted = _INHERITS[role]

    def checker(principal: Principal = Depends(get_current_principal)) -> Principal:
        if not (principal.roles & accepted):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"requires role {role}")
        return principal

    return checker
