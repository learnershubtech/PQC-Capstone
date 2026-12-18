"""HTTP hardening: security response headers and a small in-process rate limiter.

Rate limiting is a SPEED BUMP, not a complete DoS defence:
  * state is per process (several workers/replicas each keep their own counters);
  * fixed one-minute windows allow short bursts at a window boundary;
  * the client key is the TCP peer address. X-Forwarded-For is only honoured when an operator sets
    TRUST_FORWARDED_FOR=true, because a client can forge that header and dodge the limit unless a
    trusted reverse proxy overwrites it. Behind a proxy/ingress, rate-limit there as well.
"""
import os
import threading
import time

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

EXPENSIVE_PREFIXES = ("/pqc/", "/ai/assess", "/ai/knowledge/seed", "/assets/import", "/risk/assess")
EXEMPT_PATHS = ("/health",)
DOC_PATHS = ("/docs", "/redoc", "/openapi.json")
MAX_TRACKED_KEYS = 10_000


def _int_env(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except ValueError:
        return default


class RateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._windows: dict[tuple[str, str], tuple[int, int]] = {}  # (client, bucket) -> (window_start, count)

    @staticmethod
    def enabled() -> bool:
        return os.environ.get("RATE_LIMIT_ENABLED", "true").lower() != "false"

    @staticmethod
    def limit_for(bucket: str) -> int:
        if bucket == "expensive":
            return _int_env("RATE_LIMIT_EXPENSIVE_PER_MIN", 30)
        return _int_env("RATE_LIMIT_DEFAULT_PER_MIN", 300)

    def check(self, client: str, bucket: str, now: float | None = None) -> tuple[bool, int, int]:
        """Return (allowed, limit, retry_after_seconds)."""
        now = time.time() if now is None else now
        window = int(now // 60)
        limit = self.limit_for(bucket)
        key = (client, bucket)
        with self._lock:
            start, count = self._windows.get(key, (window, 0))
            if start != window:
                start, count = window, 0
            if len(self._windows) >= MAX_TRACKED_KEYS and key not in self._windows:
                self._windows = {k: v for k, v in self._windows.items() if v[0] == window}  # drop stale
                if len(self._windows) >= MAX_TRACKED_KEYS:  # still full: fail closed for new keys
                    return False, limit, 60 - int(now % 60)
            count += 1
            self._windows[key] = (start, count)
        return count <= limit, limit, max(1, 60 - int(now % 60))

    def reset(self) -> None:
        with self._lock:
            self._windows.clear()


limiter = RateLimiter()


def client_key(request: Request) -> str:
    if os.environ.get("TRUST_FORWARDED_FOR", "").lower() == "true":
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[-1].strip()[:64]  # last hop is the one our proxy appended
    return request.client.host if request.client else "unknown"


def bucket_for(path: str) -> str:
    return "expensive" if path.startswith(EXPENSIVE_PREFIXES) else "default"


class SecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if limiter.enabled() and path not in EXEMPT_PATHS:
            allowed, limit, retry = limiter.check(client_key(request), bucket_for(path))
            if not allowed:
                response = JSONResponse({"detail": "rate limit exceeded; retry later"}, status_code=429,
                                        headers={"Retry-After": str(retry)})
                self._headers(response, path)
                return response
        response = await call_next(request)
        self._headers(response, path)
        return response

    @staticmethod
    def _headers(response, path: str) -> None:
        h = response.headers
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Cache-Control"] = "no-store"
        h["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        if not path.startswith(DOC_PATHS):  # Swagger UI needs scripts/styles; the API itself serves only JSON
            h["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        if os.environ.get("ENABLE_HSTS", "").lower() == "true":  # only meaningful when served over TLS
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
