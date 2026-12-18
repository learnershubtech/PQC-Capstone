import pytest

from app.security import RateLimiter, bucket_for, limiter


def test_security_headers_on_every_response(client):
    r = client.get("/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert "strict-transport-security" not in r.headers  # off unless explicitly enabled


def test_error_responses_also_get_headers(raw_client):
    r = raw_client.get("/assets")  # real auth, no issuer configured -> fails closed (503)
    assert r.status_code >= 400 and r.headers["x-content-type-options"] == "nosniff"


def test_docs_are_not_blocked_by_csp(client):
    r = client.get("/docs")
    assert r.status_code == 200 and "content-security-policy" not in r.headers


def test_hsts_only_when_enabled(client, monkeypatch):
    monkeypatch.setenv("ENABLE_HSTS", "true")
    assert "max-age" in client.get("/health").headers["strict-transport-security"]


def test_buckets():
    assert bucket_for("/pqc/demo/ML-KEM-768") == "expensive"
    assert bucket_for("/ai/assess/X") == "expensive"
    assert bucket_for("/assets") == "default" and bucket_for("/ai/recommendations") == "default"


def test_limiter_window_logic():
    rl = RateLimiter()
    t = 1_000_000.0
    for _ in range(30):
        assert rl.check("1.2.3.4", "expensive", now=t)[0]
    allowed, limit, retry = rl.check("1.2.3.4", "expensive", now=t)
    assert not allowed and limit == 30 and 1 <= retry <= 60
    assert rl.check("5.6.7.8", "expensive", now=t)[0]          # other clients unaffected
    assert rl.check("1.2.3.4", "default", now=t)[0]            # other bucket unaffected
    assert rl.check("1.2.3.4", "expensive", now=t + 61)[0]     # next window resets


def test_limiter_bounds_memory_and_fails_closed(monkeypatch):
    monkeypatch.setattr("app.security.MAX_TRACKED_KEYS", 3)
    rl = RateLimiter()
    for i in range(3):
        assert rl.check(f"c{i}", "default", now=100.0)[0]
    assert rl.check("new", "default", now=100.0)[0] is False   # table full of current-window keys
    assert rl.check("new", "default", now=200.0)[0] is True    # stale entries purged next window


def test_api_returns_429_with_retry_after(client, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_EXPENSIVE_PER_MIN", "3")
    codes = [client.post("/risk/assess").status_code for _ in range(5)]
    assert codes[:3] != [429] * 3 and codes[3:] == [429, 429]
    r = client.post("/risk/assess")
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    assert r.headers["x-content-type-options"] == "nosniff"


def test_health_is_never_limited(client, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_DEFAULT_PER_MIN", "1")
    assert all(client.get("/health").status_code == 200 for _ in range(5))


def test_limit_can_be_disabled(client, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    monkeypatch.setenv("RATE_LIMIT_DEFAULT_PER_MIN", "1")
    assert all(client.get("/assets").status_code == 200 for _ in range(4))


@pytest.mark.parametrize("header,trusted,expected_ip", [
    ("9.9.9.9, 10.0.0.1", "true", "10.0.0.1"),
    ("9.9.9.9", "", "testclient"),   # forged header ignored unless operator opts in
])
def test_forwarded_for_only_when_trusted(client, monkeypatch, header, trusted, expected_ip):
    monkeypatch.setenv("TRUST_FORWARDED_FOR", trusted)
    seen = []
    orig = limiter.check
    monkeypatch.setattr(limiter, "check", lambda c, b, now=None: (seen.append(c), orig(c, b, now))[1])
    client.get("/assets", headers={"X-Forwarded-For": header})
    assert seen == [expected_ip]
