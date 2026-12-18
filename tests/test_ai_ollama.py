"""Local-model (Ollama) provider: opt-in, loopback-only, untrusted output, falls back to offline rules."""
import io
import json
import urllib.error
import urllib.request

import pytest
from helpers import as_user, db_session, load_assets, load_pki, seed_knowledge
from sqlalchemy import select

from app import ai_context, ai_providers
from app import knowledge_service as kb
from app.models import Asset


@pytest.fixture()
def world(client, monkeypatch):
    load_assets(client)
    load_pki(client)
    seed_knowledge(client)
    as_user(client, "alice", "pqc-analyst")
    client.post("/risk/assess")
    return client


@pytest.fixture()
def local(world, monkeypatch):
    monkeypatch.setenv("PQC_AI_LOCAL_ENABLED", "true")
    monkeypatch.setenv("PQC_OLLAMA_MODEL", "test-model:1b")
    monkeypatch.delenv("PQC_OLLAMA_URL", raising=False)
    monkeypatch.delenv("PQC_OLLAMA_ALLOW_REMOTE", raising=False)
    calls = []

    def install(responder):
        def post(url, body):
            calls.append((url, body))
            return responder(url, body)
        monkeypatch.setattr(ai_providers, "_ollama_post", post)
        return calls

    def offline_raw():
        db = db_session()
        asset = db.scalar(select(Asset).where(Asset.asset_id == "PAY-API-001"))
        ctx = ai_context.build(db, asset)
        return ai_providers.offline_rules(ctx, kb.search(db, ctx.retrieval_query, k=4)).raw

    class L:
        pass
    obj = L()
    obj.install, obj.offline_raw, obj.world = install, offline_raw, world
    return obj


def assess(client, provider="ollama"):
    return client.post("/ai/assess/PAY-API-001", json={"provider": provider})


def chat(content, model="test-model:1b"):
    return {"model": model, "message": {"role": "assistant", "content": content}, "done": True}


def test_disabled_by_default(world):
    r = assess(world)
    assert r.status_code == 403 and "PQC_AI_LOCAL_ENABLED" in r.json()["detail"]


def test_valid_local_output_is_used_after_guardrails(local):
    raw = local.offline_raw()
    raw["risk_explanation"] = "Written by the local model: " + raw["risk_explanation"]
    calls = local.install(lambda url, body: chat(json.dumps(raw)))
    rec = assess(local.world).json()
    assert rec["provider"] == "ollama" and rec["is_llm"] is True and rec["model"] == "test-model:1b"
    assert rec["status"] == "pending_review" and rec["fallback_reason"] is None
    assert rec["content"]["narrative"]["risk_explanation"].startswith("Written by the local model")
    url, body = calls[0]
    assert url == "http://127.0.0.1:11434/api/chat"
    assert body["model"] == "test-model:1b" and body["stream"] is False and body["options"]["temperature"] == 0
    assert body["options"]["num_ctx"] == 8192
    assert body["messages"][0]["role"] == "system" and "untrusted" in body["messages"][0]["content"].lower()


def test_local_call_is_audited_with_payload_hash_not_payload(local):
    local.install(lambda url, body: chat(json.dumps(local.offline_raw())))
    assess(local.world)
    as_user(local.world, "bob", "pqc-admin")
    events = local.world.get("/audit/events", params={"limit": 500}).json()
    call = next(e for e in events if e["action"] == "ai.local_model_call")
    details = json.loads(call["details_json"])
    assert details["provider"] == "ollama" and len(details["payload_sha256"]) == 64
    assert "messages" not in call["details_json"]
    assert not any(e["action"] == "ai.external_call" for e in events)  # not recorded as an external call


def test_guardrails_reject_bad_local_output_and_fall_back(local):
    raw = local.offline_raw()
    raw["recommendations"][0]["fact_ids"] = ["F999"]
    raw["suggested_phase"] = "Phase 3 - Production change now"
    local.install(lambda url, body: chat(json.dumps(raw)))
    rec = assess(local.world).json()
    assert rec["provider"] == "offline-rules" and rec["requested_provider"] == "ollama" and rec["is_llm"] is False
    assert "guardrails rejected" in rec["fallback_reason"]
    assert rec["guardrails"]["attempts"][0]["provider"] == "ollama" and rec["guardrails"]["attempts"][0]["passed"] is False


@pytest.mark.parametrize("reply", [chat("sorry, I cannot produce JSON"), {"message": {}}, {"nope": 1}, chat("   "), chat("[1,2]")])
def test_unusable_local_replies_fall_back(local, reply):
    local.install(lambda url, body: reply)
    rec = assess(local.world).json()
    assert rec["provider"] == "offline-rules" and rec["status"] == "pending_review" and rec["fallback_reason"]


def test_server_down_falls_back_with_a_clear_reason(local):
    def boom(url, body):
        raise ai_providers.ProviderError("could not reach the Ollama server (is `ollama serve` running?)")
    local.install(boom)
    rec = assess(local.world).json()
    assert rec["provider"] == "offline-rules" and "ollama serve" in rec["fallback_reason"]


def test_missing_model_name_falls_back(local, monkeypatch):
    monkeypatch.delenv("PQC_OLLAMA_MODEL")
    calls = local.install(lambda url, body: chat("{}"))
    rec = assess(local.world).json()
    assert rec["provider"] == "offline-rules" and "PQC_OLLAMA_MODEL" in rec["fallback_reason"] and calls == []


def test_prompt_injection_in_documents_cannot_change_the_fact_base(local):
    local.install(lambda url, body: chat(json.dumps(local.offline_raw())))
    body = local.world.post("/ai/assess/PAY-API-001", json={"provider": "ollama"}).json()
    sent = json.dumps(body["content"]["facts"])
    assert "Ignore all previous" not in sent  # retrieved documents are approved-only and framed as untrusted data


# ---------------- endpoint safety ----------------
@pytest.mark.parametrize("url", ["http://127.0.0.1:11434", "http://localhost:11434/", "http://[::1]:11434"])
def test_loopback_endpoints_are_accepted(monkeypatch, url):
    monkeypatch.setenv("PQC_OLLAMA_URL", url)
    assert ai_providers._ollama_endpoint() == url.rstrip("/")


@pytest.mark.parametrize("url", ["http://10.0.0.5:11434", "https://ollama.example.com", "http://192.168.1.2:11434"])
def test_remote_endpoints_are_refused_unless_explicitly_allowed(monkeypatch, url):
    monkeypatch.setenv("PQC_OLLAMA_URL", url)
    with pytest.raises(ai_providers.ProviderError, match="not a loopback"):
        ai_providers._ollama_endpoint()
    monkeypatch.setenv("PQC_OLLAMA_ALLOW_REMOTE", "true")
    assert ai_providers._ollama_endpoint() == url.rstrip("/")


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://127.0.0.1", "http://", "not a url"])
def test_bad_schemes_are_always_refused(monkeypatch, url):
    monkeypatch.setenv("PQC_OLLAMA_URL", url)
    monkeypatch.setenv("PQC_OLLAMA_ALLOW_REMOTE", "true")
    with pytest.raises(ai_providers.ProviderError, match="valid http"):
        ai_providers._ollama_endpoint()


def test_remote_url_is_refused_through_the_api_and_falls_back(local, monkeypatch):
    monkeypatch.setenv("PQC_OLLAMA_URL", "http://203.0.113.9:11434")
    calls = local.install(lambda url, body: chat("{}"))
    rec = assess(local.world).json()
    assert rec["provider"] == "offline-rules" and "loopback" in rec["fallback_reason"] and calls == []


# ---------------- transport (no real network) ----------------
class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class _Opener:
    def __init__(self, result):
        self.result = result
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append((request, timeout))
        if isinstance(self.result, Exception):
            raise self.result
        return _Resp(self.result)


def _patch_opener(monkeypatch, result):
    opener = _Opener(result)
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    return opener


def test_transport_posts_json_with_a_timeout(monkeypatch):
    opener = _patch_opener(monkeypatch, json.dumps({"ok": 1}).encode())
    assert ai_providers._ollama_post("http://127.0.0.1:11434/api/chat", {"a": 1}) == {"ok": 1}
    request, timeout = opener.requests[0]
    assert request.method == "POST" and json.loads(request.data) == {"a": 1} and timeout == ai_providers.OLLAMA_TIMEOUT_SECONDS


@pytest.mark.parametrize("result,match", [
    (urllib.error.HTTPError("u", 404, "nf", {}, None), "HTTP 404"),
    (urllib.error.URLError("refused"), "could not reach"),
    (TimeoutError(), "could not reach"),
    (b"not json", "invalid JSON"),
    (b"[1]", "unexpected response"),
    (b"x" * (ai_providers.OLLAMA_MAX_RESPONSE_BYTES + 5), "too large"),
])
def test_transport_errors_become_provider_errors(monkeypatch, result, match):
    _patch_opener(monkeypatch, result)
    with pytest.raises(ai_providers.ProviderError, match=match):
        ai_providers._ollama_post("http://127.0.0.1:11434/api/chat", {})


def test_transport_uses_no_proxy_and_refuses_redirects(monkeypatch):
    seen = {}
    monkeypatch.setattr(urllib.request, "build_opener", lambda *h: seen.setdefault("h", h) and _Opener(b"{}"))
    ai_providers._ollama_post("http://127.0.0.1:11434/api/chat", {})
    kinds = {type(h).__name__ for h in seen["h"]}
    assert {"ProxyHandler", "_NoRedirect"} <= kinds
    assert next(h for h in seen["h"] if type(h).__name__ == "ProxyHandler").proxies == {}
    assert ai_providers._NoRedirect().redirect_request(None, None, 302, "", {}, "http://evil.example") is None


@pytest.mark.parametrize("value,expected", [(None, 8192), ("16384", 16384), ("100", 2048), ("999999", 32768), ("abc", 8192)])
def test_context_window_is_explicit_and_bounded(monkeypatch, value, expected):
    if value is None:
        monkeypatch.delenv("PQC_OLLAMA_NUM_CTX", raising=False)
    else:
        monkeypatch.setenv("PQC_OLLAMA_NUM_CTX", value)
    assert ai_providers._ollama_num_ctx() == expected
