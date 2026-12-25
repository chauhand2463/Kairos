"""Mocked unit tests for universal AI provider & model management (zero live API calls)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from api.auth import require_api_token
from api.routers import providers as providers_router
from fastapi import FastAPI
from fastapi.testclient import TestClient
from policy_engine.secrets import EncryptedLocalSecretStore

from contracts.enums import AgentRole
from contracts.model import ModelRequest
from model_gateway import (
    PROVIDER_PRESETS,
    AnthropicProvider,
    GeminiProvider,
    ModelRouter,
    OpenAICompatibleProvider,
    ProviderConfig,
    ProviderError,
    ProviderProfile,
    ProviderStore,
    RoutingConfig,
    build_provider,
    classify_http_status,
    discover_models,
    mask_api_key,
    probe_provider_connection,
    provider_secret_ref,
)


def _sample_request() -> ModelRequest:
    return ModelRequest(
        request_id="req_test1234",
        assessment_id="asmt_test1234",
        task_id="tsk_test1234",
        agent_role=AgentRole.RECON,
        prompt_id="kairos.surface_review",
        prompt_version="1.0.0",
        capability_requirements=["chat"],
        response_schema_name="text",
        max_output_tokens=256,
    )


def test_all_eight_provider_presets_exist() -> None:
    ids = {p.preset_id for p in PROVIDER_PRESETS}
    assert ids == {
        "openai",
        "anthropic",
        "gemini",
        "deepseek",
        "nvidia",
        "groq",
        "openrouter",
        "custom",
    }


def test_mask_api_key_never_exposes_full_key() -> None:
    assert mask_api_key(None) is None
    assert mask_api_key("") is None
    assert mask_api_key("short") == "••••"
    masked = mask_api_key("sk-proj-supersecretvalue1234")
    assert masked is not None
    assert "supersecretvalue" not in masked
    assert masked.endswith("1234")


@pytest.mark.parametrize(
    ("status", "expected_category", "expected_retryable"),
    [
        (401, "authentication", False),
        (403, "authentication", False),
        (402, "quota", False),
        (429, "rate_limit", True),
        (404, "model_unavailable", False),
        (503, "server_error", True),
    ],
)
def test_error_classification(
    status: int, expected_category: str, expected_retryable: bool
) -> None:
    category, err = classify_http_status("openai", status)
    assert category == expected_category
    assert err.retryable is expected_retryable
    assert err.status_code == status


@pytest.mark.asyncio
async def test_anthropic_native_adapter_complete_and_discover() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if req.method == "GET" and req.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "claude-sonnet-4-5"}]})
        return httpx.Response(
            200,
            json={
                "id": "msg_1",
                "content": [{"type": "text", "text": "hello from claude"}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 11, "output_tokens": 7},
            },
        )

    cfg = ProviderConfig(
        provider_id="anthropic",
        base_url="https://api.anthropic.com/v1",
        model_id="claude-sonnet-4-5",
        kind="anthropic_native",
    )
    transport = httpx.MockTransport(handler)
    adapter = build_provider(cfg, api_key="sk-ant-test-1234", transport=transport)
    assert isinstance(adapter, AnthropicProvider)
    assert "sk-ant-test-1234" not in repr(adapter)

    result = await adapter.complete(
        _sample_request(),
        [{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}],
        json_mode=False,
    )
    assert result.content == "hello from claude"
    assert (result.input_tokens, result.output_tokens) == (11, 7)
    assert seen[0].headers["x-api-key"] == "sk-ant-test-1234"
    assert seen[0].headers["anthropic-version"] == "2023-06-01"
    body = json.loads(seen[0].content.decode("utf-8"))
    assert body["system"] == "sys"

    models = await discover_models(cfg, api_key="sk-ant-test-1234", transport=transport)
    assert models == ["claude-sonnet-4-5"]


@pytest.mark.asyncio
async def test_gemini_native_adapter_complete_and_discover() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if req.method == "GET" and req.url.path == "/v1beta/models":
            return httpx.Response(200, json={"models": [{"name": "models/gemini-2.5-flash"}]})
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {"parts": [{"text": "hello from gemini"}]},
                        "finishReason": "STOP",
                    }
                ],
                "usageMetadata": {"promptTokenCount": 9, "candidatesTokenCount": 5},
            },
        )

    cfg = ProviderConfig(
        provider_id="gemini",
        base_url="https://generativelanguage.googleapis.com/v1beta",
        model_id="gemini-2.5-flash",
        kind="gemini_native",
    )
    transport = httpx.MockTransport(handler)
    adapter = build_provider(cfg, api_key="AIza-secret-9999", transport=transport)
    assert isinstance(adapter, GeminiProvider)
    assert "AIza-secret-9999" not in repr(adapter)

    result = await adapter.complete(
        _sample_request(),
        [{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}],
        json_mode=True,
    )
    assert result.content == "hello from gemini"
    assert (result.input_tokens, result.output_tokens) == (9, 5)
    assert seen[0].headers["x-goog-api-key"] == "AIza-secret-9999"
    assert seen[0].url.path.endswith("/models/gemini-2.5-flash:generateContent")

    models = await discover_models(cfg, api_key="AIza-secret-9999", transport=transport)
    assert models == ["gemini-2.5-flash"]


@pytest.mark.asyncio
async def test_custom_openai_compatible_and_test_connection() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "GET":
            return httpx.Response(200, json={"data": [{"id": "llama-3.3-70b"}]})
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2},
            },
        )

    cfg = ProviderConfig(
        provider_id="my-vllm",
        base_url="https://vllm.example.test/v1",
        model_id="llama-3.3-70b",
        kind="openai_compatible",
    )
    transport = httpx.MockTransport(handler)
    adapter = build_provider(cfg, api_key="tok-custom-8888", transport=transport)
    assert isinstance(adapter, OpenAICompatibleProvider)

    conn = await probe_provider_connection(cfg, api_key="tok-custom-8888", transport=transport)
    assert conn.ok is True
    assert conn.models == ("llama-3.3-70b",)

    missing_cfg = ProviderConfig(
        provider_id="my-vllm",
        base_url="https://vllm.example.test/v1",
        model_id="nonexistent-model",
    )
    missing = await probe_provider_connection(
        missing_cfg, api_key="tok-custom-8888", transport=transport
    )
    assert missing.ok is False
    assert missing.category == "model_unavailable"


@pytest.mark.asyncio
async def test_router_no_silent_fallback_and_explicit_fallback(tmp_path: Path) -> None:
    vault = EncryptedLocalSecretStore(tmp_path / "vault.bin", tmp_path / "vault.key")
    await vault.put(provider_secret_ref("p1"), "key-p1-secret")
    await vault.put(provider_secret_ref("p2"), "key-p2-secret")

    store = ProviderStore(tmp_path / "providers.json")
    profiles = {
        "p1": ProviderProfile(
            provider_id="p1",
            display_name="Primary",
            kind="openai_compatible",
            base_url="https://p1.example.test/v1",
            default_model="model-a",
            api_key_ref=provider_secret_ref("p1"),
            api_key_masked=mask_api_key("key-p1-secret"),
            max_retries=0,
        ),
        "p2": ProviderProfile(
            provider_id="p2",
            display_name="Backup",
            kind="openai_compatible",
            base_url="https://p2.example.test/v1",
            default_model="model-b",
            api_key_ref=provider_secret_ref("p2"),
            api_key_masked=mask_api_key("key-p2-secret"),
            max_retries=0,
        ),
    }

    def handler(req: httpx.Request) -> httpx.Response:
        if "p1.example.test" in str(req.url):
            return httpx.Response(401, json={"error": "bad key"})
        return httpx.Response(
            200,
            json={
                "id": "ok-2",
                "choices": [{"message": {"content": "from p2"}, "finish_reason": "stop"}],
            },
        )

    transport = httpx.MockTransport(handler)
    router = ModelRouter(store, secret_store=vault, transport=transport)

    # No explicit fallback -> MUST fail loudly (never silently fall back to p2)
    store.save(
        profiles,
        RoutingConfig(default_provider_id="p1", default_model_id="model-a", explicit_fallbacks=[]),
    )
    with pytest.raises(ProviderError):
        await router.route_complete(_sample_request(), [{"role": "user", "content": "hi"}])

    # Explicit fallback configured -> routes visibly and marks used_fallback=True
    store.save(
        profiles,
        RoutingConfig(
            default_provider_id="p1",
            default_model_id="model-a",
            explicit_fallbacks=[{"provider_id": "p2", "model_id": "model-b"}],
        ),
    )
    decision = await router.route_complete(_sample_request(), [{"role": "user", "content": "hi"}])
    assert decision.provider_id == "p2"
    assert decision.model_id == "model-b"
    assert decision.used_fallback is True
    assert decision.fallback_reason is not None

    # Live per-task override switches without restart
    store.save(
        profiles,
        RoutingConfig(
            default_provider_id="p1",
            default_model_id="model-a",
            task_models={"triage": {"provider_id": "p2", "model_id": "model-b"}},
        ),
    )
    triage = await router.route_complete(
        _sample_request(), [{"role": "user", "content": "hi"}], task_kind="triage"
    )
    assert triage.provider_id == "p2"
    assert triage.used_fallback is False

    # Plaintext secrets never appear in providers.json
    raw_store_text = (tmp_path / "providers.json").read_text(encoding="utf-8")
    assert "key-p1-secret" not in raw_store_text
    assert "key-p2-secret" not in raw_store_text


def test_providers_api_crud_test_discover_and_secret_masking(tmp_path: Path) -> None:
    app = FastAPI()
    app.dependency_overrides[require_api_token] = lambda: "test-token"
    app.state.provider_store = ProviderStore(tmp_path / "providers.json")
    app.state.secret_store = EncryptedLocalSecretStore(
        tmp_path / "vault.bin", tmp_path / "vault.key"
    )

    def mock_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": [{"id": "gpt-4o-mini"}, {"id": "gpt-4o"}]})

    app.state.provider_transport = httpx.MockTransport(mock_handler)
    app.include_router(providers_router.router)

    client = TestClient(app)
    raw_secret = "sk-live-DO-NOT-LEAK-9876"

    resp = client.post(
        "/providers",
        json={
            "provider_id": "openai",
            "preset": "openai",
            "default_model": "gpt-4o-mini",
            "api_key": raw_secret,
        },
    )
    assert resp.status_code == 201
    data: dict[str, Any] = resp.json()
    assert data["api_key_configured"] is True
    assert raw_secret not in json.dumps(data)

    # List & verify no plaintext leaked
    listed = client.get("/providers").json()
    assert len(listed["providers"]) == 1
    assert raw_secret not in json.dumps(listed)

    # Discover models
    disc = client.post("/providers/openai/discover")
    assert disc.status_code == 200
    assert disc.json()["models"] == ["gpt-4o", "gpt-4o-mini"]

    # Test connection
    tc = client.post("/providers/openai/test")
    assert tc.status_code == 200
    assert tc.json()["ok"] is True

    # Set default routing
    rt = client.put(
        "/providers/routing/default",
        json={"default_provider_id": "openai", "default_model_id": "gpt-4o"},
    )
    assert rt.status_code == 200
    assert rt.json()["default_model_id"] == "gpt-4o"

    # Ensure plaintext never hit providers.json
    assert raw_secret not in (tmp_path / "providers.json").read_text(encoding="utf-8")

    # Delete removes provider & clears default routing
    deleted = client.delete("/providers/openai")
    assert deleted.status_code == 204
    after = client.get("/providers").json()
    assert after["providers"] == []
    assert after["routing"]["default_provider_id"] is None
