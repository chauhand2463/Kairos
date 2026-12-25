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


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "ftp://api.openai.com/v1",
        "http://api.openai.com/v1",
        "https://user:pass@api.openai.com/v1",
        "https://api.openai.com/v1?key=123",
        "https://api.openai.com/v1#frag",
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/v1",
        "http://0.0.0.0:8000/v1",
        "https://[::ffff:169.254.169.254]/v1",
    ],
)
def test_validate_provider_base_url_rejects_unsafe_endpoints(bad_url: str) -> None:
    from model_gateway import validate_provider_base_url

    with pytest.raises(ValueError, match="base_url"):
        validate_provider_base_url(bad_url)


@pytest.mark.parametrize(
    "good_url",
    [
        "https://api.openai.com/v1",
        "https://api.anthropic.com/v1",
        "http://127.0.0.1:11434/v1",
        "http://localhost:8080/v1",
        "http://[::1]:11434/v1",
    ],
)
def test_validate_provider_base_url_allows_https_and_localhost_http(good_url: str) -> None:
    from model_gateway import validate_provider_base_url

    assert validate_provider_base_url(good_url).startswith(("http://", "https://"))


@pytest.mark.asyncio
async def test_discover_models_blocks_redirects() -> None:
    def redirect_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://evil.example/steal"})

    cfg = ProviderConfig(
        provider_id="openai",
        base_url="https://api.openai.com/v1",
        model_id="gpt-4o-mini",
    )
    with pytest.raises(ProviderError, match="redirect"):
        await discover_models(
            cfg,
            api_key="sk-secret-redirect-test",
            transport=httpx.MockTransport(redirect_handler),
        )


@pytest.mark.asyncio
async def test_tui_model_manager_screen_crud_masking_and_routing() -> None:
    from textual.widgets import Button, DataTable, Input, Static
    from tui.app import KairosApp
    from tui.client import FakeKairosClient
    from tui.screens import ModelManagerScreen

    client = FakeKairosClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 46)) as pilot:
        await pilot.pause(0.1)
        await pilot.press("m")
        await pilot.pause(0.2)
        assert isinstance(app.screen, ModelManagerScreen)

        # Password input is masked
        assert app.screen.query_one("#mm-key", Input).password is True

        # Add provider via form
        app.screen.query_one("#mm-model", Input).value = "gpt-4o-mini"
        app.screen.query_one("#mm-key", Input).value = "sk-tui-SECRET-VALUE-4321"
        app.screen._on_save()
        await pilot.pause(0.1)

        table = app.screen.query_one("#mm-providers-table", DataTable)
        assert table.row_count == 1
        # API key input cleared after save and never leaked in banner/status/table
        assert app.screen.query_one("#mm-key", Input).value == ""
        status_text = str(app.screen.query_one("#mm-status", Static).content)
        banner_text = str(app.screen.query_one("#mm-routing-banner", Static).content)
        assert "SECRET-VALUE" not in status_text
        assert "SECRET-VALUE" not in banner_text

        # Set default & per-task routing
        app.screen._on_set_default()
        await pilot.pause(0.05)
        banner_text = str(app.screen.query_one("#mm-routing-banner", Static).content)
        assert "openai" in banner_text
        assert "gpt-4o-mini" in banner_text

        app.screen.query_one("#mm-task-kind", Input).value = "triage"
        app.screen._on_set_task()
        await pilot.pause(0.05)
        assert client.list_providers()["routing"]["task_models"]["triage"] == {
            "provider_id": "openai",
            "model_id": "gpt-4o-mini",
        }

        # Two-step delete confirmation: first click arms, Clear disarms
        app.screen._on_delete()
        await pilot.pause(0.05)
        assert app.screen.query_one("#mm-providers-table", DataTable).row_count == 1
        assert str(app.screen.query_one("#mm-delete", Button).label) == "Confirm Delete"
        app.screen._on_clear()
        await pilot.pause(0.05)
        assert str(app.screen.query_one("#mm-delete", Button).label) == "Delete"

        # Refresh reloads and keeps table intact
        app.screen._on_refresh()
        await pilot.pause(0.05)
        assert app.screen.query_one("#mm-providers-table", DataTable).row_count == 1

        # Re-select openai via form and confirm delete
        app.screen.query_one("#mm-id", Input).value = "openai"
        app.screen._on_delete()
        app.screen._on_delete()
        await pilot.pause(0.05)
        assert app.screen.query_one("#mm-providers-table", DataTable).row_count == 0

        await pilot.press("escape")
        await pilot.pause(0.1)
        assert not isinstance(app.screen, ModelManagerScreen)


def test_providers_api_requires_auth_on_all_endpoints(tmp_path: Path) -> None:
    app = FastAPI()
    app.state.provider_store = ProviderStore(tmp_path / "providers.json")
    app.state.secret_store = EncryptedLocalSecretStore(
        tmp_path / "vault.bin", tmp_path / "vault.key"
    )
    app.state.settings = type("S", (), {"api_token": "real-secret-token"})()
    app.include_router(providers_router.router)

    client = TestClient(app)
    endpoints = [
        ("GET", "/providers", None),
        ("POST", "/providers", {"provider_id": "openai", "preset": "openai"}),
        ("PUT", "/providers/openai", {"display_name": "X"}),
        ("DELETE", "/providers/openai", None),
        ("POST", "/providers/openai/test", None),
        ("POST", "/providers/openai/discover", None),
        ("PUT", "/providers/routing/default", {}),
    ]
    for method, path, body in endpoints:
        resp = client.request(method, path, json=body)
        assert resp.status_code == 401, f"expected 401 for {method} {path}, got {resp.status_code}"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "base_url", "response"),
    [
        (
            "anthropic_native",
            "https://api.anthropic.com/v1",
            httpx.Response(200, text="not-json"),
        ),
        (
            "gemini_native",
            "https://generativelanguage.googleapis.com/v1beta",
            httpx.Response(200, json={"candidates": []}),
        ),
        (
            "openai_compatible",
            "https://api.openai.com/v1",
            httpx.Response(200, content=b"x" * (2 * 1024 * 1024 + 1)),
        ),
    ],
)
async def test_provider_rejects_malformed_and_oversized_responses(
    kind: str, base_url: str, response: httpx.Response
) -> None:
    cfg = ProviderConfig(
        provider_id="test",
        base_url=base_url,
        model_id="m1",
        kind=kind,  # type: ignore[arg-type]
        max_retries=0,
    )
    adapter = build_provider(
        cfg,
        api_key="sk-test-1234",
        transport=httpx.MockTransport(lambda _req: response),
    )
    with pytest.raises(ProviderError):
        await adapter.complete(
            _sample_request(), [{"role": "user", "content": "hi"}], json_mode=False
        )


@pytest.mark.asyncio
async def test_provider_timeout_classified_without_leaking_key() -> None:
    def timeout_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    cfg = ProviderConfig(
        provider_id="openai",
        base_url="https://api.openai.com/v1",
        model_id="gpt-4o-mini",
        max_retries=0,
    )
    result = await probe_provider_connection(
        cfg,
        api_key="sk-timeout-SECRET-KEY",
        transport=httpx.MockTransport(timeout_handler),
    )
    assert result.ok is False
    assert result.category == "timeout"
    assert "SECRET-KEY" not in result.message


def test_providers_api_reports_unresolvable_vault_secret_safely(tmp_path: Path) -> None:
    app = FastAPI()
    app.dependency_overrides[require_api_token] = lambda: "test-token"
    app.state.provider_store = ProviderStore(tmp_path / "providers.json")
    vault_file = tmp_path / "vault.bin"
    key_file = tmp_path / "vault.key"
    app.state.secret_store = EncryptedLocalSecretStore(vault_file, key_file)
    app.state.provider_transport = httpx.MockTransport(
        lambda _req: httpx.Response(200, json={"data": [{"id": "gpt-4o-mini"}]})
    )
    app.include_router(providers_router.router)

    client = TestClient(app)
    raw_secret = "sk-vault-corruption-9999"
    created = client.post(
        "/providers",
        json={
            "provider_id": "openai",
            "preset": "openai",
            "default_model": "gpt-4o-mini",
            "api_key": raw_secret,
        },
    )
    assert created.status_code == 201

    # Simulate changed/corrupted Fernet vault key
    from cryptography.fernet import Fernet

    key_file.write_bytes(Fernet.generate_key())
    app.state.secret_store = EncryptedLocalSecretStore(vault_file, key_file)

    tested = client.post("/providers/openai/test")
    assert tested.status_code == 200
    body = tested.json()
    assert body["ok"] is False
    assert body["category"] == "secret_store"
    assert raw_secret not in json.dumps(body)

    discovered = client.post("/providers/openai/discover")
    assert discovered.status_code == 503
    assert raw_secret not in discovered.text


@pytest.mark.asyncio
async def test_tui_model_manager_compact_resize_and_error_states() -> None:
    from textual.widgets import Input, Static
    from tui.app import KairosApp
    from tui.client import FakeKairosClient
    from tui.screens import ModelManagerScreen

    client = FakeKairosClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause(0.1)
        await pilot.press("m")
        await pilot.pause(0.2)
        assert isinstance(app.screen, ModelManagerScreen)
        assert app.screen.has_class("-compact")

        # Empty state message shown cleanly
        status_text = str(app.screen.query_one("#mm-status", Static).content)
        assert "No providers configured" in status_text

        # Test connection on fake client surfaces explicit error (never simulates success)
        app.screen.query_one("#mm-model", Input).value = "gpt-4o-mini"
        app.screen._on_save()
        await pilot.pause(0.05)
        app.screen._on_test()
        await pilot.pause(0.05)
        assert "unavailable" in str(app.screen.query_one("#mm-status", Static).content).lower()

        # Discover models on fake client also surfaces explicit error
        app.screen._on_discover()
        await pilot.pause(0.05)
        assert "unavailable" in str(app.screen.query_one("#mm-status", Static).content).lower()


@pytest.mark.asyncio
async def test_dns_pin_allows_public_ipv4_and_preserves_sni_and_host() -> None:
    from model_gateway import resolve_and_pin_url

    async def resolver(host: str, _port: int) -> list[str]:
        assert host == "api.openai.com"
        return ["93.184.216.34"]

    target = await resolve_and_pin_url("https://api.openai.com/v1/models", resolver=resolver)
    assert target.pinned_ip == "93.184.216.34"
    assert target.pinned_url == "https://93.184.216.34/v1/models"
    assert target.host_header == "api.openai.com"
    assert target.sni_hostname == "api.openai.com"
    assert target.extensions() == {"sni_hostname": "api.openai.com"}


@pytest.mark.asyncio
async def test_dns_pin_allows_public_ipv6_and_brackets_url() -> None:
    from model_gateway import resolve_and_pin_url

    async def resolver(_host: str, _port: int) -> list[str]:
        return ["2606:2800:220:1:248:1893:25c8:1946"]

    target = await resolve_and_pin_url("https://api.example.com:8443/v1/models", resolver=resolver)
    assert target.pinned_url == "https://[2606:2800:220:1:248:1893:25c8:1946]:8443/v1/models"
    assert target.host_header == "api.example.com:8443"
    assert target.sni_hostname == "api.example.com"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_ips",
    [
        ["10.0.0.1"],
        ["172.16.0.5"],
        ["192.168.1.10"],
        ["127.0.0.1"],
        ["169.254.169.254"],
        ["100.64.0.1"],
        ["0.0.0.0"],  # noqa: S104
        ["240.0.0.1"],
        ["::1"],
        ["fe80::1"],
        ["fd00::1"],
        ["::"],
        ["::ffff:127.0.0.1"],
        ["::ffff:169.254.169.254"],
        ["::ffff:10.0.0.1"],
        # Mixed public + private/metadata MUST fail closed
        ["93.184.216.34", "169.254.169.254"],
        ["93.184.216.34", "10.0.0.5"],
        ["2606:2800:220:1:248:1893:25c8:1946", "fe80::1"],
        [],
    ],
)
async def test_dns_pin_rejects_private_metadata_mixed_and_mapped_ips(
    bad_ips: list[str],
) -> None:
    from model_gateway import UnsafeEndpointError, resolve_and_pin_url

    async def resolver(_host: str, _port: int) -> list[str]:
        return bad_ips

    with pytest.raises(UnsafeEndpointError):
        await resolve_and_pin_url("https://api.example.com/v1/models", resolver=resolver)


@pytest.mark.asyncio
async def test_dns_pin_allows_explicit_localhost_and_ipv6_loopback() -> None:
    from model_gateway import resolve_and_pin_url

    async def local_resolver(_host: str, _port: int) -> list[str]:
        return ["127.0.0.1"]

    t1 = await resolve_and_pin_url("http://localhost:11434/v1/models", resolver=local_resolver)
    assert t1.pinned_ip == "127.0.0.1"
    assert t1.host_header == "localhost:11434"
    assert t1.sni_hostname is None

    t2 = await resolve_and_pin_url("http://[::1]:11434/v1/models")
    assert t2.pinned_ip == "::1"
    assert t2.pinned_url == "http://[::1]:11434/v1/models"


@pytest.mark.asyncio
async def test_dns_rebinding_blocked_on_second_resolution_and_pinned_on_first() -> None:
    from contracts.enums import ModelOutcome

    calls = 0
    seen_requests: list[httpx.Request] = []

    async def rebinding_resolver(_host: str, _port: int) -> list[str]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return ["93.184.216.34"]
        return ["169.254.169.254"]

    def handler(req: httpx.Request) -> httpx.Response:
        seen_requests.append(req)
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
            },
        )

    cfg = ProviderConfig(
        provider_id="rebind",
        base_url="https://rebind.example.com/v1",
        model_id="m1",
        max_retries=0,
    )
    adapter = OpenAICompatibleProvider(
        cfg,
        api_key="sk-test-1234",
        transport=httpx.MockTransport(handler),
        resolver=rebinding_resolver,
    )

    # First call: pinned to 93.184.216.34 with Host & SNI preserved; DNS called exactly once.
    res = await adapter.complete(
        _sample_request(), [{"role": "user", "content": "hi"}], json_mode=False
    )
    assert res.content == "ok"
    assert calls == 1
    assert seen_requests[0].url.host == "93.184.216.34"
    assert seen_requests[0].headers["host"] == "rebind.example.com"
    assert seen_requests[0].extensions.get("sni_hostname") == "rebind.example.com"

    # Second call: DNS rebinds to metadata IP -> blocked immediately before any HTTP send.
    with pytest.raises(ProviderError) as exc_info:
        await adapter.complete(
            _sample_request(), [{"role": "user", "content": "hi"}], json_mode=False
        )
    assert exc_info.value.outcome is ModelOutcome.BLOCKED
    assert calls == 2
    assert len(seen_requests) == 1


@pytest.mark.asyncio
async def test_openai_provider_blocks_redirects() -> None:
    from contracts.enums import ModelOutcome

    def redirect_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data"})

    cfg = ProviderConfig(
        provider_id="openai",
        base_url="https://api.openai.com/v1",
        model_id="gpt-4o-mini",
        max_retries=0,
    )
    adapter = OpenAICompatibleProvider(
        cfg,
        api_key="sk-redirect-secret",
        transport=httpx.MockTransport(redirect_handler),
    )
    with pytest.raises(ProviderError) as exc_info:
        await adapter.complete(
            _sample_request(), [{"role": "user", "content": "hi"}], json_mode=False
        )
    assert exc_info.value.outcome is ModelOutcome.BLOCKED


@pytest.mark.asyncio
async def test_discover_models_rejects_http_200_api_level_error() -> None:
    def error_body_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"error": {"message": "invalid api key"}})

    cfg = ProviderConfig(
        provider_id="gemini",
        base_url="https://generativelanguage.googleapis.com/v1beta",
        model_id="gemini-2.5-flash",
        kind="gemini_native",
    )
    with pytest.raises(ProviderError, match="API-level error"):
        await discover_models(
            cfg,
            api_key="AIza-secret-test-key",
            transport=httpx.MockTransport(error_body_handler),
        )


@pytest.mark.asyncio
async def test_tui_model_manager_provider_switch_clears_incompatible_model_and_guards_unsaved_key() -> (
    None
):
    from textual.widgets import Input, Static
    from tui.app import KairosApp
    from tui.client import FakeKairosClient
    from tui.screens import ModelManagerScreen

    client = FakeKairosClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(120, 34)) as pilot:
        await pilot.pause(0.1)
        await pilot.press("m")
        await pilot.pause(0.15)
        assert isinstance(app.screen, ModelManagerScreen)

        # Enter an OpenAI model and key, then switch to Gemini preset
        app.screen.query_one("#mm-model", Input).value = "gpt-4o-mini"
        app.screen.query_one("#mm-key", Input).value = "sk-unsaved-openai-key"
        app.screen._apply_preset("gemini")
        await pilot.pause(0.05)

        # Incompatible model ID and unsaved key MUST be cleared
        assert app.screen.query_one("#mm-model", Input).value == ""
        assert app.screen.query_one("#mm-model", Input).placeholder == "gemini-2.5-flash"
        assert app.screen.query_one("#mm-key", Input).value == ""

        # Clicking Test with an unsaved key instructs user to Save to Vault first
        app.screen.query_one("#mm-key", Input).value = "AIza-unsaved-key"
        app.screen._on_test()
        await pilot.pause(0.05)
        status = str(app.screen.query_one("#mm-status", Static).content)
        assert "save first" in status.lower()
        assert "AIza-unsaved-key" not in status


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(80, 24), (100, 30), (120, 34), (140, 46)])
async def test_tui_model_manager_no_clipped_buttons_and_status_visible(
    size: tuple[int, int],
) -> None:
    from textual.widgets import Button
    from tui.app import KairosApp
    from tui.client import FakeKairosClient
    from tui.screens import ModelManagerScreen

    client = FakeKairosClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=size) as pilot:
        await pilot.pause(0.1)
        await pilot.press("m")
        await pilot.pause(0.15)
        assert isinstance(app.screen, ModelManagerScreen)

        dlg = app.screen.query_one("#model-manager-dialog")
        status = app.screen.query_one("#mm-status")
        assert status.region.y >= dlg.region.y
        assert status.region.bottom <= dlg.region.bottom

        for bar_id in ("#mm-preset-bar", "#mm-actions"):
            bar = app.screen.query_one(bar_id)
            for btn in bar.query(Button):
                assert btn.region.right <= bar.region.right, (
                    f"{btn.id} clipped at {size}: {btn.region} > {bar.region}"
                )
                assert btn.region.bottom <= bar.region.bottom, (
                    f"{btn.id} vertically clipped at {size}: {btn.region} > {bar.region}"
                )


@pytest.mark.asyncio
async def test_orchestrator_uses_saved_provider_store_and_vault_not_env(tmp_path: Path) -> None:
    from orchestrator.model_provider import build_configured_model_provider

    vault_path = tmp_path / "secrets.enc"
    key_path = tmp_path / "secrets.key"
    providers_path = tmp_path / "providers.json"

    vault = EncryptedLocalSecretStore(vault_path, key_path)
    secret_key = "AIza-ORCH-VAULT-SECRET-7777"
    await vault.put(provider_secret_ref("gemini"), secret_key)

    store = ProviderStore(providers_path)
    store.save(
        {
            "gemini": ProviderProfile(
                provider_id="gemini",
                display_name="Gemini",
                kind="gemini_native",
                base_url="https://generativelanguage.googleapis.com/v1beta",
                default_model="gemini-2.5-flash",
                api_key_ref=provider_secret_ref("gemini"),
                api_key_masked=mask_api_key(secret_key),
                available_models=["gemini-2.5-flash", "gemini-2.5-pro"],
                max_retries=0,
            ),
        },
        RoutingConfig(default_provider_id="gemini", default_model_id="gemini-2.5-flash"),
    )

    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {"parts": [{"text": "orchestrator reply"}]},
                        "finishReason": "STOP",
                    }
                ],
                "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 3},
            },
        )

    env = {
        "KAIROS_VAULT_PATH": str(vault_path),
        "KAIROS_VAULT_KEY_PATH": str(key_path),
        "KAIROS_PROVIDERS_PATH": str(providers_path),
        # Must NOT override saved ProviderStore configuration
        "KAIROS_OPENAI_API_KEY": "sk-env-ignored",
    }
    provider = build_configured_model_provider(
        env,
        transport=httpx.MockTransport(handler),
    )
    assert provider is not None
    assert provider.provider_id == "gemini"

    resp = await provider.complete(_sample_request())
    assert resp.content == "orchestrator reply"
    assert resp.model_id == "gemini-2.5-flash"
    assert len(seen) == 1
    assert seen[0].headers["x-goog-api-key"] == secret_key
    assert "authorization" not in {k.lower() for k in seen[0].headers}
    assert seen[0].url.path.endswith("/models/gemini-2.5-flash:generateContent")
    assert secret_key not in json.dumps(resp.model_dump(mode="json"))
    assert secret_key not in providers_path.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_router_task_override_never_silently_falls_back_to_default(tmp_path: Path) -> None:
    vault = EncryptedLocalSecretStore(tmp_path / "vault.bin", tmp_path / "vault.key")
    await vault.put(provider_secret_ref("p_default"), "key-default-secret")
    await vault.put(provider_secret_ref("p_task"), "key-task-secret")

    store = ProviderStore(tmp_path / "providers.json")
    store.save(
        {
            "p_default": ProviderProfile(
                provider_id="p_default",
                display_name="Default",
                kind="openai_compatible",
                base_url="https://default.example.test/v1",
                default_model="model-d",
                api_key_ref=provider_secret_ref("p_default"),
                max_retries=0,
            ),
            "p_task": ProviderProfile(
                provider_id="p_task",
                display_name="Task",
                kind="openai_compatible",
                base_url="https://task.example.test/v1",
                default_model="model-t",
                api_key_ref=provider_secret_ref("p_task"),
                max_retries=0,
            ),
        },
        RoutingConfig(
            default_provider_id="p_default",
            default_model_id="model-d",
            task_models={"triage": {"provider_id": "p_task", "model_id": "model-t"}},
            explicit_fallbacks=[],
        ),
    )

    called_hosts: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        called_hosts.append(req.url.host)
        if "task.example.test" in req.url.host:
            return httpx.Response(429, json={"error": "rate limited"})
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "should not happen"}}]},
        )

    router = ModelRouter(store, secret_store=vault, transport=httpx.MockTransport(handler))
    with pytest.raises(ProviderError):
        await router.route_complete(
            _sample_request(), [{"role": "user", "content": "hi"}], task_kind="triage"
        )
    # MUST NOT have silently fallen back to p_default!
    assert called_hosts == ["task.example.test"]


def test_build_gateway_from_store_rejects_incompatible_model(tmp_path: Path) -> None:
    from model_gateway.prompts import builtin_prompts

    from model_gateway import ProviderConfigError, build_gateway_from_store

    store = ProviderStore(tmp_path / "providers.json")
    store.save(
        {
            "gemini": ProviderProfile(
                provider_id="gemini",
                display_name="Gemini",
                kind="gemini_native",
                base_url="https://generativelanguage.googleapis.com/v1beta",
                default_model="gpt-4o-mini",
                available_models=["gemini-2.5-flash"],
            ),
        },
        RoutingConfig(default_provider_id="gemini", default_model_id="gpt-4o-mini"),
    )
    with pytest.raises(ProviderConfigError, match="not listed as available"):
        build_gateway_from_store(store, builtin_prompts())
