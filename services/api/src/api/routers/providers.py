"""Universal AI provider & model management endpoints.

Protected by the API bearer token. API keys are written exclusively into the
configured ``SecretStore`` (Fernet-encrypted ``EncryptedLocalSecretStore``)
under ``secret://providers/<provider_id>/api_key`` and are NEVER returned in
API responses, logs, or error messages.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from model_gateway.providers import ProviderError
from model_gateway.registry import (
    PROVIDER_PRESETS,
    ProviderKind,
    ProviderProfile,
    ProviderStore,
    RoutingConfig,
    discover_models,
    get_preset,
    mask_api_key,
    probe_provider_connection,
    provider_secret_ref,
    utc_now_iso,
    validate_provider_base_url,
    validate_provider_id,
)
from pydantic import BaseModel, Field

from api.auth import require_api_token

router = APIRouter(
    prefix="/providers",
    tags=["providers"],
    dependencies=[Depends(require_api_token)],
)


class ProviderCreateBody(BaseModel):
    provider_id: str = Field(min_length=1, max_length=48)
    preset: str = Field(default="custom")
    display_name: str | None = Field(default=None, max_length=120)
    kind: ProviderKind | None = None
    base_url: str | None = Field(default=None, max_length=500)
    default_model: str = Field(default="", max_length=200)
    api_key: str | None = Field(default=None, max_length=512)
    enabled: bool = True
    timeout_seconds: float = Field(default=60.0, gt=0, le=300)
    max_retries: int = Field(default=2, ge=0, le=5)
    supports_json_mode: bool = True


class ProviderUpdateBody(BaseModel):
    display_name: str | None = Field(default=None, max_length=120)
    base_url: str | None = Field(default=None, max_length=500)
    default_model: str | None = Field(default=None, max_length=200)
    api_key: str | None = Field(default=None, max_length=512)
    enabled: bool | None = None
    timeout_seconds: float | None = Field(default=None, gt=0, le=300)
    max_retries: int | None = Field(default=None, ge=0, le=5)
    supports_json_mode: bool | None = None


class RoutingUpdateBody(BaseModel):
    default_provider_id: str | None = None
    default_model_id: str | None = None
    task_models: dict[str, dict[str, str]] = Field(default_factory=dict)
    explicit_fallbacks: list[dict[str, str]] = Field(default_factory=list)


def _store(request: Request) -> ProviderStore:
    existing = getattr(request.app.state, "provider_store", None)
    if isinstance(existing, ProviderStore):
        return existing
    vault_path: Path = request.app.state.settings.vault_path
    store = ProviderStore(vault_path.with_name("providers.json"))
    request.app.state.provider_store = store
    return store


def _secret_store(request: Request) -> Any:
    return getattr(request.app.state, "secret_store", None)


def _public_profile(p: ProviderProfile) -> dict[str, Any]:
    return {
        "provider_id": p.provider_id,
        "display_name": p.display_name,
        "kind": p.kind,
        "base_url": p.base_url,
        "default_model": p.default_model,
        "api_key_configured": bool(p.api_key_ref),
        "api_key_masked": p.api_key_masked,
        "enabled": p.enabled,
        "timeout_seconds": p.timeout_seconds,
        "max_retries": p.max_retries,
        "supports_json_mode": p.supports_json_mode,
        "available_models": p.available_models,
        "last_check_ok": p.last_check_ok,
        "last_check_error": p.last_check_error,
        "last_checked_at": p.last_checked_at,
    }


def _public_routing(r: RoutingConfig) -> dict[str, Any]:
    return {
        "default_provider_id": r.default_provider_id,
        "default_model_id": r.default_model_id,
        "task_models": r.task_models,
        "explicit_fallbacks": r.explicit_fallbacks,
    }


@router.get("")
def list_providers(request: Request) -> dict[str, Any]:
    profiles, routing = _store(request).load()
    return {
        "presets": [
            {
                "preset_id": pr.preset_id,
                "display_name": pr.display_name,
                "kind": pr.kind,
                "default_base_url": pr.default_base_url,
            }
            for pr in PROVIDER_PRESETS
        ],
        "providers": [_public_profile(p) for p in profiles.values()],
        "routing": _public_routing(routing),
    }


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_provider(body: ProviderCreateBody, request: Request) -> dict[str, Any]:
    try:
        pid = validate_provider_id(body.provider_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    store = _store(request)
    profiles, routing = store.load()
    if pid in profiles:
        raise HTTPException(status_code=409, detail=f"provider {pid!r} already exists")

    preset = get_preset(body.preset)
    kind: ProviderKind = body.kind or (preset.kind if preset else "openai_compatible")
    raw_base_url = body.base_url or (preset.default_base_url if preset else "")
    try:
        base_url = validate_provider_base_url(raw_base_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    key_ref: str | None = None
    key_masked: str | None = None
    if body.api_key and body.api_key.strip():
        secret_store = _secret_store(request)
        if secret_store is None:
            raise HTTPException(status_code=503, detail="secret store is unavailable")
        key_ref = provider_secret_ref(pid)
        raw_key = body.api_key.strip()
        await secret_store.put(key_ref, raw_key)
        key_masked = mask_api_key(raw_key)

    profile = ProviderProfile(
        provider_id=pid,
        display_name=(body.display_name or (preset.display_name if preset else pid)).strip(),
        kind=kind,
        base_url=base_url,
        default_model=body.default_model.strip(),
        api_key_ref=key_ref,
        api_key_masked=key_masked,
        enabled=body.enabled,
        timeout_seconds=body.timeout_seconds,
        max_retries=body.max_retries,
        supports_json_mode=body.supports_json_mode,
    )
    profiles[pid] = profile
    store.save(profiles, routing)
    return _public_profile(profile)


@router.put("/{provider_id}")
async def update_provider(
    provider_id: str, body: ProviderUpdateBody, request: Request
) -> dict[str, Any]:
    store = _store(request)
    profiles, routing = store.load()
    profile = profiles.get(provider_id)
    if profile is None:
        raise HTTPException(status_code=404, detail=f"provider {provider_id!r} not found")

    if body.display_name is not None:
        profile.display_name = body.display_name.strip() or profile.display_name
    if body.base_url is not None:
        try:
            profile.base_url = validate_provider_base_url(body.base_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if body.default_model is not None:
        profile.default_model = body.default_model.strip()
    if body.enabled is not None:
        profile.enabled = body.enabled
    if body.timeout_seconds is not None:
        profile.timeout_seconds = body.timeout_seconds
    if body.max_retries is not None:
        profile.max_retries = body.max_retries
    if body.supports_json_mode is not None:
        profile.supports_json_mode = body.supports_json_mode
    if body.api_key is not None and body.api_key.strip():
        secret_store = _secret_store(request)
        if secret_store is None:
            raise HTTPException(status_code=503, detail="secret store is unavailable")
        key_ref = provider_secret_ref(profile.provider_id)
        raw_key = body.api_key.strip()
        await secret_store.put(key_ref, raw_key)
        profile.api_key_ref = key_ref
        profile.api_key_masked = mask_api_key(raw_key)

    store.save(profiles, routing)
    return _public_profile(profile)


@router.delete("/{provider_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_provider(provider_id: str, request: Request) -> None:
    store = _store(request)
    profiles, routing = store.load()
    profile = profiles.pop(provider_id, None)
    if profile is None:
        raise HTTPException(status_code=404, detail=f"provider {provider_id!r} not found")
    if profile.api_key_ref:
        secret_store = _secret_store(request)
        if secret_store is not None:
            await secret_store.delete(profile.api_key_ref)
    if routing.default_provider_id == provider_id:
        routing.default_provider_id = None
        routing.default_model_id = None
    routing.task_models = {
        k: v for k, v in routing.task_models.items() if v.get("provider_id") != provider_id
    }
    routing.explicit_fallbacks = [
        fb for fb in routing.explicit_fallbacks if fb.get("provider_id") != provider_id
    ]
    store.save(profiles, routing)


@router.post("/{provider_id}/test")
async def test_provider(provider_id: str, request: Request) -> dict[str, Any]:
    store = _store(request)
    profiles, routing = store.load()
    profile = profiles.get(provider_id)
    if profile is None:
        raise HTTPException(status_code=404, detail=f"provider {provider_id!r} not found")

    api_key: str | None = None
    secret_store = _secret_store(request)
    if profile.api_key_ref:
        if secret_store is None:
            message = f"provider {provider_id!r} credential could not be resolved (secret store unavailable)"
            profile.last_check_ok = False
            profile.last_check_error = message
            profile.last_checked_at = utc_now_iso()
            store.save(profiles, routing)
            return {
                "ok": False,
                "category": "secret_store",
                "message": message,
                "latency_ms": 0,
                "models": [],
            }
        try:
            api_key = await secret_store.resolve(profile.api_key_ref)
        except Exception:
            message = f"provider {provider_id!r} credential could not be resolved from secret store"
            profile.last_check_ok = False
            profile.last_check_error = message
            profile.last_checked_at = utc_now_iso()
            store.save(profiles, routing)
            return {
                "ok": False,
                "category": "secret_store",
                "message": message,
                "latency_ms": 0,
                "models": [],
            }

    transport = getattr(request.app.state, "provider_transport", None)
    result = await probe_provider_connection(
        profile.to_config(), api_key=api_key, transport=transport
    )
    profile.last_check_ok = result.ok
    profile.last_check_error = None if result.ok else result.message
    profile.last_checked_at = utc_now_iso()
    if result.models:
        profile.available_models = list(result.models)
    store.save(profiles, routing)
    return {
        "ok": result.ok,
        "category": result.category,
        "message": result.message,
        "latency_ms": result.latency_ms,
        "provider_id": result.provider_id or provider_id,
        "model_id": result.model_id or profile.default_model,
        "models": list(result.models),
    }


@router.post("/{provider_id}/discover")
async def discover_provider_models(provider_id: str, request: Request) -> dict[str, Any]:
    store = _store(request)
    profiles, routing = store.load()
    profile = profiles.get(provider_id)
    if profile is None:
        raise HTTPException(status_code=404, detail=f"provider {provider_id!r} not found")

    api_key: str | None = None
    secret_store = _secret_store(request)
    if profile.api_key_ref:
        if secret_store is None:
            raise HTTPException(
                status_code=503,
                detail=f"provider {provider_id!r} credential could not be resolved (secret store unavailable)",
            )
        try:
            api_key = await secret_store.resolve(profile.api_key_ref)
        except Exception as exc:
            raise HTTPException(
                status_code=503,
                detail=f"provider {provider_id!r} credential could not be resolved from secret store",
            ) from exc

    transport = getattr(request.app.state, "provider_transport", None)
    try:
        models = await discover_models(profile.to_config(), api_key=api_key, transport=transport)
    except ProviderError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"provider {provider_id!r} model discovery failed ({type(exc).__name__})",
        ) from exc

    profile.available_models = models
    store.save(profiles, routing)
    return {"provider_id": provider_id, "models": models, "count": len(models)}


@router.put("/routing/default")
def update_routing(body: RoutingUpdateBody, request: Request) -> dict[str, Any]:
    store = _store(request)
    profiles, _ = store.load()
    if body.default_provider_id and body.default_provider_id not in profiles:
        raise HTTPException(
            status_code=400, detail=f"unknown default provider {body.default_provider_id!r}"
        )
    for task_kind, entry in body.task_models.items():
        pid = entry.get("provider_id")
        if pid and pid not in profiles:
            raise HTTPException(
                status_code=400, detail=f"unknown provider {pid!r} for task {task_kind!r}"
            )
    for fb in body.explicit_fallbacks:
        pid = fb.get("provider_id")
        if pid and pid not in profiles:
            raise HTTPException(status_code=400, detail=f"unknown fallback provider {pid!r}")
    routing = RoutingConfig(
        default_provider_id=body.default_provider_id,
        default_model_id=body.default_model_id,
        task_models=body.task_models,
        explicit_fallbacks=body.explicit_fallbacks,
    )
    store.save(profiles, routing)
    return _public_routing(routing)
