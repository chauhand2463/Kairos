"""Optional live model provider built from ProviderStore/Vault or environment.

Priority order in ``build_configured_model_provider()``:
1. Saved ``ProviderStore`` (``providers.json`` alongside the encrypted Vault)
   with API keys resolved strictly through ``EncryptedLocalSecretStore`` at
   call time and explicit-only fallback (never silently switches providers).
2. Environment configuration (``KAIROS_<PROVIDER>_API_KEY``) via
   ``model_provider_from_env()`` for deployments without ``providers.json``.
3. ``None`` (fully deterministic runner).
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from model_gateway.prompts import builtin_prompts
from model_gateway.settings import GatewaySettings
from policy_engine.secrets import EncryptedLocalSecretStore

from contracts.interfaces import ModelProvider, SecretStore
from model_gateway import (
    ContextResolver,
    ModelGateway,
    ProviderConfigError,
    ProviderStore,
    build_gateway_from_store,
)

logger = logging.getLogger(__name__)
_API_KEY_SUFFIX = "_API_KEY"
# The task kind used to look up ``task_models`` routing in providers.json. The
# hypothesis/probe agent is the platform's pentester role; a task override for
# this kind (e.g. pentester -> gemini) now actually reaches model calls. When
# no such override exists, ``build_gateway_from_store`` falls back to the saved
# default provider, so this constant never forces a missing configuration.
DEFAULT_MODEL_TASK_KIND = "pentester"


def model_provider_from_store(
    providers_path: Path,
    *,
    secret_store: SecretStore,
    task_kind: str | None = None,
    transport: Any = None,
    context_resolver: ContextResolver | None = None,
) -> ModelProvider | None:
    """Build a ``ModelProvider`` backed by ``ProviderStore`` and encrypted Vault."""

    store = ProviderStore(providers_path)
    gateway: ModelProvider | None = build_gateway_from_store(
        store,
        builtin_prompts(),
        secret_store=secret_store,
        task_kind=task_kind,
        transport=transport,
        context_resolver=context_resolver,
    )
    return gateway


def model_provider_from_env(
    env: Mapping[str, str] | None = None,
    *,
    context_resolver: ContextResolver | None = None,
) -> ModelProvider | None:
    """Return the env-configured model provider, or ``None`` when unconfigured."""

    source = os.environ if env is None else env
    if not any(
        key.startswith("KAIROS_") and key.endswith(_API_KEY_SUFFIX) and value.strip()
        for key, value in source.items()
    ):
        return None
    settings = GatewaySettings.from_env(source)
    return ModelGateway.from_settings(
        settings, builtin_prompts(), context_resolver=context_resolver, env=dict(source)
    )


def build_configured_model_provider(
    env: Mapping[str, str] | None = None,
    *,
    secret_store: SecretStore | None = None,
    task_kind: str | None = None,
    transport: Any = None,
    context_resolver: ContextResolver | None = None,
) -> ModelProvider | None:
    """Return the active ``ModelProvider`` preferring ``ProviderStore`` + Vault."""

    source = os.environ if env is None else env
    vault_path = Path(source.get("KAIROS_VAULT_PATH", ".kairos/vault/secrets.enc"))
    key_path = Path(source.get("KAIROS_VAULT_KEY_PATH", ".kairos/vault/secrets.key"))
    providers_path = Path(
        source.get("KAIROS_PROVIDERS_PATH") or str(vault_path.with_name("providers.json"))
    )

    if providers_path.exists():
        effective_store = secret_store or EncryptedLocalSecretStore(vault_path, key_path)
        try:
            gateway = model_provider_from_store(
                providers_path,
                secret_store=effective_store,
                task_kind=task_kind,
                transport=transport,
                context_resolver=context_resolver,
            )
        except ProviderConfigError as exc:
            logger.warning("saved provider configuration invalid: %s", exc)
            return None
        if gateway is not None:
            return gateway

    return model_provider_from_env(source, context_resolver=context_resolver)


__all__ = [
    "build_configured_model_provider",
    "model_provider_from_env",
    "model_provider_from_store",
]
