"""Environment-driven model-gateway configuration.

Secret values are never stored in ``repr`` or returned by ``as_dict``. A
provider may be configured with either a direct environment variable name or a
``secret://`` reference resolved through a ``SecretStore`` at call time.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal

DEFAULT_GLM_BASE_URL = "https://open.bigmodel.cn/api/paas/v4"
DEFAULT_GLM_MODEL = "glm-4-plus"


def _env(env: Mapping[str, str], key: str, default: str) -> str:
    value = env.get(key)
    return default if value is None or not value.strip() else value.strip()


def _env_float(env: Mapping[str, str], key: str, default: float) -> float:
    raw = env.get(key)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(env: Mapping[str, str], key: str, default: int) -> int:
    raw = env.get(key)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass(frozen=True, slots=True)
class ProviderConfig:
    """One chat-completions provider (OpenAI-compatible, Anthropic, or Gemini)."""

    provider_id: str
    base_url: str
    model_id: str
    kind: Literal["openai_compatible", "anthropic_native", "gemini_native"] = "openai_compatible"
    api_key_env: str | None = None
    api_key_ref: str | None = None
    timeout_seconds: float = 60.0
    max_retries: int = 2
    supports_json_mode: bool = True
    capabilities: frozenset[str] = field(default_factory=frozenset)
    input_cost_per_million: float = 0.0
    output_cost_per_million: float = 0.0

    def __repr__(self) -> str:  # pragma: no cover - defensive, tested via str()
        return (
            f"ProviderConfig(provider_id={self.provider_id!r}, model_id={self.model_id!r}, "
            f"base_url={self.base_url!r}, credentials_configured={self.credentials_configured})"
        )

    @property
    def credentials_configured(self) -> bool:
        return bool(self.api_key_env or self.api_key_ref)


@dataclass(frozen=True, slots=True)
class LangfuseConfig:
    host: str
    public_key: str = field(repr=False)
    secret_key: str = field(repr=False)
    timeout_seconds: float = 10.0

    def __repr__(self) -> str:  # pragma: no cover - defensive
        return f"LangfuseConfig(host={self.host!r}, credentials_configured=True)"


@dataclass(frozen=True, slots=True)
class GatewaySettings:
    providers: tuple[ProviderConfig, ...]
    primary: str
    fallbacks: tuple[str, ...]
    langfuse: LangfuseConfig | None = None

    def __post_init__(self) -> None:
        if not self.providers:
            raise ValueError("at least one model provider must be configured")
        ids = {provider.provider_id for provider in self.providers}
        if self.primary not in ids:
            raise ValueError(f"primary provider {self.primary!r} is not configured")
        unknown = set(self.fallbacks) - ids
        if unknown:
            raise ValueError(f"fallback providers are not configured: {sorted(unknown)}")
        if self.primary in self.fallbacks:
            raise ValueError("the primary provider cannot also be a fallback")

    @property
    def ordered_providers(self) -> tuple[ProviderConfig, ...]:
        by_id = {provider.provider_id: provider for provider in self.providers}
        return (by_id[self.primary], *(by_id[item] for item in self.fallbacks))

    def provider(self, provider_id: str) -> ProviderConfig | None:
        return next((item for item in self.providers if item.provider_id == provider_id), None)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> GatewaySettings:
        source = os.environ if env is None else env
        raw_ids = _env(source, "KAIROS_MODEL_PROVIDERS", "glm")
        provider_ids = [item.strip().lower() for item in raw_ids.split(",") if item.strip()]
        if not provider_ids:
            provider_ids = ["glm"]

        providers: list[ProviderConfig] = []
        for provider_id in provider_ids:
            prefix = f"KAIROS_{provider_id.upper()}"
            default_base = DEFAULT_GLM_BASE_URL if provider_id == "glm" else ""
            default_model = DEFAULT_GLM_MODEL if provider_id == "glm" else ""
            capabilities = frozenset(
                item.strip()
                for item in _env(source, f"{prefix}_CAPABILITIES", "").split(",")
                if item.strip()
            )
            providers.append(
                ProviderConfig(
                    provider_id=provider_id,
                    base_url=_env(source, f"{prefix}_BASE_URL", default_base).rstrip("/"),
                    model_id=_env(source, f"{prefix}_MODEL", default_model),
                    api_key_env=source.get(f"{prefix}_API_KEY_ENV") or f"{prefix}_API_KEY",
                    api_key_ref=source.get(f"{prefix}_API_KEY_REF") or None,
                    timeout_seconds=_env_float(source, f"{prefix}_TIMEOUT_SECONDS", 60.0),
                    max_retries=_env_int(source, f"{prefix}_MAX_RETRIES", 2),
                    supports_json_mode=_env(source, f"{prefix}_JSON_MODE", "true").lower()
                    in {"1", "true", "yes"},
                    capabilities=capabilities,
                    input_cost_per_million=_env_float(
                        source, f"{prefix}_INPUT_COST_PER_MILLION", 0.0
                    ),
                    output_cost_per_million=_env_float(
                        source, f"{prefix}_OUTPUT_COST_PER_MILLION", 0.0
                    ),
                )
            )

        primary = _env(source, "KAIROS_MODEL_PRIMARY", provider_ids[0]).lower()
        fallbacks = tuple(
            item.strip().lower()
            for item in _env(source, "KAIROS_MODEL_FALLBACKS", "").split(",")
            if item.strip()
        )
        langfuse = _langfuse_from_env(source)
        return cls(
            providers=tuple(providers), primary=primary, fallbacks=fallbacks, langfuse=langfuse
        )


def _langfuse_from_env(env: Mapping[str, str]) -> LangfuseConfig | None:
    host = _env(env, "KAIROS_LANGFUSE_HOST", "")
    public_key = _env(env, "KAIROS_LANGFUSE_PUBLIC_KEY", "")
    secret_key = _env(env, "KAIROS_LANGFUSE_SECRET_KEY", "")
    enabled = _env(env, "KAIROS_LANGFUSE_ENABLED", "true").lower() in {"1", "true", "yes"}
    if not enabled or not (host and public_key and secret_key):
        return None
    return LangfuseConfig(
        host=host.rstrip("/"),
        public_key=public_key,
        secret_key=secret_key,
        timeout_seconds=_env_float(env, "KAIROS_LANGFUSE_TIMEOUT_SECONDS", 10.0),
    )
