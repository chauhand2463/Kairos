"""Provider-agnostic model gateway with GLM-compatible routing and Langfuse tracing."""

from __future__ import annotations

from model_gateway.dns_pin import UnsafeEndpointError, resolve_and_pin_url
from model_gateway.gateway import ModelGateway, UsageLedger, UsageRecord
from model_gateway.prompts import (
    UNTRUSTED_CONTEXT_BANNER,
    ContextResolver,
    DenyAllContextResolver,
    InMemoryPromptLibrary,
    PromptSpec,
    builtin_prompts,
)
from model_gateway.providers import (
    ChatProvider,
    OpenAICompatibleProvider,
    ProviderConfigError,
    ProviderError,
    ProviderResult,
)
from model_gateway.registry import (
    PROVIDER_PRESETS,
    AnthropicProvider,
    ConnectionTestResult,
    GeminiProvider,
    ModelRouter,
    ProviderPreset,
    ProviderProfile,
    ProviderStore,
    RouteDecision,
    RoutingConfig,
    build_provider,
    classify_http_status,
    discover_models,
    get_preset,
    mask_api_key,
    probe_provider_connection,
    provider_secret_ref,
    validate_provider_base_url,
    validate_provider_id,
)
from model_gateway.settings import (
    GatewaySettings,
    LangfuseConfig,
    ProviderConfig,
)
from model_gateway.tracing import (
    GenerationTrace,
    LangfuseTracer,
    NullTracer,
    Tracer,
)

__all__ = [
    "PROVIDER_PRESETS",
    "UNTRUSTED_CONTEXT_BANNER",
    "AnthropicProvider",
    "ChatProvider",
    "ConnectionTestResult",
    "ContextResolver",
    "DenyAllContextResolver",
    "GatewaySettings",
    "GeminiProvider",
    "GenerationTrace",
    "InMemoryPromptLibrary",
    "LangfuseConfig",
    "LangfuseTracer",
    "ModelGateway",
    "ModelRouter",
    "NullTracer",
    "OpenAICompatibleProvider",
    "PromptSpec",
    "ProviderConfig",
    "ProviderConfigError",
    "ProviderError",
    "ProviderPreset",
    "ProviderProfile",
    "ProviderResult",
    "ProviderStore",
    "RouteDecision",
    "RoutingConfig",
    "Tracer",
    "UnsafeEndpointError",
    "UsageLedger",
    "UsageRecord",
    "build_provider",
    "builtin_prompts",
    "classify_http_status",
    "discover_models",
    "get_preset",
    "mask_api_key",
    "probe_provider_connection",
    "provider_secret_ref",
    "resolve_and_pin_url",
    "validate_provider_base_url",
    "validate_provider_id",
]
