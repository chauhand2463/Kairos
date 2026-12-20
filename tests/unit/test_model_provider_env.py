"""Model-provider environment wiring tests. Construction only; no network I/O."""

from __future__ import annotations

from orchestrator.model_provider import model_provider_from_env

from contracts.interfaces import ModelProvider
from model_gateway import ModelGateway


def test_no_api_key_means_no_provider_and_a_fully_deterministic_runner() -> None:
    assert model_provider_from_env({}) is None
    assert model_provider_from_env({"KAIROS_MODEL_PROVIDERS": "glm"}) is None
    # An explicitly empty key is not configured either.
    assert model_provider_from_env({"KAIROS_GLM_API_KEY": "  "}) is None


def test_configured_api_key_builds_the_gateway_without_contacting_it() -> None:
    provider = model_provider_from_env(
        {
            "KAIROS_MODEL_PROVIDERS": "glm",
            "KAIROS_GLM_BASE_URL": "https://glm.example.test/api",
            "KAIROS_GLM_MODEL": "glm-4-plus",
            "KAIROS_GLM_API_KEY": "test-key-not-a-real-credential",
        }
    )
    assert isinstance(provider, ModelProvider)
    assert isinstance(provider, ModelGateway)
    assert provider.provider_id == "glm"


def test_langfuse_settings_are_part_of_the_gateway_configuration() -> None:
    # LangfuseTracer is constructed only when host and both keys are present;
    # construction performs no I/O, so this stays offline.
    provider = model_provider_from_env(
        {
            "KAIROS_GLM_API_KEY": "test-key-not-a-real-credential",
            "KAIROS_LANGFUSE_HOST": "https://langfuse.example.test",
            "KAIROS_LANGFUSE_PUBLIC_KEY": "pk-test",
            "KAIROS_LANGFUSE_SECRET_KEY": "sk-test",
        }
    )
    assert isinstance(provider, ModelGateway)
    tracer = provider._tracer  # wiring assertion, not behavior
    assert type(tracer).__name__ == "LangfuseTracer"


def test_incomplete_langfuse_settings_fall_back_to_no_tracing() -> None:
    provider = model_provider_from_env(
        {
            "KAIROS_GLM_API_KEY": "test-key-not-a-real-credential",
            "KAIROS_LANGFUSE_HOST": "https://langfuse.example.test",
            # keys missing on purpose
        }
    )
    assert isinstance(provider, ModelGateway)
    assert type(provider._tracer).__name__ == "NullTracer"
