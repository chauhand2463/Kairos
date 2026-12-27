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
