"""Optional live model provider built from environment configuration.

Without an API key in the environment the runner stays fully deterministic
and never contacts a model. With ``KAIROS_<PROVIDER>_API_KEY`` (or a
``secret://`` reference resolvable through the gateway) present, hypothesis
requests route through the configured provider(s) and, when
``KAIROS_LANGFUSE_*`` is complete, through Langfuse tracing. Construction
never performs I/O; a failing provider falls back to deterministic proposals.
"""

from __future__ import annotations

import os
from collections.abc import Mapping

from model_gateway.prompts import builtin_prompts
from model_gateway.settings import GatewaySettings

from contracts.interfaces import ModelProvider
from model_gateway import ModelGateway

_API_KEY_SUFFIX = "_API_KEY"


def model_provider_from_env(env: Mapping[str, str] | None = None) -> ModelProvider | None:
    """Return the configured model provider, or ``None`` when unconfigured."""

    source = os.environ if env is None else env
    if not any(
        key.startswith("KAIROS_") and key.endswith(_API_KEY_SUFFIX) and value.strip()
        for key, value in source.items()
    ):
        return None
    settings = GatewaySettings.from_env(source)
    return ModelGateway.from_settings(settings, builtin_prompts(), env=dict(source))


__all__ = ["model_provider_from_env"]
