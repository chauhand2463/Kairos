"""Environment-driven settings for the local Application API."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path

from aihacker_database import database_url_from_env


def _secret(name: str) -> str | None:
    """Read a credential from ``name`` or from the file named by ``name_FILE``."""

    value = os.environ.get(name)
    path = os.environ.get(f"{name}_FILE")
    if not value and path:
        value = Path(path).read_text(encoding="utf-8").strip()
    return value or None


# ``lab-net`` in docker-compose.dev.yml. It has no route out.
DEFAULT_LAB_NETWORKS = ("172.23.0.0/16",)


def _lab_networks() -> tuple[str, ...]:
    """Networks a LAB assessment may use. Set but empty: no LAB assessments at all."""

    raw = os.environ.get("KAIROS_LAB_NETWORKS")
    if raw is None:
        return DEFAULT_LAB_NETWORKS
    networks = tuple(item.strip() for item in raw.split(",") if item.strip())
    for item in networks:
        try:
            is_private = ipaddress.ip_network(item).is_private
        except ValueError as exc:
            raise ValueError(f"invalid KAIROS_LAB_NETWORKS entry: {item!r}") from exc
        if not is_private:
            # A public range here would turn LAB mode into "no permission needed".
            raise ValueError(f"KAIROS_LAB_NETWORKS entry {item!r} is not a private network")
    return networks


@dataclass(frozen=True, slots=True)
class Settings:
    """Runtime configuration. Secret values are never represented in repr."""

    database_url: str
    api_token: str | None
    token_file: Path
    vault_path: Path
    vault_key_path: Path
    object_root: Path
    worker_url: str
    worker_token: str | None
    host: str = "127.0.0.1"
    proxy_url: str = "http://127.0.0.1:8118"
    port: int = 8000
    cors_origins: tuple[str, ...] = ()
    event_poll_interval: float = 0.25
    version: str = "0.1.0"
    workflow_engine: str = "local-durable-runner"
    health_timeout_seconds: float = 1.0
    rate_limit_per_minute: int = 600
    rate_limit_burst: int = 120
    max_request_bytes: int = 1_048_576
    trust_forwarded_for: bool = False
    temporal_address: str | None = None
    temporal_namespace: str = "default"
    temporal_task_queue: str = "kairos-assessments"
    temporal_poll_seconds: float = 1.0
    temporal_timeout_seconds: float = 5.0
    gateway_token: str | None = None
    runner_token: str | None = None
    proxy_api_token: str | None = None
    token_signing_key: str | None = None
    lab_networks: tuple[str, ...] = DEFAULT_LAB_NETWORKS

    def __post_init__(self) -> None:
        if self.workflow_engine not in {"local-durable-runner", "temporal"}:
            raise ValueError("workflow_engine must be 'local-durable-runner' or 'temporal'")
        if self.workflow_engine == "temporal" and not self.temporal_address:
            raise ValueError("temporal_address is required when workflow_engine is 'temporal'")
        if (
            self.api_token is not None
            and self.proxy_api_token is not None
            and self.api_token == self.proxy_api_token
        ):
            raise ValueError("proxy_api_token must differ from api_token")

    @classmethod
    def from_env(cls) -> Settings:
        token_file = Path(os.environ.get("KAIROS_API_TOKEN_FILE", ".kairos/api-token"))
        api_token = os.environ.get("KAIROS_API_TOKEN")
        if api_token is None and token_file.is_file():
            api_token = token_file.read_text(encoding="utf-8").strip() or None
        vault_path = Path(os.environ.get("KAIROS_VAULT_PATH", ".kairos/secrets.bin"))
        key_path = Path(os.environ.get("KAIROS_VAULT_KEY_PATH", ".kairos/secrets.key"))
        origins = tuple(
            origin.strip()
            for origin in os.environ.get("KAIROS_CORS_ORIGINS", "").split(",")
            if origin.strip()
        )
        return cls(
            database_url=database_url_from_env(),
            api_token=api_token,
            token_file=token_file,
            vault_path=vault_path,
            vault_key_path=key_path,
            object_root=Path(os.environ.get("KAIROS_OBJECT_ROOT", ".kairos/objects")),
            worker_url=os.environ.get("KAIROS_WORKER_URL", "http://127.0.0.1:8120"),
            worker_token=os.environ.get("KAIROS_WORKER_TOKEN"),
            proxy_url=os.environ.get("KAIROS_PROXY_URL", "http://127.0.0.1:8118"),
            host=os.environ.get("KAIROS_API_HOST", "127.0.0.1"),
            port=int(os.environ.get("KAIROS_API_PORT", "8000")),
            cors_origins=origins,
            workflow_engine=os.environ.get("KAIROS_WORKFLOW_ENGINE", "local-durable-runner"),
            rate_limit_per_minute=int(os.environ.get("KAIROS_API_RATE_LIMIT_PER_MINUTE", "600")),
            rate_limit_burst=int(os.environ.get("KAIROS_API_RATE_LIMIT_BURST", "120")),
            max_request_bytes=int(os.environ.get("KAIROS_API_MAX_REQUEST_BYTES", "1048576")),
            trust_forwarded_for=os.environ.get("KAIROS_API_TRUST_FORWARDED_FOR", "false").lower()
            in {"1", "true", "yes"},
            temporal_address=os.environ.get("KAIROS_TEMPORAL_ADDRESS") or None,
            temporal_namespace=os.environ.get("KAIROS_TEMPORAL_NAMESPACE", "default"),
            temporal_task_queue=os.environ.get("KAIROS_TEMPORAL_TASK_QUEUE", "kairos-assessments"),
            temporal_poll_seconds=float(os.environ.get("KAIROS_TEMPORAL_POLL_SECONDS", "1")),
            gateway_token=_secret("KAIROS_GATEWAY_TOKEN"),
            runner_token=_secret("KAIROS_RUNNER_TOKEN"),
            proxy_api_token=_secret("KAIROS_PROXY_API_TOKEN"),
            token_signing_key=_secret("KAIROS_TOKEN_SIGNING_KEY"),
            lab_networks=_lab_networks(),
            temporal_timeout_seconds=float(os.environ.get("KAIROS_TEMPORAL_TIMEOUT_SECONDS", "5")),
        )

    def __repr__(self) -> str:
        return (
            "Settings("
            f"token_file={str(self.token_file)!r}, "
            f"object_root={str(self.object_root)!r}, "
            f"worker_url={self.worker_url!r}, "
            f"proxy_url={self.proxy_url!r}, "
            f"workflow_engine={self.workflow_engine!r}"
            ")"
        )
