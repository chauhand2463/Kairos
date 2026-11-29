"""Environment-driven settings for the local Application API."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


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
    port: int = 8000
    cors_origins: tuple[str, ...] = ()
    event_poll_interval: float = 0.25
    version: str = "0.1.0"
    workflow_engine: str = "local-durable-runner"
    health_timeout_seconds: float = 1.0
    allowed_origins: tuple[str, ...] = field(default_factory=tuple)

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
            database_url=os.environ.get(
                "AIHACKER_DATABASE_URL",
                "postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker",
            ),
            api_token=api_token,
            token_file=token_file,
            vault_path=vault_path,
            vault_key_path=key_path,
            object_root=Path(os.environ.get("KAIROS_OBJECT_ROOT", ".kairos/objects")),
            worker_url=os.environ.get("KAIROS_WORKER_URL", "http://127.0.0.1:8120"),
            worker_token=os.environ.get("KAIROS_WORKER_TOKEN"),
            host=os.environ.get("KAIROS_API_HOST", "127.0.0.1"),
            port=int(os.environ.get("KAIROS_API_PORT", "8000")),
            cors_origins=origins,
            workflow_engine=os.environ.get("KAIROS_WORKFLOW_ENGINE", "local-durable-runner"),
        )

    def __repr__(self) -> str:
        return (
            "Settings("
            f"token_file={str(self.token_file)!r}, "
            f"object_root={str(self.object_root)!r}, "
            f"worker_url={self.worker_url!r}, "
            f"workflow_engine={self.workflow_engine!r}"
            ")"
        )
