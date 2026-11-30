"""Environment-driven settings for the worker and egress proxy."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class WorkerSettings:
    database_url: str
    worker_token: str | None
    proxy_url: str
    object_root: Path
    host: str = "127.0.0.1"
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8118
    worker_port: int = 8120
    worker_id: str = "worker-local-1"
    timeout_seconds: float = 15.0
    vault_path: Path = Path(".kairos/secrets.bin")
    vault_key_path: Path | None = None

    @classmethod
    def from_env(cls) -> WorkerSettings:
        return cls(
            database_url=os.environ.get(
                "AIHACKER_DATABASE_URL",
                "postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker",
            ),
            worker_token=os.environ.get("KAIROS_WORKER_TOKEN"),
            proxy_url=os.environ.get("KAIROS_PROXY_URL", "http://127.0.0.1:8118"),
            object_root=Path(os.environ.get("KAIROS_OBJECT_ROOT", ".kairos/objects")),
            host=os.environ.get("KAIROS_WORKER_HOST", "127.0.0.1"),
            proxy_host=os.environ.get(
                "KAIROS_PROXY_HOST", os.environ.get("KAIROS_WORKER_HOST", "127.0.0.1")
            ),
            proxy_port=int(os.environ.get("KAIROS_PROXY_PORT", "8118")),
            worker_port=int(os.environ.get("KAIROS_WORKER_PORT", "8120")),
            worker_id=os.environ.get("KAIROS_WORKER_ID", "worker-local-1"),
            timeout_seconds=float(os.environ.get("KAIROS_PROXY_TIMEOUT", "15")),
            vault_path=Path(os.environ.get("KAIROS_VAULT_PATH", ".kairos/secrets.bin")),
            vault_key_path=(
                Path(env) if (env := os.environ.get("KAIROS_VAULT_KEY_PATH")) else None
            ),
        )

    def __repr__(self) -> str:
        return (
            "WorkerSettings("
            f"proxy_url={self.proxy_url!r}, "
            f"object_root={str(self.object_root)!r}, "
            f"worker_id={self.worker_id!r}"
            ")"
        )
