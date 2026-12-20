"""Environment-driven settings for the worker and egress proxy."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _worker_token_from_env() -> str | None:
    """Read the control token from the environment or a mounted secret file.

    The file form is preferred in production so the value never appears in
    ``docker inspect`` output or a Compose-rendered environment block.
    """

    direct = os.environ.get("KAIROS_WORKER_TOKEN")
    if direct:
        return direct
    path = os.environ.get("KAIROS_WORKER_TOKEN_FILE")
    if path:
        value = Path(path).read_text(encoding="utf-8").strip()
        return value or None
    return None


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
    max_response_bytes: int = 10_000_000
    max_global_concurrent_requests: int = 20
    vault_path: Path = Path(".kairos/secrets.bin")
    vault_key_path: Path | None = None

    @classmethod
    def from_env(cls) -> WorkerSettings:
        return cls(
            database_url=os.environ.get(
                "AIHACKER_DATABASE_URL",
                "postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker",
            ),
            worker_token=_worker_token_from_env(),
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
            max_response_bytes=int(os.environ.get("KAIROS_PROXY_MAX_RESPONSE_BYTES", "10000000")),
            max_global_concurrent_requests=int(
                os.environ.get("KAIROS_PROXY_MAX_GLOBAL_CONCURRENT_REQUESTS", "20")
            ),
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
