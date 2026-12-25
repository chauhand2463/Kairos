"""Environment-driven settings for the local durable runner."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _worker_token_from_env() -> str | None:
    """Read the worker control token from an env var or a mounted secret file."""

    direct = os.environ.get("KAIROS_WORKER_TOKEN")
    if direct:
        return direct
    path = os.environ.get("KAIROS_WORKER_TOKEN_FILE")
    if path:
        value = Path(path).read_text(encoding="utf-8").strip()
        return value or None
    return None


def _signing_key_from_env() -> str | None:
    """Read the proxy-token signing key (runner mints per-request worker tokens)."""

    direct = os.environ.get("KAIROS_TOKEN_SIGNING_KEY")
    if direct:
        return direct
    path = os.environ.get("KAIROS_TOKEN_SIGNING_KEY_FILE")
    if path:
        value = Path(path).read_text(encoding="utf-8").strip()
        return value or None
    return None


@dataclass(frozen=True, slots=True)
class RunnerSettings:
    database_url: str
    worker_url: str
    worker_token: str | None
    object_root: Path
    poll_seconds: float = 1.0
    # Longer than the worker waits for the proxy (30 s), and shorter than the
    # claim on a task lasts (45 s).
    worker_timeout_seconds: float = 40.0
    temporal_address: str | None = None
    temporal_namespace: str = "default"
    temporal_task_queue: str = "kairos-assessments"
    reconcile_seconds: float = 2.0
    # The runner mints short-lived proxy tokens per request so the worker never
    # holds signing material; a None key keeps the legacy worker-side path.
    token_signing_key: str | None = None
    proxy_token_ttl_seconds: float = 120.0

    @classmethod
    def from_env(cls) -> RunnerSettings:
        return cls(
            database_url=os.environ.get(
                "AIHACKER_DATABASE_URL",
                "postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker",
            ),
            worker_url=os.environ.get("KAIROS_WORKER_URL", "http://127.0.0.1:8120"),
            worker_token=_worker_token_from_env(),
            object_root=Path(os.environ.get("KAIROS_OBJECT_ROOT", ".kairos/objects")),
            poll_seconds=float(os.environ.get("KAIROS_RUNNER_POLL_SECONDS", "1")),
            worker_timeout_seconds=float(os.environ.get("KAIROS_RUNNER_WORKER_TIMEOUT", "40")),
            temporal_address=os.environ.get("KAIROS_TEMPORAL_ADDRESS") or None,
            temporal_namespace=os.environ.get("KAIROS_TEMPORAL_NAMESPACE", "default"),
            temporal_task_queue=os.environ.get("KAIROS_TEMPORAL_TASK_QUEUE", "kairos-assessments"),
            reconcile_seconds=float(os.environ.get("KAIROS_RUNNER_RECONCILE_SECONDS", "2")),
            token_signing_key=_signing_key_from_env(),
            proxy_token_ttl_seconds=float(os.environ.get("KAIROS_PROXY_TOKEN_TTL_SECONDS", "120")),
        )

    def __repr__(self) -> str:
        return (
            "RunnerSettings("
            f"worker_url={self.worker_url!r}, poll_seconds={self.poll_seconds!r}, "
            f"temporal_address={self.temporal_address!r})"
        )
