"""Environment-driven settings for the local durable runner."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RunnerSettings:
    database_url: str
    worker_url: str
    worker_token: str | None
    poll_seconds: float = 1.0
    worker_timeout_seconds: float = 10.0

    @classmethod
    def from_env(cls) -> RunnerSettings:
        return cls(
            database_url=os.environ.get(
                "AIHACKER_DATABASE_URL",
                "postgresql+psycopg://aihacker:aihacker_dev_only@localhost:5432/aihacker",
            ),
            worker_url=os.environ.get("KAIROS_WORKER_URL", "http://127.0.0.1:8120"),
            worker_token=os.environ.get("KAIROS_WORKER_TOKEN"),
            poll_seconds=float(os.environ.get("KAIROS_RUNNER_POLL_SECONDS", "1")),
            worker_timeout_seconds=float(os.environ.get("KAIROS_RUNNER_WORKER_TIMEOUT", "10")),
        )

    def __repr__(self) -> str:
        return f"RunnerSettings(worker_url={self.worker_url!r}, poll_seconds={self.poll_seconds!r})"
