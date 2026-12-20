"""Production settings read secrets from mounted files, not only env vars."""

from __future__ import annotations

from pathlib import Path

import pytest
from orchestrator.settings import RunnerSettings

from workers.settings import WorkerSettings


def _clear_token_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KAIROS_TOKEN_SIGNING_KEY", raising=False)
    monkeypatch.delenv("KAIROS_TOKEN_SIGNING_KEY_FILE", raising=False)


def test_worker_settings_read_control_token_from_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_token_env(monkeypatch)
    token_file = tmp_path / "worker-token"
    token_file.write_text("  file-token  \n", encoding="utf-8")
    monkeypatch.setenv("KAIROS_TOKEN_SIGNING_KEY_FILE", str(token_file))

    settings = WorkerSettings.from_env()

    assert settings.token_signing_key == "file-token"
    assert "file-token" not in repr(settings)


def test_worker_settings_prefer_an_explicit_env_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_token_env(monkeypatch)
    token_file = tmp_path / "worker-token"
    token_file.write_text("file-token", encoding="utf-8")
    monkeypatch.setenv("KAIROS_TOKEN_SIGNING_KEY_FILE", str(token_file))
    monkeypatch.setenv("KAIROS_TOKEN_SIGNING_KEY", "direct-token")

    assert WorkerSettings.from_env().token_signing_key == "direct-token"


def test_runner_settings_read_control_token_and_object_root_from_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_token_env(monkeypatch)
    token_file = tmp_path / "worker-token"
    token_file.write_text("runner-token\n", encoding="utf-8")
    monkeypatch.setenv("KAIROS_WORKER_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("KAIROS_OBJECT_ROOT", str(tmp_path / "objects"))

    settings = RunnerSettings.from_env()

    assert settings.worker_token == "runner-token"
    assert settings.object_root == tmp_path / "objects"


def test_runner_settings_without_any_token_file_are_unchanged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_token_env(monkeypatch)

    assert RunnerSettings.from_env().worker_token is None
