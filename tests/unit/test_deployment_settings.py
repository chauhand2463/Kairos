"""Production settings read secrets from mounted files, not only env vars."""

from __future__ import annotations

from pathlib import Path

import pytest
from orchestrator.settings import RunnerSettings

from workers.settings import WorkerSettings


def _clear_token_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "KAIROS_TOKEN_SIGNING_KEY",
        "KAIROS_TOKEN_SIGNING_KEY_FILE",
        "KAIROS_API_TOKEN",
        "KAIROS_API_TOKEN_FILE",
        "KAIROS_PROXY_API_TOKEN",
        "KAIROS_PROXY_API_TOKEN_FILE",
        "KAIROS_WORKER_TOKEN",
        "KAIROS_WORKER_TOKEN_FILE",
    ):
        monkeypatch.delenv(name, raising=False)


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


def test_worker_settings_read_api_and_worker_tokens_from_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_token_env(monkeypatch)
    api_file = tmp_path / "api-token"
    api_file.write_text("api-file-token\n", encoding="utf-8")
    worker_file = tmp_path / "worker-token"
    worker_file.write_text("worker-file-token\n", encoding="utf-8")
    monkeypatch.setenv("KAIROS_API_TOKEN_FILE", str(api_file))
    monkeypatch.setenv("KAIROS_WORKER_TOKEN_FILE", str(worker_file))

    settings = WorkerSettings.from_env()

    assert settings.api_token == "api-file-token"
    assert settings.worker_token == "worker-file-token"
    assert "api-file-token" not in repr(settings)
    assert "worker-file-token" not in repr(settings)


def test_worker_settings_read_proxy_token_from_file_and_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_token_env(monkeypatch)
    proxy_file = tmp_path / "proxy-token"
    proxy_file.write_text("proxy-file-token\n", encoding="utf-8")
    monkeypatch.setenv("KAIROS_PROXY_API_TOKEN_FILE", str(proxy_file))
    monkeypatch.setenv("KAIROS_API_TOKEN", "operator-token")

    settings = WorkerSettings.from_env()

    assert settings.proxy_api_token == "proxy-file-token"
    assert settings.proxy_api_token != settings.api_token
    assert "proxy-file-token" not in repr(settings)

    monkeypatch.setenv("KAIROS_PROXY_API_TOKEN", "direct-proxy-token")
    assert WorkerSettings.from_env().proxy_api_token == "direct-proxy-token"


def test_worker_settings_prefer_explicit_api_and_worker_tokens(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_token_env(monkeypatch)
    api_file = tmp_path / "api-token"
    api_file.write_text("api-file-token", encoding="utf-8")
    worker_file = tmp_path / "worker-token"
    worker_file.write_text("worker-file-token", encoding="utf-8")
    monkeypatch.setenv("KAIROS_API_TOKEN_FILE", str(api_file))
    monkeypatch.setenv("KAIROS_WORKER_TOKEN_FILE", str(worker_file))
    monkeypatch.setenv("KAIROS_API_TOKEN", "direct-api-token")
    monkeypatch.setenv("KAIROS_WORKER_TOKEN", "direct-worker-token")

    settings = WorkerSettings.from_env()

    assert settings.api_token == "direct-api-token"
    assert settings.worker_token == "direct-worker-token"


def test_runner_settings_read_control_token_and_object_root_from_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_token_env(monkeypatch)
    monkeypatch.setenv("AIHACKER_DATABASE_URL", "postgresql+psycopg://u:p@localhost/db")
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
    monkeypatch.setenv("AIHACKER_DATABASE_URL", "postgresql+psycopg://u:p@localhost/db")

    assert RunnerSettings.from_env().worker_token is None


def test_database_url_is_required_outside_dev(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIHACKER_DATABASE_URL", raising=False)
    monkeypatch.delenv("KAIROS_ENV", raising=False)
    with pytest.raises(ValueError, match="AIHACKER_DATABASE_URL is required"):
        RunnerSettings.from_env()
    monkeypatch.setenv("KAIROS_ENV", "dev")
    assert RunnerSettings.from_env().database_url.endswith(
        "aihacker_dev_only@localhost:5432/aihacker"
    )


def test_database_url_from_env_prefers_explicit_url_and_allows_dev_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from aihacker_database.session import DEV_DATABASE_URL, database_url_from_env

    monkeypatch.delenv("AIHACKER_DATABASE_URL", raising=False)
    monkeypatch.delenv("KAIROS_ENV", raising=False)
    with pytest.raises(ValueError, match="AIHACKER_DATABASE_URL is required"):
        database_url_from_env()
    monkeypatch.setenv("KAIROS_ENV", "dev")
    assert database_url_from_env() == DEV_DATABASE_URL
    monkeypatch.setenv("AIHACKER_DATABASE_URL", "postgresql+psycopg://u:p@db:5432/other")
    assert database_url_from_env() == "postgresql+psycopg://u:p@db:5432/other"
