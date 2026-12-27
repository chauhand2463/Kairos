"""Which service holds which key, in both compose files (ADR 022)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml
from api.settings import DEFAULT_LAB_NETWORKS
from tui.screens import LAB_NETWORK

DEV = "docker-compose.dev.yml"
PROD = "docker-compose.prod.yml"


def _compose(name: str) -> dict[str, Any]:
    data = yaml.safe_load(Path(name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _environment(name: str, service: str) -> dict[str, Any]:
    return dict(_compose(name)["services"][service].get("environment") or {})


def test_every_secret_a_production_service_reads_is_given_to_it() -> None:
    compose = _compose(PROD)
    for name, service in compose["services"].items():
        granted = set(service.get("secrets") or [])
        text = [str(value) for value in (service.get("environment") or {}).values()]
        text += [str(part) for part in service.get("command") or []]
        read = {part.split("/")[-1] for part in text if part.startswith("/run/secrets/")}
        assert read == granted, f"{name} reads {read} but gets {granted}"
        assert granted <= set(compose["secrets"])


@pytest.mark.parametrize("name", [DEV, PROD])
def test_only_the_runner_and_the_proxy_know_the_signing_key(name: str) -> None:
    holders = {
        service
        for service in _compose(name)["services"]
        if any("SIGNING_KEY" in key for key in _environment(name, service))
    }
    assert holders == {"runner", "egress-proxy"}


def test_the_production_vault_key_is_not_stored_with_the_vault() -> None:
    services = _compose(PROD)["services"]
    holders = {
        name for name, item in services.items() if "vault_key" in (item.get("secrets") or [])
    }
    assert holders == {"api", "worker"}
    for name in holders:
        environment = _environment(PROD, name)
        assert environment["KAIROS_VAULT_PATH"] == "/data/vault/secrets.bin"
        assert environment["KAIROS_VAULT_KEY_PATH"] == "/run/secrets/vault_key"


def test_lab_mode_covers_the_lab_network_only() -> None:
    assert _environment(PROD, "api")["KAIROS_LAB_NETWORKS"] == ""
    subnets = _compose(DEV)["networks"]["lab-net"]["ipam"]["config"]
    assert (LAB_NETWORK,) == DEFAULT_LAB_NETWORKS == tuple(item["subnet"] for item in subnets)


def test_only_the_two_checked_ways_lead_to_the_lab() -> None:
    services = _compose(DEV)["services"]
    lab = {"juice-shop", "crapi-web", "mailhog", "aegis-shop", "aegis-shop-fixed"}
    inside = {
        name
        for name, item in services.items()
        if "lab-net" in (item.get("networks") or []) and not name.startswith("crapi-")
    }
    assert inside - lab == {"egress-proxy", "tool-gateway"}


def test_zap_has_no_known_key_and_no_open_port() -> None:
    zap = _compose(DEV)["services"]["zap"]
    assert "ports" not in zap
    assert "change-me" not in str(zap)
    assert "ZAP_API_KEY=\n" in Path(".env.example").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", [DEV, PROD])
def test_the_api_probe_uses_the_public_page(name: str) -> None:
    probe = _compose(name)["services"]["api"]["healthcheck"]["test"][-1]
    assert "http://127.0.0.1:8000/healthz" in probe


@pytest.mark.parametrize("name", [DEV, PROD])
def test_the_browser_reaches_only_the_worker_and_holds_no_secrets(name: str) -> None:
    compose = _compose(name)
    browser = compose["services"]["browser"]
    assert browser["networks"] == ["browser-net"]
    assert compose["networks"]["browser-net"].get("internal") is True
    assert not browser.get("secrets")
    assert not browser.get("volumes")
    assert "ports" not in browser
    joined = {
        service
        for service, item in compose["services"].items()
        if "browser-net" in (item.get("networks") or [])
    }
    assert joined == {"browser", "worker"}
    assert _environment(name, "worker")["KAIROS_BROWSER_URL"] == "ws://browser:3000/"


@pytest.mark.parametrize("name", [DEV, PROD])
def test_volumes_are_writable_for_the_service_user(name: str) -> None:
    dockerfile = Path("Dockerfile").read_text(encoding="utf-8")
    prepared = dockerfile.split("RUN mkdir -p ", 1)[1].split("&& chown", 1)[0]
    for service in ("api", "runner", "worker"):
        for volume in _compose(name)["services"][service]["volumes"]:
            source, target = volume.split(":")[:2]
            if source in {"kairos_objects", "kairos_vault"}:
                assert target in prepared.split(), f"{service}: {target}"


@pytest.mark.parametrize("name", [DEV, PROD])
def test_only_the_runner_can_send_traces_to_langfuse(name: str) -> None:
    holders = {
        service
        for service in _compose(name)["services"]
        if any("LANGFUSE" in key for key in _environment(name, service))
    }
    assert holders == {"runner"}
