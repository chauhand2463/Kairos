"""Command-line entry points for the Application API."""

from __future__ import annotations

import argparse
import os
import secrets
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import replace

import uvicorn
from cve_intelligence.catalogue import update_catalogue
from cve_intelligence.collector import NvdCollector

from aihacker_database import UnitOfWorkFactory, make_engine, make_session_factory
from api.app import create_app
from api.settings import Settings


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kairos-api")
    subparsers = parser.add_subparsers(dest="command", required=True)
    serve = subparsers.add_parser("serve", help="run the local API")
    serve.add_argument("--host")
    serve.add_argument("--port", type=int)
    subparsers.add_parser("audit", help="audit utilities").add_subparsers(
        dest="audit_command", required=True
    ).add_parser("verify", help="verify the audit hash chain")
    subparsers.add_parser("update-cves", help="download the CVE list from NVD (ADR 021)")
    subparsers.add_parser("migrate", help="apply Alembic migrations to head")
    return parser


def _ensure_dev_token(settings: Settings) -> Settings:
    if settings.api_token is not None:
        return settings
    settings.token_file.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(32)
    settings.token_file.write_text(token, encoding="utf-8")
    os.chmod(settings.token_file, 0o600)
    print(f"KAIROS_API_TOKEN was generated at {settings.token_file}; value not printed")
    return replace(settings, api_token=token)


def _update_cves(settings: Settings) -> int:
    factory = UnitOfWorkFactory(make_session_factory(make_engine(settings.database_url)))
    print("Downloading public CVE records from NVD. The first time takes about 15 minutes.")
    print("If it stops, start it again: it goes on where it was.")
    with NvdCollector() as source:
        failed = update_catalogue(factory, source, report=lambda line: print(line, flush=True))
    if failed:
        print(f"{len(failed)} products failed; their old lists were kept: {', '.join(failed)}")
        return 1
    print("The CVE list is complete.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    settings = _ensure_dev_token(Settings.from_env())
    if args.command == "serve":
        uvicorn.run(
            create_app(settings),
            host=args.host or settings.host,
            port=args.port or settings.port,
            log_level="info",
            timeout_keep_alive=30,
        )
        return 0
    if args.command == "audit":
        app = create_app(settings)
        from fastapi.testclient import TestClient

        with TestClient(app) as client:
            response = client.post(
                "/audit/verify", headers={"Authorization": f"Bearer {settings.api_token}"}
            )
        print(response.json())
        return 0 if response.status_code == 200 else 1
    if args.command == "update-cves":
        return _update_cves(settings)
    if args.command == "migrate":
        completed = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"], check=False
        )
        return completed.returncode
    return 2
