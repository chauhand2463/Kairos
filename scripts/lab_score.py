"""Scan the practice sites and count how many of their known bugs Kairos finds.

This is the only code that reads ``labs/*/ground_truth.yaml``. It uses Kairos like a
person does, through the public API, and compares only finished findings: nothing from
those files is ever sent to Kairos, except the address and the login of a site.

Usage (Kairos and the practice sites must be running):
    uv run python scripts/lab_score.py
    uv run python scripts/lab_score.py aegis-shop
"""

from __future__ import annotations

import os
import re
import sys
import time
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from tui.client import HttpKairosClient, KairosClientError
from tui.screens import LAB_NETWORK, normalize_origin

from contracts.api_models import AuthProfileDraft, CreateAssessmentRequest
from contracts.assessment import DEFAULT_ALLOWED_CATEGORIES, Assessment, EngagementConstraints
from contracts.enums import (
    TERMINAL_ASSESSMENT_STATES,
    AssessmentState,
    LoginType,
    ScanProfile,
    SessionTokenSource,
)
from contracts.finding import Finding

LABS = Path(__file__).resolve().parents[1] / "labs"
SCAN_MINUTES = 15


def finds(finding: Finding, issue: dict[str, Any]) -> bool:
    """The same kind of bug (CWE), on the same page, with the same method."""

    page = issue["endpoint"]["path"].partition("?")[0]
    pattern = "[^/]+".join(re.escape(part) for part in re.split(r"\{[^}]*\}", page))
    return (
        finding.classification.cwe == issue["cwe"]
        and finding.affected.method == issue["endpoint"]["method"]
        and re.fullmatch(pattern, urlsplit(finding.affected.url).path) is not None
    )


def logins(lab: dict[str, Any], origin: str, readme: str) -> list[AuthProfileDraft]:
    """The practice accounts a site documents in its README. Sites without them have none."""

    # | name | role | `default` | `ENV_NAME` |
    rows = re.findall(r"^\|\s*(\w+)\s*\|\s*\w+\s*\|\s*`([^`]+)`\s*\|\s*`(\w+)`", readme, re.M)
    passwords = {name: os.environ.get(variable) or default for name, default, variable in rows}
    # shortcut: every site logs in like Aegis Shop, add its own recipe when another gets accounts.
    return [
        AuthProfileDraft(
            profile_id=account["username"],
            name=account["username"],
            role=account["role"],
            login_type=LoginType.API_JSON,
            login_url=f"{origin}/api/login",
            session_init_path="/api/session",
            session_probe_path="/api/me",
            username=account["username"],
            password=passwords[account["username"]],
            username_field="username",
            password_field="password",  # noqa: S106 - the name of a form field
            session_token_source=SessionTokenSource.COOKIE,
            session_token_name="aegis_session",  # noqa: S106 - the name of a cookie
            session_header="Cookie",
        )
        for account in lab.get("accounts", [])
    ]


def start_scan(client: HttpKairosClient, name: str, origin: str, users: list[Any]) -> str:
    created = client.create_assessment(
        CreateAssessmentRequest(
            name=f"Lab score {name}",
            target_origins=[origin],
            approved_by="lab-owner",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
            allow_private_ranges=True,
            allowed_private_cidrs=[LAB_NETWORK],
            scan_profile=ScanProfile.ACTIVE,
            constraints=EngagementConstraints(
                allowed_categories=[
                    *DEFAULT_ALLOWED_CATEGORIES,
                    *({"injection", "access_control"} - set(DEFAULT_ALLOWED_CATEGORIES)),
                ],
                prohibited_categories=["denial_of_service", "persistence"],
            ),
            auth_profiles=users,
        )
    )
    return client.start(created.assessment.assessment_id).assessment.assessment_id


def wait(client: HttpKairosClient, scan: str, deadline: float) -> tuple[Assessment, list[Finding]]:
    """The end of a scan. One that takes too long is stopped, so it does not run on unseen."""

    while True:
        assessment = client.get_assessment(scan).assessment
        if assessment.state in TERMINAL_ASSESSMENT_STATES:
            break
        if time.monotonic() > deadline:
            assessment = client.cancel(scan).assessment
            break
        time.sleep(3)
    return assessment, client.list_findings(scan).items


def report(
    issues: list[dict[str, Any]],
    state: AssessmentState,
    findings: list[Finding],
    *,
    fixed: bool,
    logged_in: bool,
) -> tuple[list[str], int, int]:
    """The lines to print, the number of matches and how many bugs were really checked."""

    # A bug that was found counts. One that was not found says something only when the scan
    # had no gaps, such as a failed login, and when it had a login at all.
    # shortcut: every bug of a site without accounts needs a login, mark them when one does not.
    complete = state is AssessmentState.COMPLETED and logged_in
    lines, matches = [], 0
    for issue in issues:
        match = next((item for item in findings if finds(item, issue)), None)
        matches += match is not None
        if match is None and not complete:
            word = "not measured"
        elif fixed:
            word = "clean" if match is None else "FALSE ALARM"
        else:
            word = "missed" if match is None else f"found ({match.confidence.status.value})"
        lines.append(f"  {issue['id']:<16} {word:<18} {issue['title']}")
    others = sum(not any(finds(item, issue) for issue in issues) for item in findings)
    lines.append(f"  other findings, not judged: {others}")
    return lines, matches, len(issues) if complete else matches


def main(names: list[str]) -> int:
    client = HttpKairosClient.from_env()
    scans = []
    found = measured = known = false_alarms = 0
    complete = True
    for file in sorted(LABS.glob("*/ground_truth.yaml")):
        lab = yaml.safe_load(file.read_text("utf-8"))
        if names and lab["lab"] not in names:
            continue
        readme = file.with_name("README.md")
        text = readme.read_text("utf-8") if readme.exists() else ""
        for kind, target in lab["targets"].items():
            origin = normalize_origin(target["base_url"])
            users = logins(lab, origin, text)
            known += 0 if kind == "fixed" else len(lab["issues"])
            try:
                scan = start_scan(client, target["service"], origin, users)
            except KairosClientError as exc:
                complete = False
                print(f"\n{target['service']}: not measured, the scan did not start: {exc}")
                continue
            scans.append((target["service"], kind == "fixed", lab["issues"], len(users), scan))
    if not scans and complete:
        print("no practice site with that name")
        return 2

    deadline = time.monotonic() + SCAN_MINUTES * 60
    for service, fixed, issues, login_count, scan in scans:
        try:
            assessment, findings = wait(client, scan, deadline)
        except KairosClientError as exc:
            complete = False
            with suppress(KairosClientError):
                client.cancel(scan)
            print(f"\n{service} ({scan}): not measured, the result could not be read: {exc}")
            continue
        lines, matches, checked = report(
            issues, assessment.state, findings, fixed=fixed, logged_in=login_count > 0
        )
        complete = complete and checked == len(issues)
        if fixed:
            false_alarms += matches
        else:
            found, measured = found + matches, measured + checked
        print(f"\n{service} ({scan}, {login_count} logins): {assessment.state.value}")
        if assessment.terminal_reason:
            print(f"  note: {assessment.terminal_reason}")
        print("\n".join(lines))
    print(
        f"\nLAB SCORE: {found} of {measured} measured bugs found "
        f"({known} known in total), {false_alarms} false alarms"
    )
    if not complete:
        print("Not every bug could be measured, so this score is incomplete.")
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
