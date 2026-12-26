"""Real browser smoke test against a live authorized target (Aegis Shop).

This is NOT mocked: it starts a real Playwright Chromium browser, navigates to
the live target, reads the title, extracts links and forms, captures a
screenshot, and cleans up. It proves the browser worker backend works end to
end.
"""

from __future__ import annotations

import asyncio
import base64
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

# Ensure the workspace is importable.
sys.path.insert(0, "workers/src")

from contracts.action import ActionIntent, Target
from contracts.assessment import (
    AuthorizationGrant,
    EngagementConstraints,
    EngagementRules,
    EngagementTarget,
)
from contracts.enums import (
    ActionType,
    EngagementType,
    RiskLevel,
)
from workers.browser import PlaywrightBackend, ScopeViolation

TARGET_URL = os.environ.get("KAIROS_SMOKE_TARGET", "http://127.0.0.1:8999")


def _rules() -> EngagementRules:
    return EngagementRules(
        engagement_id="eng_smoke_001",
        target=EngagementTarget(
            origins=[TARGET_URL],
            allowed_paths=["/"],
            excluded_paths=[],
        ),
        authorization=AuthorizationGrant(
            approved=True,
            approved_by="smoke-test",
            expires_at=datetime.now(UTC).replace(year=datetime.now(UTC).year + 1),
        ),
        constraints=EngagementConstraints(
            allowed_categories=["reconnaissance"],
            max_total_requests=100,
        ),
        permitted_profiles=["anonymous"],
        engagement_type=EngagementType.LAB,
    )


async def main() -> None:
    backend = PlaywrightBackend(headless=True)
    await backend.connect()
    assert await backend.is_connected(), "browser backend did not connect"
    print("OK: browser backend connected")

    context = await backend.create_context()
    try:
        nav = await backend.navigate(context, TARGET_URL + "/", timeout_ms=30000)
        print(f"OK: navigated to {nav['url']} (status={nav.get('status')})")
        assert nav.get("status") == 200, f"expected 200, got {nav.get('status')}"
        title = await backend.execute_javascript(context, "document.title")
        print(f"OK: page title = {title!r}")

        dom = await backend.evaluate_dom(context)
        links = dom.get("links", [])
        forms = dom.get("forms", [])
        print(f"OK: discovered {len(links)} links and {len(forms)} forms")
        for link in links[:10]:
            print(f"   link: {link}")
        for form in forms[:5]:
            print(f"   form: {form.get('method')} {form.get('action')}")

        screenshot = await backend.capture_screenshot(context)
        screenshot_path = Path("smoke-screenshot.png")
        screenshot_path.write_bytes(screenshot)
        print(f"OK: captured screenshot ({len(screenshot)} bytes) -> {screenshot_path}")
        assert len(screenshot) > 0

        # Scope enforcement: an out-of-scope target must be blocked.
        from policy_engine.validators import intent_violations

        bad_intent = ActionIntent(
            action_id="act_bad",
            assessment_id="eng_smoke_001",
            task_id="tsk_bad",
            action_type=ActionType.BROWSER_NAVIGATE,
            target=Target(origin="http://evil.example.test:443", path="/", method="GET"),
            auth_profile="anonymous",
            risk_level=RiskLevel.PASSIVE,
            purpose="out of scope smoke check",
            expected_evidence=["http_exchange"],
            timeout_seconds=15,
        )
        violations = intent_violations(_rules(), bad_intent, now=datetime.now(UTC))
        assert violations, "expected out-of-scope target to be blocked"
        print(f"OK: out-of-scope target blocked: {violations[0].message}")

    finally:
        await backend.close_context(context)
        await backend.close()
    print("OK: browser context and backend closed cleanly")
    print("RESULT: BROWSER WORKER IS WORKING")


if __name__ == "__main__":
    asyncio.run(main())
