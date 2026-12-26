"""The runner owns scoped proxy token creation; the API does not issue them."""

from __future__ import annotations

from api.routers.assessments import router


def test_assessments_router_does_not_expose_worker_token_issuance() -> None:
    assert "/assessments/{assessment_id}/worker-token" not in {
        route.path for route in router.routes
    }
