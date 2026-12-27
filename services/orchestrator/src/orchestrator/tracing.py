"""One Langfuse trace per finished scan (ADR 011, point 6).

It is built from what the database already records, so it does not matter how the AI was
configured. Only ids, states, counts, models and times are sent. Addresses, user names,
prompts, answers and reason texts never are: they can hold a customer's data.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from itertools import batched
from pathlib import Path
from typing import Any

import httpx

from aihacker_database import AssessmentRow

logger = logging.getLogger(__name__)

Span = dict[str, Any]

_GOOD = frozenset({"COMPLETED", "SUCCEEDED", "SUCCESS"})
_BATCH = 500


def _hash(*parts: str, length: int) -> str:
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:length]


def _level(status: str) -> str:
    if status in _GOOD:
        return "DEFAULT"
    return "WARNING" if status == "COMPLETED_WITH_LIMITATIONS" else "ERROR"


def scan_spans(unit: Any, row: AssessmentRow, now: datetime) -> list[Span]:
    """The scan, its tasks, their actions and the AI calls. The same scan gives the same ids."""

    scan = row.assessment.assessment_id
    spans: list[Span] = []

    def add(
        kind: str,
        key: str,
        name: str,
        started: datetime,
        ended: datetime,
        *,
        parent: str | None = None,
        level: str = "DEFAULT",
        attributes: Mapping[str, object] | None = None,
        **metadata: object,
    ) -> str:
        span_id = _hash(scan, name, key, length=16)
        values = {
            "langfuse.trace.name": "kairos-scan",
            "langfuse.trace.metadata.assessment_id": scan,
            "langfuse.observation.type": kind,
            "langfuse.observation.level": level,
            **(attributes or {}),
            **{f"langfuse.observation.metadata.{name}": item for name, item in metadata.items()},
        }
        spans.append(
            {
                "traceId": _hash(scan, length=32),
                "spanId": span_id,
                **({"parentSpanId": parent} if parent else {}),
                "name": name,
                "kind": 1,
                "startTimeUnixNano": _nanoseconds(started),
                "endTimeUnixNano": _nanoseconds(max(started, ended)),
                "attributes": [
                    {"key": key, "value": {"stringValue": str(value)}}
                    for key, value in values.items()
                    if value is not None
                ],
            }
        )
        return span_id

    tasks = unit.tasks.list(scan)
    executions = unit.executions.list(scan)
    action_types = unit.executions.action_types(scan)
    state = row.assessment.state.value
    root = add(
        "chain",
        scan,
        "scan",
        row.started_at or row.assessment.created_at,
        now,
        level=_level(state),
        state=state,
        tasks=len(tasks),
        actions=len(executions),
        evidence=unit.evidence.count(scan),
        findings=unit.findings.count(scan),
    )
    task_spans = {
        task.task_id: add(
            "span",
            task.task_id,
            "task",
            task.created_at,
            task.updated_at,
            parent=root,
            level=_level(task.status.value),
            task_id=task.task_id,
            status=task.status.value,
            risk_level=task.risk_level.value,
            error_code=task.error_code and task.error_code.value,
        )
        for task in tasks
    }
    for item in executions:
        add(
            "tool",
            item.execution_id,
            action_types.get(item.action_id, "action"),
            item.started_at,
            item.finished_at,
            parent=task_spans.get(item.task_id, root),
            level=_level(item.status.value),
            action_id=item.action_id,
            status=item.status.value,
            http_status=item.http_status,
            error_code=item.error_code and item.error_code.value,
            evidence=len(item.evidence_refs),
        )
    runs = {}
    for run in unit.agent_runs.list_for_assessment(scan):
        about = run.metadata
        span = add(
            "agent",
            run.run_id,
            run.agent_role,
            run.started_at,
            run.finished_at or run.started_at,
            parent=root,
            proposals=about.get("proposals"),
            rejected=about.get("rejected"),
            model_used=about.get("model_used"),
        )
        runs[about.get("response_id")] = (span, about)
    for call in unit.model_calls.list(scan):
        parent, about = runs.get(call.response_id, (root, {}))
        usage = {"input": call.input_tokens, "output": call.output_tokens}
        usage = {name: count for name, count in usage.items() if count is not None}
        cost = about.get("cost_usd")
        add(
            "generation",
            call.call_id,
            "model-call",
            call.created_at,
            call.created_at + timedelta(milliseconds=call.latency_ms),
            parent=parent,
            level=_level(call.outcome),
            attributes={
                "langfuse.observation.model.name": call.model_id,
                "langfuse.observation.usage_details": json.dumps(usage) if usage else None,
                # Zero means that no price is configured, not that the call was free.
                "langfuse.observation.cost_details": json.dumps({"total": cost}) if cost else None,
            },
            provider=call.model_profile,
            outcome=call.outcome,
            prompt_id=about.get("prompt_id"),
            prompt_version=about.get("prompt_version"),
        )
    return spans


def _nanoseconds(moment: datetime) -> str:
    return f"{int(moment.timestamp() * 1_000_000)}000"


class LangfuseTracer:
    """Sends spans to Langfuse. Raises when they were not accepted; the caller logs it."""

    def __init__(
        self,
        base_url: str,
        public_key: str,
        secret_key: str,
        *,
        environment: str = "default",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._url = f"{base_url.rstrip('/')}/api/public/otel/v1/traces"
        self._auth = httpx.BasicAuth(public_key, secret_key)
        self._environment = environment
        self._transport = transport

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> LangfuseTracer | None:
        """The configured tracer, or None when tracing is off."""

        source = os.environ if env is None else env
        if source.get("LANGFUSE_ENABLED", "").strip().lower() not in {"1", "true", "yes", "on"}:
            return None
        secret_key = source.get("LANGFUSE_SECRET_KEY", "").strip()
        if not secret_key and (path := source.get("LANGFUSE_SECRET_KEY_FILE")):
            secret_key = Path(path).read_text(encoding="utf-8").strip()
        public_key = source.get("LANGFUSE_PUBLIC_KEY", "").strip()
        base_url = source.get("LANGFUSE_BASE_URL", "").strip()
        if not (base_url and public_key and secret_key):
            logger.warning(
                "LANGFUSE_ENABLED is on, but the base URL, public key or secret key is missing; "
                "no traces are sent"
            )
            return None
        environment = source.get("LANGFUSE_ENVIRONMENT", "").strip() or "default"
        return cls(base_url, public_key, secret_key, environment=environment)

    def send(self, spans: Iterable[Span]) -> None:
        environment = {
            "key": "langfuse.environment",
            "value": {"stringValue": self._environment},
        }
        ready = [{**span, "attributes": [*span["attributes"], environment]} for span in spans]
        with httpx.Client(auth=self._auth, timeout=10.0, transport=self._transport) as client:
            for part in batched(ready, _BATCH):
                response = client.post(
                    self._url,
                    json={
                        "resourceSpans": [
                            {"scopeSpans": [{"scope": {"name": "kairos"}, "spans": part}]}
                        ]
                    },
                    # Without it Langfuse shows a trace up to ten minutes late.
                    headers={"x-langfuse-ingestion-version": "4"},
                )
                response.raise_for_status()
