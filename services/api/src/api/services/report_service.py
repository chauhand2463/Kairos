"""Report generation and replay for the Application API. No sockets, no target I/O."""

from __future__ import annotations

import asyncio
import base64
import uuid
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any, Literal

from reporting.hashing import sha256_hex

from aihacker_database import RecordNotFound, UnitOfWorkFactory
from api.services.inventory import build_inventory_snapshot
from contracts.api_models import (
    GenerateReportRequest,
    ReportArtifactListResponse,
    ReportContent,
)
from contracts.enums import ReportFormat
from contracts.interfaces import ObjectStore
from contracts.reporting import FindingReplay, ReportArtifact, ReportLimitation
from reporting import (
    CONTENT_TYPES,
    PdfEngine,
    build_finding_replay,
    build_report_bundle,
    reconstruct_confirmations,
    render_report,
)

Clock = Callable[[], datetime]
_AUDIT_LIMIT = 10_000


def _object_key(ref: str) -> str:
    prefix = "object://"
    if not ref.startswith(prefix):
        raise ValueError(f"not an object reference: {ref!r}")
    return ref[len(prefix) :]


class ReportService:
    """Deterministic report artifacts and finding replay over stored records."""

    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        object_store: ObjectStore,
        *,
        clock: Clock | None = None,
        pdf_engine: PdfEngine | None = None,
    ) -> None:
        self._uow_factory = uow_factory
        self._objects = object_store
        self._clock = clock or (lambda: datetime.now(UTC))
        self._pdf_engine = pdf_engine

    def generate_report(self, assessment_id: str, request: GenerateReportRequest) -> ReportArtifact:
        now = self._clock()
        with self._uow_factory() as unit:
            row = self._require(unit, assessment_id)
            rules = unit.assessments.get_rules(assessment_id)
            if rules is None:
                raise ValueError(f"assessment {assessment_id!r} has no engagement rules")
            audit_events = unit.audit.list(assessment_id=assessment_id, limit=_AUDIT_LIMIT)
            audit_chain_valid, _, _, _ = unit.audit.verify()
            validations, validation_limitations = reconstruct_confirmations(audit_events)
            extra_limitations = list(validation_limitations)
            if unit.audit.count(assessment_id=assessment_id) > len(audit_events):
                extra_limitations.append(
                    ReportLimitation(
                        code="AUDIT_EVENTS_TRUNCATED",
                        message=(
                            "Only the most recent audit events were loaded for this report; "
                            "older events are not represented."
                        ),
                    )
                )
            report_id = f"rpt_{uuid.uuid4().hex[:20]}"
            bundle = build_report_bundle(
                report_id=report_id,
                generated_at=now,
                assessment=row.assessment,
                rules=rules,
                scope_entries=unit.scope.list(assessment_id),
                inventory=build_inventory_snapshot(unit, assessment_id),
                tasks=unit.tasks.list(assessment_id),
                executions=unit.executions.list(assessment_id),
                evidence=unit.evidence.list(assessment_id),
                hypotheses=unit.hypotheses.list(assessment_id),
                findings=unit.findings.list(assessment_id),
                validations=validations,
                audit_events=audit_events,
                audit_chain_valid=audit_chain_valid,
                extra_limitations=extra_limitations,
            )
            rendered = render_report(bundle, request.format, pdf_engine=self._pdf_engine)
            version = unit.reports.next_version(assessment_id)
            key = f"assessments/{assessment_id}/reports/{report_id}/{version}.{rendered.extension}"
            stored = asyncio.run(self._objects.put(key, rendered.content, rendered.content_type))
            artifact = ReportArtifact(
                report_id=report_id,
                assessment_id=assessment_id,
                format=request.format,
                object_ref=stored.object_ref,
                sha256=stored.sha256,
                version=version,
                created_at=now,
            )
            unit.reports.create(artifact)
            payload = {
                "report_id": report_id,
                "format": request.format.value,
                "version": version,
                "sha256": stored.sha256,
                "complete": bundle.complete,
                "limitations": len(bundle.limitations),
            }
            unit.audit.append(
                event_type="REPORT_GENERATED",
                actor="operator",
                action="generate_report",
                timestamp=now,
                assessment_id=assessment_id,
                payload=payload,
            )
            unit.outbox.append(
                assessment_id=assessment_id,
                event_type="REPORT_GENERATED",
                payload=payload,
                created_at=now,
            )
            return artifact

    def list_reports(self, assessment_id: str) -> ReportArtifactListResponse:
        with self._uow_factory() as unit:
            self._require(unit, assessment_id)
            items = unit.reports.list(assessment_id)
            return ReportArtifactListResponse(items=items, total=len(items))

    def report_content(self, assessment_id: str, report_id: str) -> ReportContent:
        with self._uow_factory() as unit:
            self._require(unit, assessment_id)
            artifact = unit.reports.get(report_id)
        if artifact is None or artifact.assessment_id != assessment_id:
            raise RecordNotFound(f"report {report_id!r} does not exist")
        try:
            data = asyncio.run(self._objects.get(_object_key(artifact.object_ref)))
        except (KeyError, OSError, ValueError) as exc:
            raise RecordNotFound(f"report object for {report_id!r} is unavailable") from exc
        verified = sha256_hex(data) == artifact.sha256
        if artifact.format is ReportFormat.PDF:
            content = base64.b64encode(data).decode("ascii")
            encoding: Literal["utf-8", "base64"] = "base64"
        else:
            content = data.decode("utf-8", errors="replace")
            encoding = "utf-8"
        return ReportContent(
            artifact=artifact,
            content_type=CONTENT_TYPES[artifact.format],
            content=content,
            content_encoding=encoding,
            integrity_verified=verified,
        )

    def finding_replay(self, assessment_id: str, finding_id: str) -> FindingReplay:
        now = self._clock()
        with self._uow_factory() as unit:
            self._require(unit, assessment_id)
            finding = unit.findings.get(finding_id)
            if finding is None or finding.assessment_id != assessment_id:
                raise RecordNotFound(f"finding {finding_id!r} does not exist")
            assessment = unit.assessments.get(assessment_id)
            if assessment is None:
                raise RecordNotFound(f"assessment {assessment_id!r} does not exist")
            audit_events = unit.audit.list(assessment_id=assessment_id, limit=_AUDIT_LIMIT)
            audit_chain_valid, _, _, _ = unit.audit.verify()
            evidence = unit.evidence.list(assessment_id)
            validations, validation_limitations = reconstruct_confirmations(
                audit_events, finding_id=finding_id
            )
            extra_limitations = list(validation_limitations)
            if unit.audit.count(assessment_id=assessment_id) > len(audit_events):
                extra_limitations.append(
                    ReportLimitation(
                        code="AUDIT_EVENTS_TRUNCATED",
                        message=(
                            "Only the most recent audit events were loaded for this replay; "
                            "older events are not represented."
                        ),
                    )
                )
            refs = set(finding.proof.evidence_refs)
            for validation in validations:
                refs.update(validation.evidence_refs)
            evidence_by_id = {item.evidence_id: item for item in evidence}
            for ref in sorted(refs):
                record = evidence_by_id.get(ref)
                if record is None:
                    continue
                refs.add(record.artifacts.request_ref)
                if record.artifacts.response_ref is not None:
                    refs.add(record.artifacts.response_ref)
                if record.redacted_ref is not None:
                    refs.add(record.redacted_ref)
            objects = asyncio.run(self._load_objects(refs))
            return build_finding_replay(
                finding=finding,
                assessment=assessment.assessment,
                generated_at=now,
                tasks=unit.tasks.list(assessment_id),
                hypotheses=unit.hypotheses.list(assessment_id),
                evidence=evidence,
                audit_events=audit_events,
                objects=objects,
                audit_chain_valid=audit_chain_valid,
                extra_limitations=extra_limitations,
            )

    async def _load_objects(self, refs: Iterable[str]) -> dict[str, bytes | None]:
        async def get(key: str) -> tuple[str, bytes | None]:
            try:
                return key, await self._objects.get(_object_key(key))
            except (KeyError, OSError, ValueError):
                return key, None

        return dict(await asyncio.gather(*(get(ref) for ref in sorted(refs))))

    def _require(self, unit: Any, assessment_id: str) -> Any:
        row = unit.assessments.get(assessment_id)
        if row is None:
            raise RecordNotFound(f"assessment {assessment_id!r} does not exist")
        return row
