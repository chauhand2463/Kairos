"""Authentication-session contracts shared by the runner and the isolated worker."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Self

from pydantic import Field, field_validator, model_validator

from contracts.base import ContractModel
from contracts.enums import AuthenticationStatus, ErrorCode
from contracts.validation import require_aware_datetime, validate_id, validate_secret_ref

_SECRET_COMPONENT_PATTERN = re.compile(r"[^A-Za-z0-9._/-]")


def secret_path_component(value: str) -> str:
    """Turn a validated identifier into a safe ``secret://`` path component."""

    return _SECRET_COMPONENT_PATTERN.sub("_", validate_id(value))


def credential_secret_ref(assessment_id: str, profile_id: str, name: str) -> str:
    """Deterministic reference for one write-only credential."""

    component = secret_path_component(name)
    if not component or component in {".", ".."}:
        raise ValueError("credential name is not a valid secret path component")
    return (
        f"secret://assessments/{secret_path_component(assessment_id)}/"
        f"{secret_path_component(profile_id)}/{component}"
    )


def session_secret_ref(assessment_id: str, profile_id: str) -> str:
    """Deterministic reference for one established, encrypted session."""

    return credential_secret_ref(assessment_id, profile_id, "session")


def login_task_id(assessment_id: str, profile_id: str) -> str:
    """The task that one profile's login belongs to, the same for runner and worker."""

    digest = hashlib.sha256(f"{assessment_id}\n{profile_id}".encode()).hexdigest()
    return f"tsk_login_{digest[:20]}"


class AuthenticationResult(ContractModel):
    """What authentication observed. Session values never cross this boundary."""

    assessment_id: str
    profile_id: str
    status: AuthenticationStatus
    session_secret_ref: str | None = None
    evidence_ids: list[str] = Field(default_factory=list)
    error_code: ErrorCode | None = None
    probe_status: int | None = None
    # None when the scan had no pre-login page to compare; True when the session
    # id changed at login, False when a pre-login id survived (session fixation).
    session_rotated: bool | None = None
    observed_at: datetime

    @field_validator("assessment_id", "profile_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return validate_id(value)

    @field_validator("session_secret_ref")
    @classmethod
    def _validate_session_ref(cls, value: str | None) -> str | None:
        return None if value is None else validate_secret_ref(value)

    @field_validator("observed_at")
    @classmethod
    def _validate_observed_at(cls, value: datetime) -> datetime:
        return require_aware_datetime(value)

    @model_validator(mode="after")
    def _check_result(self) -> Self:
        if self.probe_status is not None and not 100 <= self.probe_status <= 599:
            raise ValueError("probe_status must be a valid HTTP status code")
        if self.status is not AuthenticationStatus.ESTABLISHED:
            if self.session_secret_ref is not None:
                raise ValueError("failed authentication must not expose a session reference")
            if self.error_code is None:
                raise ValueError("failed authentication requires an error code")
        return self
