"""Canonical registry of exported contracts."""

from __future__ import annotations

from contracts.action import ActionIntent, Target
from contracts.api_models import AssetMappingProgress, AssetMappingSnapshot
from contracts.asm import Asset, AssetObservation, AssetRelationship, ToolRun
from contracts.assessment import (
    Assessment,
    AuthProfile,
    DiscoveryScope,
    EngagementRules,
    ScopeEntry,
)
from contracts.audit import AuditEvent
from contracts.auth import AuthenticationResult
from contracts.base import ContractModel
from contracts.evidence import Evidence
from contracts.execution import ExecutionResult
from contracts.finding import DifferentialControl, Finding, Hypothesis, ValidationResult
from contracts.gateway import GatewayQuestion, GatewayResult, GatewaySession, GatewayVerdict
from contracts.inventory import (
    InventoryForm,
    InventoryObject,
    InventoryParameter,
    InventoryRoute,
    InventorySnapshot,
)
from contracts.model import ModelRequest, ModelResponse
from contracts.policy import PolicyDecision
from contracts.reporting import (
    FindingReplay,
    ReplayEvidence,
    ReplaySupportingFile,
    ReportArtifact,
    ReportBundle,
    ReportLimitation,
)
from contracts.runner import ToolJob, ToolJobResult
from contracts.skill import SkillManifest
from contracts.task import Task
from contracts.tool import ToolManifest

SCHEMA_MODELS: dict[str, type[ContractModel]] = {
    "Assessment": Assessment,
    "EngagementRules": EngagementRules,
    "ScopeEntry": ScopeEntry,
    "AuthProfile": AuthProfile,
    "AuthenticationResult": AuthenticationResult,
    "Task": Task,
    "Target": Target,
    "ActionIntent": ActionIntent,
    "PolicyDecision": PolicyDecision,
    "ExecutionResult": ExecutionResult,
    "Evidence": Evidence,
    "Hypothesis": Hypothesis,
    "Finding": Finding,
    "DifferentialControl": DifferentialControl,
    "ValidationResult": ValidationResult,
    "AuditEvent": AuditEvent,
    "ModelRequest": ModelRequest,
    "ModelResponse": ModelResponse,
    "SkillManifest": SkillManifest,
    "InventoryRoute": InventoryRoute,
    "InventoryParameter": InventoryParameter,
    "InventoryForm": InventoryForm,
    "InventoryObject": InventoryObject,
    "InventorySnapshot": InventorySnapshot,
    "ToolManifest": ToolManifest,
    "ReportArtifact": ReportArtifact,
    "ReportLimitation": ReportLimitation,
    "ReportBundle": ReportBundle,
    "ReplayEvidence": ReplayEvidence,
    "ReplaySupportingFile": ReplaySupportingFile,
    "FindingReplay": FindingReplay,
    "DiscoveryScope": DiscoveryScope,
    "Asset": Asset,
    "AssetObservation": AssetObservation,
    "AssetRelationship": AssetRelationship,
    "ToolRun": ToolRun,
    "GatewaySession": GatewaySession,
    "GatewayQuestion": GatewayQuestion,
    "GatewayVerdict": GatewayVerdict,
    "GatewayResult": GatewayResult,
    "ToolJob": ToolJob,
    "ToolJobResult": ToolJobResult,
    "AssetMappingProgress": AssetMappingProgress,
    "AssetMappingSnapshot": AssetMappingSnapshot,
}
