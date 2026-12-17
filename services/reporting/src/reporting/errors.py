"""Typed reporting failures. Every subclass is a ``ValueError`` so the API
maps it to a 422 ``VALUE_ERROR`` without echoing any report content."""

from __future__ import annotations


class ReportError(ValueError):
    """Base class for deterministic report-generation failures."""


class PdfRendererUnavailable(ReportError):
    """Raised when a PDF was requested but no PDF engine is installed."""


class PdfRenderError(ReportError):
    """Raised when the installed PDF engine fails or returns invalid bytes."""
