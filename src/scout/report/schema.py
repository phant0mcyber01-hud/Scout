"""JSON Schema v1.0 for Scout report contract validation."""

from __future__ import annotations

REPORT_SCHEMA_V1: dict[str, object] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "ScoutReportV1",
    "type": "object",
    "required": [
        "schema_version",
        "job_id",
        "created_at",
        "profile",
        "queries",
        "modules",
        "meta",
        "disclaimer",
    ],
    "properties": {
        "schema_version": {"type": "string", "const": "1.0"},
        "job_id": {"type": "string", "minLength": 1},
        "created_at": {"type": "string"},
        "profile": {"type": "string"},
        "purpose": {"type": "string"},
        "queries": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["type", "value"],
                "properties": {
                    "type": {"type": "string"},
                    "value": {"type": "string"},
                },
            },
        },
        "modules": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["module", "version", "query", "status", "findings", "summary", "errors", "duration_ms"],
                "properties": {
                    "module": {"type": "string"},
                    "version": {"type": "string"},
                    "query": {"type": "string"},
                    "status": {"type": "string", "enum": ["ok", "partial", "error", "skipped"]},
                    "findings": {"type": "array"},
                    "summary": {"type": "object"},
                    "errors": {"type": "array", "items": {"type": "string"}},
                    "duration_ms": {"type": "integer", "minimum": 0},
                },
            },
        },
        "meta": {
            "type": "object",
            "required": ["tool_version", "python", "os", "duration_ms", "content_sha256"],
            "properties": {
                "tool_version": {"type": "string"},
                "python": {"type": "string"},
                "os": {"type": "string"},
                "duration_ms": {"type": "integer", "minimum": 0},
                "content_sha256": {"type": "string", "minLength": 64, "maxLength": 64},
            },
        },
        "disclaimer": {"type": "string", "minLength": 1},
    },
}
