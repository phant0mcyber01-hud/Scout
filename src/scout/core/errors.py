"""Core domain exceptions and CLI exit codes for Scout."""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    OK = 0
    VALIDATION_ERROR = 1
    PARTIAL_SUCCESS = 2
    CRITICAL_ERROR = 3
    INTERRUPTED = 130


class ScoutError(Exception):
    """Base exception for all Scout errors."""

    exit_code: ExitCode = ExitCode.CRITICAL_ERROR


class ValidationError(ScoutError):
    """Raised when user input or configuration fails validation."""

    exit_code = ExitCode.VALIDATION_ERROR


class SecurityError(ValidationError):
    """Raised when SSRF, path traversal, or unsafe input is detected."""


class ConfigError(ScoutError):
    """Raised when configuration cannot be loaded or validated."""

    exit_code = ExitCode.CRITICAL_ERROR


class PluginError(ScoutError):
    """Raised when a plugin cannot be loaded or fails compatibility checks."""

    exit_code = ExitCode.CRITICAL_ERROR


class NetworkError(ScoutError):
    """Raised when a network operation fails fatally."""

    exit_code = ExitCode.CRITICAL_ERROR


class CacheError(ScoutError):
    """Raised on cache storage errors."""

    exit_code = ExitCode.CRITICAL_ERROR
