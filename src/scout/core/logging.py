"""Structured logging with JSON formatting, rotation, trace_id, and optional PII redaction."""

from __future__ import annotations

import json
import logging
import re
from contextvars import ContextVar
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from scout.core.security import set_private_dir_permissions

trace_id_var: ContextVar[str] = ContextVar("scout_trace_id", default="-")

_EMAIL_PII_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
_PHONE_PII_RE = re.compile(r"\+?[0-9][0-9\-\s()]{7,}[0-9]")


def _redact_pii(text: str) -> str:
    text = _EMAIL_PII_RE.sub("[REDACTED_EMAIL]", text)
    text = _PHONE_PII_RE.sub("[REDACTED_PHONE]", text)
    return text


class JsonLogFormatter(logging.Formatter):
    """Formats log records as single-line JSON with trace_id."""

    def __init__(self, redact_pii: bool = False) -> None:
        super().__init__()
        self._redact = redact_pii

    def format(self, record: logging.LogRecord) -> str:
        message = record.getMessage()
        if self._redact:
            message = _redact_pii(message)
        payload: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "trace_id": trace_id_var.get(),
            "msg": message,
        }
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def setup_logging(
    level: str = "INFO",
    log_dir: str | Path | None = None,
    redact_logs: bool = False,
    json_console: bool = False,
) -> logging.Logger:
    """Configure the root `scout` logger with rotating file output."""
    logger = logging.getLogger("scout")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.handlers.clear()
    logger.propagate = False

    if log_dir is not None:
        path = Path(log_dir)
        path.mkdir(parents=True, exist_ok=True)
        set_private_dir_permissions(path)
        file_handler = RotatingFileHandler(
            path / "scout.log",
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setFormatter(JsonLogFormatter(redact_pii=redact_logs))
        logger.addHandler(file_handler)

    if json_console:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(JsonLogFormatter(redact_pii=redact_logs))
        logger.addHandler(stream_handler)

    return logger


def get_logger(name: str = "scout") -> logging.Logger:
    """Return a child logger under the `scout` namespace."""
    if not name.startswith("scout"):
        name = f"scout.{name}"
    return logging.getLogger(name)
