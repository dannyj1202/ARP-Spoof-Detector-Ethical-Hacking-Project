"""
Structured logging setup for arpspoofdetection.

Configures the root logger for the package with either plain text (default)
or JSON structured format. JSON logging is useful when piping output to a
log aggregator (ELK, Loki, Datadog) — each log line is a self-contained
JSON object that parsers can ingest without regex fragility.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime


class _JsonFormatter(logging.Formatter):
    """Formats log records as single-line JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        log_object = {
            "timestamp": datetime.utcfromtimestamp(record.created).isoformat() + "Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            log_object["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_object, ensure_ascii=False)


def configure_logging(
    level: str = "INFO",
    json_format: bool = False,
    quiet: bool = False,
) -> None:
    """
    Configure logging for the arpspoofdetection package.

    Args:
        level:       Log level string ("DEBUG", "INFO", "WARNING", "ERROR")
        json_format: If True, emit JSON-formatted log lines
        quiet:       If True, suppress all output except CRITICAL
    """
    if quiet:
        level = "CRITICAL"

    numeric_level = getattr(logging, level.upper(), logging.INFO)

    handler = logging.StreamHandler(sys.stderr)
    if json_format:
        handler.setFormatter(_JsonFormatter())
    else:
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )

    pkg_logger = logging.getLogger("arpspoofdetection")
    pkg_logger.setLevel(numeric_level)
    pkg_logger.handlers.clear()
    pkg_logger.addHandler(handler)
    pkg_logger.propagate = False  # Don't bubble up to root logger
