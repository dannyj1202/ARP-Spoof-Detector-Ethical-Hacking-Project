"""
Log-file alert sink — writes structured JSON (or plain text) to a log file.

JSON format is strongly preferred for production use: it lets you feed the log
directly into ELK Stack, Splunk, Grafana Loki, or any SIEM without parsing.
Each line is a self-contained JSON object (newline-delimited JSON / ndjson format).

Text format is available for human browsing and is easier to read with `tail -f`.
"""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path

from arpspoofdetection.domain import Alert

logger = logging.getLogger(__name__)


class LogfileAlertSink:
    """
    Appends alerts to a log file in JSON (default) or plain-text format.

    Thread safety: a threading.Lock serialises concurrent writes so the file
    is never corrupted if multiple threads somehow call emit() simultaneously.
    """

    def __init__(
        self,
        path: str | Path,
        fmt: str = "json",  # "json" | "text"
    ) -> None:
        self._path = Path(path)
        self._fmt = fmt
        self._lock = threading.Lock()
        self._fh = open(self._path, "a", encoding="utf-8")  # noqa: WPS515
        logger.info("Log file sink opened: %s (format=%s)", self._path, fmt)

    def emit(self, alert: Alert) -> None:
        line: str
        if self._fmt == "json":
            line = json.dumps(alert.to_dict(), ensure_ascii=False)
        else:
            ts = alert.timestamp.strftime("%Y-%m-%d %H:%M:%S")
            line = (
                f"[{ts}] [{alert.severity.value}] {alert.rule_id} {alert.title} | "
                f"src={alert.event.sender_ip} mac={alert.event.sender_mac}"
            )

        with self._lock:
            self._fh.write(line + "\n")
            self._fh.flush()

    def close(self) -> None:
        with self._lock:
            self._fh.flush()
            self._fh.close()
        logger.info("Log file sink closed: %s", self._path)
