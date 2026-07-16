"""
Desktop notification sink — stub implementation.

Desktop notifications require platform-specific libraries:
  - macOS:   pync (wraps terminal-notifier) or rumps
  - Linux:   notify2 / plyer (wraps libnotify / dbus)
  - Windows: plyer / winotify

These are intentionally not listed as dependencies to keep the core install
lightweight and cross-platform. This stub logs a warning and explains how to
extend it.

To implement this sink for your platform:
1. pip install plyer   (cross-platform) or pync (macOS)
2. Replace the emit() body below with:

   from plyer import notification
   notification.notify(
       title=alert.title,
       message=alert.description[:256],
       app_name="arpspoofdetection",
       timeout=10,
   )

See CONTRIBUTING.md for the full extension guide.
"""

from __future__ import annotations

import logging

from arpspoofdetection.domain import Alert

logger = logging.getLogger(__name__)


class DesktopAlertSink:
    """
    Stub desktop notification sink.

    Emits a warning log on first use, explaining that the sink is not yet
    implemented. This keeps the AlertSink Protocol satisfied while making
    the unimplemented state obvious rather than silently swallowing alerts.
    """

    def __init__(self) -> None:
        self._warned = False

    def emit(self, alert: Alert) -> None:
        if not self._warned:
            logger.warning(
                "Desktop notifications are not implemented. "
                "See src/arpspoofdetection/alerts/desktop.py for extension instructions. "
                "Alerts: %s",
                alert.title,
            )
            self._warned = True

    def close(self) -> None:
        pass
