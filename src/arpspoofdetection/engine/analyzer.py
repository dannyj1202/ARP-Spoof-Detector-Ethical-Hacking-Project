"""
Analyzer: the detection engine's consumer loop.

Architecture — producer/consumer
---------------------------------
The packet capture layer (capture/) runs in a dedicated OS thread and puts
ArpEvent objects onto a queue.Queue. The Analyzer runs its own thread and
reads events off that queue. This decoupling is critical:

  - The sniffer thread must never be blocked. If packet processing were
    synchronous in the sniffer callback, a slow rule or a blocking alert sink
    (e.g., a webhook with a 5-second timeout) would cause the sniffer to fall
    behind and drop packets. By separating capture from analysis, the sniffer
    always returns immediately.

  - The queue acts as a bounded buffer (maxsize configured via CaptureConfig).
    If the analyzer falls so far behind that the queue fills, the *oldest*
    event is dropped — preferring recency of analysis over completeness.

Sentinel protocol
-----------------
The sniffer thread signals shutdown by putting None onto the queue. The
analyzer's run() loop exits when it dequeues a None. This avoids the need for
a separate Event flag and guarantees the analyzer processes every event that
was enqueued before the shutdown signal.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from datetime import datetime
from typing import Callable

from arpspoofdetection.alerts.base import AlertSink
from arpspoofdetection.domain import Alert, ArpEvent, Severity
from arpspoofdetection.engine.baseline import BaselineStore
from arpspoofdetection.engine.rules import Rule

logger = logging.getLogger(__name__)


class Analyzer:
    """
    Consumes ArpEvent objects from a queue, applies detection rules,
    and dispatches Alert objects to registered alert sinks.

    The Analyzer also manages the learning period timer: for the first
    `learning_period_seconds`, events are observed into the baseline but no
    alerts are emitted. After the period expires, freeze_baseline() is called
    and detection mode begins.

    Thread safety: run() is designed to be called from a single worker thread.
    alert_sinks and rules are read-only after construction.
    """

    def __init__(
        self,
        baseline: BaselineStore,
        rules: list[Rule],
        alert_sinks: list[AlertSink],
        learning_period_seconds: int = 60,
        min_severity: Severity = Severity.LOW,
        on_alert: Callable[[Alert], None] | None = None,
    ) -> None:
        self._baseline = baseline
        self._rules = rules
        self._sinks = alert_sinks
        self._learning_period = learning_period_seconds
        self._min_severity = min_severity
        self._on_alert = on_alert  # Optional callback for TUI live updates

        # State
        self._learning_mode = True
        self._learning_started: float | None = None
        self._baseline_frozen = False

        # Deduplication: (rule_id, sender_ip) → last alert timestamp
        self._dedup: dict[tuple[str, str], float] = {}
        self._dedup_window = 30  # seconds

        # Telemetry
        self.packets_processed = 0
        self.alerts_fired = 0
        self._start_time: float | None = None

    # -----------------------------------------------------------------------
    # Main loop (runs in its own thread)
    # -----------------------------------------------------------------------

    def run(
        self,
        event_queue: "queue.Queue[ArpEvent | None]",
    ) -> None:
        """
        Block, reading from event_queue until a None sentinel is received.

        Call this in a daemon thread:
            t = threading.Thread(target=analyzer.run, args=(q,), daemon=True)
            t.start()
        """
        self._start_time = time.monotonic()
        if self._learning_period > 0:
            self._learning_started = time.monotonic()
            logger.info(
                "Learning mode active for %d seconds — no alerts will be emitted.",
                self._learning_period,
            )
        else:
            self._learning_mode = False
            self._baseline.freeze_baseline()
            logger.info("Learning period disabled — detection mode active immediately.")

        while True:
            try:
                event: ArpEvent | None = event_queue.get(timeout=1.0)
            except queue.Empty:
                # Periodic housekeeping while queue is idle
                self._check_learning_period()
                continue

            if event is None:
                # Sentinel — clean shutdown
                logger.info(
                    "Analyzer received shutdown sentinel. "
                    "Processed %d packets, fired %d alerts.",
                    self.packets_processed,
                    self.alerts_fired,
                )
                break

            self._process(event)
            event_queue.task_done()

    # -----------------------------------------------------------------------
    # Per-event processing
    # -----------------------------------------------------------------------

    def _process(self, event: ArpEvent) -> None:
        """Apply all rules to a single event and dispatch any alerts."""
        self.packets_processed += 1

        # Always observe — baseline must stay current even during learning
        self._baseline.observe(event)

        self._check_learning_period()

        if self._learning_mode:
            return  # Baseline building only; no alerts during learning

        for rule in self._rules:
            try:
                alert = rule.evaluate(event, self._baseline)
            except Exception:
                logger.exception("Rule %s raised an unexpected error", rule.rule_id)
                continue

            if alert is None:
                continue

            if not self._passes_threshold(alert):
                continue

            if self._is_duplicate(alert):
                continue

            self._dispatch(alert)

    def _check_learning_period(self) -> None:
        """Transition from learning mode to detection mode if time has elapsed."""
        if not self._learning_mode or self._learning_started is None:
            return

        elapsed = time.monotonic() - self._learning_started
        if elapsed >= self._learning_period:
            self._learning_mode = False
            self._baseline.freeze_baseline()
            logger.info(
                "Learning period complete. Baseline frozen with %d entries. "
                "Detection mode active.",
                len(self._baseline),
            )

    def _passes_threshold(self, alert: Alert) -> bool:
        """Return True if the alert meets the minimum severity threshold."""
        return alert.severity >= self._min_severity

    def _is_duplicate(self, alert: Alert) -> bool:
        """
        Suppress repeated alerts for the same (rule, IP) pair within the
        deduplication window. This prevents alert fatigue during a sustained
        attack that would otherwise flood every sink.
        """
        key = (alert.rule_id, alert.event.sender_ip)
        now = time.monotonic()
        last = self._dedup.get(key)
        if last is not None and (now - last) < self._dedup_window:
            return True
        self._dedup[key] = now
        return False

    def _dispatch(self, alert: Alert) -> None:
        """Send the alert to all registered sinks and fire the TUI callback."""
        self.alerts_fired += 1
        logger.debug(
            "Alert fired: %s [%s] — %s",
            alert.rule_id,
            alert.severity.value,
            alert.title,
        )

        for sink in self._sinks:
            try:
                sink.emit(alert)
            except Exception:
                logger.exception("Alert sink %s failed to emit", type(sink).__name__)

        if self._on_alert is not None:
            try:
                self._on_alert(alert)
            except Exception:
                logger.exception("on_alert callback raised an error")

    # -----------------------------------------------------------------------
    # Telemetry
    # -----------------------------------------------------------------------

    @property
    def uptime_seconds(self) -> float:
        if self._start_time is None:
            return 0.0
        return time.monotonic() - self._start_time

    @property
    def is_learning(self) -> bool:
        return self._learning_mode

    @property
    def packets_per_second(self) -> float:
        uptime = self.uptime_seconds
        if uptime == 0:
            return 0.0
        return self.packets_processed / uptime
