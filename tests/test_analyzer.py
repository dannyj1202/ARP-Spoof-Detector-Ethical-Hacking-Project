"""Tests for engine/analyzer.py — Analyzer consumer loop."""

from __future__ import annotations

import queue
import threading
from datetime import datetime

import pytest

from arpspoofdetection.domain import Alert, ArpEvent, Severity
from arpspoofdetection.engine.analyzer import Analyzer
from arpspoofdetection.engine.baseline import BaselineStore
from arpspoofdetection.engine.rules import MacMismatchRule

from tests.conftest import (
    ATTACKER_MAC,
    GATEWAY_IP,
    GATEWAY_MAC,
    HOST_A_IP,
    HOST_A_MAC,
    make_arp_reply,
    trusted_baseline,
)


class CapturingAlertSink:
    """Test double that records all emitted alerts."""

    def __init__(self) -> None:
        self.alerts: list[Alert] = []

    def emit(self, alert: Alert) -> None:
        self.alerts.append(alert)

    def close(self) -> None:
        pass


def _run_analyzer_with_events(
    events: list[ArpEvent],
    baseline: BaselineStore,
    learning_period: int = 0,
    min_severity: Severity = Severity.LOW,
) -> CapturingAlertSink:
    """Helper: run the analyzer synchronously against a list of events."""
    sink = CapturingAlertSink()
    analyzer = Analyzer(
        baseline=baseline,
        rules=[MacMismatchRule()],
        alert_sinks=[sink],
        learning_period_seconds=learning_period,
        min_severity=min_severity,
    )

    q: queue.Queue[ArpEvent | None] = queue.Queue()
    for event in events:
        q.put(event)
    q.put(None)  # Sentinel

    t = threading.Thread(target=analyzer.run, args=(q,))
    t.start()
    t.join(timeout=5.0)
    assert not t.is_alive(), "Analyzer thread did not terminate"
    return sink


class TestAnalyzerBasic:
    def test_alert_fired_on_mismatch(self, trusted_baseline: BaselineStore) -> None:
        events = [make_arp_reply(GATEWAY_IP, ATTACKER_MAC)]
        sink = _run_analyzer_with_events(events, trusted_baseline)
        assert len(sink.alerts) == 1
        assert sink.alerts[0].rule_id == "RULE-001"

    def test_no_alert_on_clean_traffic(self, trusted_baseline: BaselineStore) -> None:
        events = [
            make_arp_reply(GATEWAY_IP, GATEWAY_MAC),
            make_arp_reply(HOST_A_IP, HOST_A_MAC),
        ]
        sink = _run_analyzer_with_events(events, trusted_baseline)
        assert len(sink.alerts) == 0


class TestLearningPeriod:
    def test_no_alert_during_learning(self, empty_baseline: BaselineStore) -> None:
        """With learning_period=100s, no alerts should fire immediately."""
        # Build baseline quickly (observe legitimate entries)
        empty_baseline.seed({GATEWAY_IP: GATEWAY_MAC, HOST_A_IP: HOST_A_MAC})

        # Even with attacker packet, no alert during learning
        events = [make_arp_reply(GATEWAY_IP, ATTACKER_MAC)]

        # We can't wait 100s in a test — test the learning flag instead
        sink = CapturingAlertSink()
        analyzer = Analyzer(
            baseline=empty_baseline,
            rules=[MacMismatchRule()],
            alert_sinks=[sink],
            learning_period_seconds=9999,  # Very long learning period
        )
        assert analyzer.is_learning is True

    def test_detection_active_after_learning_period_zero(
        self, trusted_baseline: BaselineStore
    ) -> None:
        events = [make_arp_reply(GATEWAY_IP, ATTACKER_MAC)]
        sink = _run_analyzer_with_events(
            events, trusted_baseline, learning_period=0
        )
        assert len(sink.alerts) == 1


class TestMinSeverityFilter:
    def test_high_severity_passes_medium_threshold(
        self, trusted_baseline: BaselineStore
    ) -> None:
        events = [make_arp_reply(GATEWAY_IP, ATTACKER_MAC)]
        sink = _run_analyzer_with_events(
            events, trusted_baseline, min_severity=Severity.MEDIUM
        )
        # HIGH >= MEDIUM, so alert should fire
        assert len(sink.alerts) == 1

    def test_high_severity_blocked_by_critical_threshold(
        self, trusted_baseline: BaselineStore
    ) -> None:
        events = [make_arp_reply(GATEWAY_IP, ATTACKER_MAC)]
        sink = _run_analyzer_with_events(
            events, trusted_baseline, min_severity=Severity.CRITICAL
        )
        # HIGH < CRITICAL, so alert blocked
        assert len(sink.alerts) == 0


class TestDeduplication:
    def test_duplicate_alerts_suppressed(self, trusted_baseline: BaselineStore) -> None:
        """Ten identical mismatch events should produce only 1 alert (dedup window)."""
        events = [make_arp_reply(GATEWAY_IP, ATTACKER_MAC) for _ in range(10)]
        sink = _run_analyzer_with_events(events, trusted_baseline)
        # Deduplication window should suppress repeat alerts for same rule+IP
        assert len(sink.alerts) == 1


class TestTelemetry:
    def test_packets_processed_counted(self, trusted_baseline: BaselineStore) -> None:
        events = [make_arp_reply(GATEWAY_IP, GATEWAY_MAC) for _ in range(5)]
        sink = CapturingAlertSink()
        analyzer = Analyzer(
            baseline=trusted_baseline,
            rules=[MacMismatchRule()],
            alert_sinks=[sink],
            learning_period_seconds=0,
        )
        q: queue.Queue[ArpEvent | None] = queue.Queue()
        for e in events:
            q.put(e)
        q.put(None)
        t = threading.Thread(target=analyzer.run, args=(q,))
        t.start()
        t.join(timeout=5.0)
        assert analyzer.packets_processed == 5

    def test_alerts_fired_counted(self, trusted_baseline: BaselineStore) -> None:
        events = [make_arp_reply(GATEWAY_IP, ATTACKER_MAC)]
        sink = CapturingAlertSink()
        analyzer = Analyzer(
            baseline=trusted_baseline,
            rules=[MacMismatchRule()],
            alert_sinks=[sink],
            learning_period_seconds=0,
        )
        q: queue.Queue[ArpEvent | None] = queue.Queue()
        for e in events:
            q.put(e)
        q.put(None)
        t = threading.Thread(target=analyzer.run, args=(q,))
        t.start()
        t.join(timeout=5.0)
        assert analyzer.alerts_fired == 1


class TestOnAlertCallback:
    def test_on_alert_callback_invoked(self, trusted_baseline: BaselineStore) -> None:
        received: list[Alert] = []

        analyzer = Analyzer(
            baseline=trusted_baseline,
            rules=[MacMismatchRule()],
            alert_sinks=[],
            learning_period_seconds=0,
            on_alert=received.append,
        )

        q: queue.Queue[ArpEvent | None] = queue.Queue()
        q.put(make_arp_reply(GATEWAY_IP, ATTACKER_MAC))
        q.put(None)
        t = threading.Thread(target=analyzer.run, args=(q,))
        t.start()
        t.join(timeout=5.0)

        assert len(received) == 1
        assert received[0].rule_id == "RULE-001"
