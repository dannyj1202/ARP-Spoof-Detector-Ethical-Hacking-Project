"""
Attack simulation harness for arpspoofdetection.

This module provides a high-level API for composing and injecting synthetic
ARP attack sequences into the full detection pipeline. It is used by the
simulation test suite and can also be invoked standalone for manual verification.

Design
------
AttackSimulator wraps an Analyzer + BaselineStore + queue. Callers describe
attacks as sequences of ArpEvent objects (crafted via factory functions) and
call inject(). The simulator runs the analyzer synchronously and returns all
alerts produced.

This approach gives us:
  1. Full pipeline coverage: packet → queue → analyzer → rules → sinks → alert
  2. No network access: purely in-memory
  3. Deterministic: the same sequence always produces the same alerts
  4. Readable: each test reads like a scenario description, not a protocol spec

Example usage in tests:
    sim = AttackSimulator(gateway_ip=GATEWAY_IP, baseline_seed={GATEWAY_IP: GATEWAY_MAC})
    sim.freeze()
    alerts = sim.inject(arp_spoof_sequence(GATEWAY_IP, ATTACKER_MAC))
    assert any(a.rule_id == "RULE-002" for a in alerts)
"""

from __future__ import annotations

import queue
import threading
from datetime import datetime, timedelta
from typing import Sequence

from arpspoofdetection.alerts.base import AlertSink
from arpspoofdetection.domain import Alert, ArpEvent, ArpOpCode, Severity
from arpspoofdetection.engine.analyzer import Analyzer
from arpspoofdetection.engine.baseline import BaselineStore
from arpspoofdetection.engine.rules import build_default_rules


class AttackSimulator:
    """
    Inject synthetic ARP packet sequences into the full detection pipeline
    and collect the resulting alerts.
    """

    def __init__(
        self,
        gateway_ip: str | None = None,
        baseline_seed: dict[str, str] | None = None,
        learning_period: int = 0,
        min_severity: Severity = Severity.LOW,
    ) -> None:
        self.baseline = BaselineStore(
            ttl_seconds=3600,
            flap_window_seconds=5,
            flap_threshold=3,
        )
        if baseline_seed:
            self.baseline.seed(baseline_seed)

        self._gateway_ip = gateway_ip
        self._learning_period = learning_period
        self._min_severity = min_severity
        self._sink = _CollectingSink()

        self._rules = build_default_rules(
            gateway_ip=gateway_ip,
            flap_window=5,
            flap_threshold=3,
            flood_window=5,
            flood_threshold=5,
            ip_sprawl_threshold=4,
            reply_rate_window=1,
            reply_rate_threshold=10,
        )

    def freeze(self) -> None:
        """Mark all current baseline entries as trusted (end of learning period)."""
        self.baseline.freeze_baseline()

    def inject(self, events: Sequence[ArpEvent]) -> list[Alert]:
        """
        Inject a sequence of ArpEvent objects into the pipeline and return alerts.

        Clears the previous run's alerts before each call so the simulator
        can be reused across multiple inject() calls in the same test.
        """
        self._sink.alerts.clear()

        analyzer = Analyzer(
            baseline=self.baseline,
            rules=self._rules,
            alert_sinks=[self._sink],
            learning_period_seconds=self._learning_period,
            min_severity=self._min_severity,
        )

        q: queue.Queue[ArpEvent | None] = queue.Queue()
        for event in events:
            q.put(event)
        q.put(None)  # Sentinel

        t = threading.Thread(target=analyzer.run, args=(q,))
        t.start()
        t.join(timeout=10.0)
        if t.is_alive():
            raise RuntimeError("AttackSimulator: analyzer thread timed out")

        return list(self._sink.alerts)


class _CollectingSink:
    """Internal alert sink that collects all emitted alerts."""

    def __init__(self) -> None:
        self.alerts: list[Alert] = []

    def emit(self, alert: Alert) -> None:
        self.alerts.append(alert)

    def close(self) -> None:
        pass


# ---------------------------------------------------------------------------
# Attack sequence factories
# ---------------------------------------------------------------------------


def make_event(
    sender_ip: str,
    sender_mac: str,
    target_ip: str = "192.168.1.255",
    target_mac: str = "ff:ff:ff:ff:ff:ff",
    op: ArpOpCode = ArpOpCode.IS_AT,
    interface: str = "eth0",
    timestamp: datetime | None = None,
) -> ArpEvent:
    return ArpEvent(
        timestamp=timestamp or datetime.now(),
        sender_ip=sender_ip,
        sender_mac=sender_mac,
        target_ip=target_ip,
        target_mac=target_mac,
        op_code=op,
        interface=interface,
    )


def classic_arp_spoof_sequence(
    victim_ip: str,
    legitimate_mac: str,
    attacker_mac: str,
    n_spoof_packets: int = 5,
) -> list[ArpEvent]:
    """
    Simulate a classic ARP cache poisoning sequence.

    The attacker sends repeated IS_AT replies claiming to be the victim IP.
    This is the most common ARP spoofing pattern (used by arpspoof, ettercap, etc.)
    """
    packets: list[ArpEvent] = []
    t = datetime.now()
    for i in range(n_spoof_packets):
        packets.append(
            make_event(
                sender_ip=victim_ip,
                sender_mac=attacker_mac,
                timestamp=t + timedelta(milliseconds=i * 100),
            )
        )
    return packets


def gratuitous_arp_flood_sequence(
    victim_ip: str,
    attacker_mac: str,
    count: int = 10,
    interval_ms: float = 50,
) -> list[ArpEvent]:
    """
    Simulate a gratuitous ARP flood.

    The attacker sends rapid gratuitous ARP replies to continuously re-poison
    ARP caches before the natural TTL expiry can flush the entry.
    """
    t = datetime.now()
    return [
        make_event(
            sender_ip=victim_ip,
            sender_mac=attacker_mac,
            target_ip=victim_ip,  # Gratuitous: tpa == spa
            timestamp=t + timedelta(milliseconds=i * interval_ms),
        )
        for i in range(count)
    ]


def mac_flapping_sequence(
    victim_ip: str,
    legit_mac: str,
    attacker_mac: str,
    cycles: int = 3,
) -> list[ArpEvent]:
    """
    Simulate MAC flapping — victim IP alternating between legit and attacker MAC.

    This happens when both the legitimate host and the attacker are sending IS_AT
    replies: the ARP cache keeps getting rewritten back and forth.
    """
    packets: list[ArpEvent] = []
    t = datetime.now()
    for i in range(cycles):
        packets.append(make_event(victim_ip, legit_mac, timestamp=t + timedelta(milliseconds=i * 200)))
        packets.append(make_event(victim_ip, attacker_mac, timestamp=t + timedelta(milliseconds=i * 200 + 100)))
    return packets


def ip_sprawl_sequence(
    attacker_mac: str,
    base_ip: str = "192.168.1",
    n_ips: int = 6,
) -> list[ArpEvent]:
    """
    Simulate an IP sprawl attack — one MAC claiming many IPs.

    Used when an attacker broadcasts IS_AT replies for an entire subnet,
    attempting to intercept all traffic regardless of destination IP.
    """
    t = datetime.now()
    return [
        make_event(
            sender_ip=f"{base_ip}.{10 + i}",
            sender_mac=attacker_mac,
            timestamp=t + timedelta(milliseconds=i * 50),
        )
        for i in range(n_ips)
    ]


def arp_reply_flood_sequence(
    source_ip: str,
    source_mac: str,
    n_replies: int = 15,
    interval_ms: float = 20,
) -> list[ArpEvent]:
    """Simulate a high-volume ARP reply flood from one source."""
    t = datetime.now()
    return [
        make_event(
            sender_ip=source_ip,
            sender_mac=source_mac,
            timestamp=t + timedelta(milliseconds=i * interval_ms),
        )
        for i in range(n_replies)
    ]
