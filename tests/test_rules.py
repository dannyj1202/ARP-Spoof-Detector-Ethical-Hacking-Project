"""Tests for engine/rules.py — each detection rule in isolation."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from arpspoofdetection.domain import Alert, Severity
from arpspoofdetection.engine.baseline import BaselineStore
from arpspoofdetection.engine.rules import (
    ArpReplyRateRule,
    GatewayImpersonationRule,
    GratuitousArpFloodRule,
    IpSprawlRule,
    MacFlappingRule,
    MacMismatchRule,
)

from tests.conftest import (
    ATTACKER_IP,
    ATTACKER_MAC,
    GATEWAY_IP,
    GATEWAY_MAC,
    HOST_A_IP,
    HOST_A_MAC,
    HOST_B_IP,
    HOST_B_MAC,
    make_arp_reply,
    make_arp_request,
    make_gratuitous_arp,
    trusted_baseline,
)


# ---------------------------------------------------------------------------
# RULE-001: MAC Mismatch
# ---------------------------------------------------------------------------


class TestMacMismatchRule:
    def setup_method(self) -> None:
        self.rule = MacMismatchRule()

    def test_fires_on_mismatch(self, trusted_baseline: BaselineStore) -> None:
        # Attacker sends IS_AT claiming gateway IP but with their own MAC
        event = make_arp_reply(GATEWAY_IP, ATTACKER_MAC)
        alert = self.rule.evaluate(event, trusted_baseline)
        assert alert is not None
        assert alert.rule_id == "RULE-001"
        assert alert.severity == Severity.HIGH

    def test_no_fire_on_matching_mac(self, trusted_baseline: BaselineStore) -> None:
        event = make_arp_reply(GATEWAY_IP, GATEWAY_MAC)
        alert = self.rule.evaluate(event, trusted_baseline)
        assert alert is None

    def test_no_fire_on_request(self, trusted_baseline: BaselineStore) -> None:
        event = make_arp_request(ATTACKER_IP, ATTACKER_MAC, target_ip=GATEWAY_IP)
        alert = self.rule.evaluate(event, trusted_baseline)
        assert alert is None

    def test_no_fire_for_unknown_ip(self, empty_baseline: BaselineStore) -> None:
        """IP not in trusted baseline → cannot determine mismatch."""
        event = make_arp_reply(HOST_A_IP, ATTACKER_MAC)
        alert = self.rule.evaluate(event, empty_baseline)
        assert alert is None

    def test_no_fire_for_untrusted_baseline(self, empty_baseline: BaselineStore) -> None:
        """Entry exists but is not trusted (still learning) → no alert."""
        empty_baseline.observe(make_arp_reply(GATEWAY_IP, GATEWAY_MAC))
        event = make_arp_reply(GATEWAY_IP, ATTACKER_MAC)
        alert = self.rule.evaluate(event, empty_baseline)
        assert alert is None

    def test_alert_description_mentions_both_macs(self, trusted_baseline: BaselineStore) -> None:
        event = make_arp_reply(GATEWAY_IP, ATTACKER_MAC)
        alert = self.rule.evaluate(event, trusted_baseline)
        assert alert is not None
        assert ATTACKER_MAC in alert.description
        assert GATEWAY_MAC in alert.description


# ---------------------------------------------------------------------------
# RULE-002: Gateway Impersonation
# ---------------------------------------------------------------------------


class TestGatewayImpersonationRule:
    def test_fires_critical_on_gateway_spoof(self, trusted_baseline: BaselineStore) -> None:
        rule = GatewayImpersonationRule(gateway_ip=GATEWAY_IP)
        event = make_arp_reply(GATEWAY_IP, ATTACKER_MAC)
        alert = rule.evaluate(event, trusted_baseline)
        assert alert is not None
        assert alert.severity == Severity.CRITICAL
        assert alert.rule_id == "RULE-002"

    def test_no_fire_without_gateway_config(self, trusted_baseline: BaselineStore) -> None:
        rule = GatewayImpersonationRule(gateway_ip=None)
        event = make_arp_reply(GATEWAY_IP, ATTACKER_MAC)
        assert rule.evaluate(event, trusted_baseline) is None

    def test_no_fire_for_non_gateway_ip(self, trusted_baseline: BaselineStore) -> None:
        rule = GatewayImpersonationRule(gateway_ip=GATEWAY_IP)
        event = make_arp_reply(HOST_A_IP, ATTACKER_MAC)
        # HOST_A_IP is not the gateway, so this rule should not fire
        assert rule.evaluate(event, trusted_baseline) is None

    def test_no_fire_on_correct_gateway_mac(self, trusted_baseline: BaselineStore) -> None:
        rule = GatewayImpersonationRule(gateway_ip=GATEWAY_IP)
        event = make_arp_reply(GATEWAY_IP, GATEWAY_MAC)
        assert rule.evaluate(event, trusted_baseline) is None


# ---------------------------------------------------------------------------
# RULE-003: Gratuitous ARP Flood
# ---------------------------------------------------------------------------


class TestGratuitousArpFloodRule:
    def test_fires_after_threshold(self, empty_baseline: BaselineStore) -> None:
        rule = GratuitousArpFloodRule(window_seconds=10, threshold=5)
        alerts = []
        for _ in range(6):
            event = make_gratuitous_arp(HOST_A_IP, HOST_A_MAC)
            a = rule.evaluate(event, empty_baseline)
            if a is not None:
                alerts.append(a)
        assert len(alerts) >= 1
        assert alerts[0].rule_id == "RULE-003"
        assert alerts[0].severity == Severity.MEDIUM

    def test_no_fire_below_threshold(self, empty_baseline: BaselineStore) -> None:
        rule = GratuitousArpFloodRule(window_seconds=10, threshold=10)
        for _ in range(5):
            alert = rule.evaluate(make_gratuitous_arp(HOST_A_IP, HOST_A_MAC), empty_baseline)
            assert alert is None

    def test_no_fire_on_non_gratuitous(self, empty_baseline: BaselineStore) -> None:
        rule = GratuitousArpFloodRule(window_seconds=10, threshold=2)
        event = make_arp_reply(HOST_A_IP, HOST_A_MAC, target_ip=HOST_B_IP)
        alert = rule.evaluate(event, empty_baseline)
        assert alert is None


# ---------------------------------------------------------------------------
# RULE-004: MAC Flapping
# ---------------------------------------------------------------------------


class TestMacFlappingRule:
    def test_fires_on_flapping(self, empty_baseline: BaselineStore) -> None:
        rule = MacFlappingRule()
        macs = [
            "aa:bb:cc:dd:ee:01",
            "aa:bb:cc:dd:ee:02",
            "aa:bb:cc:dd:ee:03",
        ]
        alert = None
        for mac in macs:
            event = make_arp_reply(HOST_A_IP, mac)
            empty_baseline.observe(event)
            alert = rule.evaluate(event, empty_baseline)
        assert alert is not None
        assert alert.rule_id == "RULE-004"
        assert alert.severity == Severity.HIGH

    def test_no_fire_on_stable_mac(self, empty_baseline: BaselineStore) -> None:
        rule = MacFlappingRule()
        for _ in range(10):
            event = make_arp_reply(HOST_A_IP, HOST_A_MAC)
            empty_baseline.observe(event)
            alert = rule.evaluate(event, empty_baseline)
            assert alert is None


# ---------------------------------------------------------------------------
# RULE-005: IP Sprawl
# ---------------------------------------------------------------------------


class TestIpSprawlRule:
    def test_fires_when_mac_claims_many_ips(self, empty_baseline: BaselineStore) -> None:
        rule = IpSprawlRule(threshold=5)
        alert = None
        for i in range(6):
            event = make_arp_reply(f"192.168.1.{10 + i}", ATTACKER_MAC)
            empty_baseline.observe(event)
            alert = rule.evaluate(event, empty_baseline)
        assert alert is not None
        assert alert.rule_id == "RULE-005"
        assert alert.severity == Severity.MEDIUM

    def test_no_fire_below_threshold(self, empty_baseline: BaselineStore) -> None:
        rule = IpSprawlRule(threshold=5)
        for i in range(3):
            event = make_arp_reply(f"192.168.1.{10 + i}", HOST_A_MAC)
            empty_baseline.observe(event)
            assert rule.evaluate(event, empty_baseline) is None


# ---------------------------------------------------------------------------
# RULE-006: ARP Reply Rate
# ---------------------------------------------------------------------------


class TestArpReplyRateRule:
    def test_fires_on_high_rate(self, empty_baseline: BaselineStore) -> None:
        rule = ArpReplyRateRule(window_seconds=1, threshold=5)
        alert = None
        # Rapid-fire from attacker MAC
        t = datetime.now()
        for i in range(6):
            event = make_arp_reply(
                ATTACKER_IP, ATTACKER_MAC, timestamp=t + timedelta(milliseconds=i * 10)
            )
            alert = rule.evaluate(event, empty_baseline)
        assert alert is not None
        assert alert.rule_id == "RULE-006"
        assert alert.severity == Severity.LOW

    def test_no_fire_on_requests(self, empty_baseline: BaselineStore) -> None:
        rule = ArpReplyRateRule(window_seconds=1, threshold=3)
        for _ in range(10):
            event = make_arp_request(HOST_A_IP, HOST_A_MAC, target_ip=GATEWAY_IP)
            alert = rule.evaluate(event, empty_baseline)
            assert alert is None

    def test_no_fire_below_threshold(self, empty_baseline: BaselineStore) -> None:
        rule = ArpReplyRateRule(window_seconds=1, threshold=10)
        for _ in range(5):
            event = make_arp_reply(HOST_A_IP, HOST_A_MAC)
            assert rule.evaluate(event, empty_baseline) is None
