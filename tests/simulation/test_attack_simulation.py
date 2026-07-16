"""
Attack simulation tests — end-to-end detection pipeline with synthetic attacks.

Each test class simulates a real-world attack scenario and asserts that the
correct rule fires with the correct severity. These tests prove the detector
works correctly against known attack patterns — not just individual rules.

This is the 'attack simulation harness' standout feature: a pytest suite that
any security reviewer or recruiter can run to see the detector catching attacks.

Run with:
    pytest tests/simulation/ -v
"""

from __future__ import annotations

import pytest

from arpspoofdetection.domain import Severity

from tests.conftest import (
    ATTACKER_IP,
    ATTACKER_MAC,
    GATEWAY_IP,
    GATEWAY_MAC,
    HOST_A_IP,
    HOST_A_MAC,
    HOST_B_IP,
    HOST_B_MAC,
)
from tests.simulation.attack_harness import (
    AttackSimulator,
    arp_reply_flood_sequence,
    classic_arp_spoof_sequence,
    gratuitous_arp_flood_sequence,
    ip_sprawl_sequence,
    mac_flapping_sequence,
)


# ---------------------------------------------------------------------------
# Scenario 1: Classic ARP Cache Poisoning (MITM setup)
# ---------------------------------------------------------------------------


class TestClassicArpSpoof:
    """
    Scenario: Attacker sends repeated IS_AT replies claiming to be the gateway.
    Expected: RULE-001 (MAC_MISMATCH) fires with HIGH severity.
    MITRE: T1557.002 — Adversary-in-the-Middle: ARP Cache Poisoning
    """

    def test_mac_mismatch_detected(self) -> None:
        sim = AttackSimulator(
            baseline_seed={GATEWAY_IP: GATEWAY_MAC, HOST_A_IP: HOST_A_MAC}
        )
        sim.freeze()

        events = classic_arp_spoof_sequence(
            victim_ip=GATEWAY_IP,
            legitimate_mac=GATEWAY_MAC,
            attacker_mac=ATTACKER_MAC,
            n_spoof_packets=3,
        )
        alerts = sim.inject(events)

        rule_ids = {a.rule_id for a in alerts}
        assert "RULE-001" in rule_ids, (
            "MAC_MISMATCH rule should fire when an IS_AT reply contradicts the trusted baseline"
        )

    def test_alert_severity_is_high(self) -> None:
        sim = AttackSimulator(baseline_seed={GATEWAY_IP: GATEWAY_MAC})
        sim.freeze()
        events = classic_arp_spoof_sequence(GATEWAY_IP, GATEWAY_MAC, ATTACKER_MAC)
        alerts = sim.inject(events)
        mismatch_alerts = [a for a in alerts if a.rule_id == "RULE-001"]
        assert all(a.severity == Severity.HIGH for a in mismatch_alerts)

    def test_no_alert_on_clean_gateway_traffic(self) -> None:
        """Legitimate traffic from the real gateway MAC should not alert."""
        sim = AttackSimulator(baseline_seed={GATEWAY_IP: GATEWAY_MAC})
        sim.freeze()
        events = classic_arp_spoof_sequence(
            GATEWAY_IP, GATEWAY_MAC, GATEWAY_MAC  # attacker_mac == legit_mac
        )
        alerts = sim.inject(events)
        assert len(alerts) == 0


# ---------------------------------------------------------------------------
# Scenario 2: Gateway Impersonation (highest-severity attack)
# ---------------------------------------------------------------------------


class TestGatewayImpersonation:
    """
    Scenario: Attacker specifically targets the default gateway IP.
    Expected: RULE-002 (GATEWAY_IMPERSONATION) fires with CRITICAL severity.
    This is the highest-severity attack because ALL outbound traffic is redirected.
    """

    def test_gateway_impersonation_fires_critical(self) -> None:
        sim = AttackSimulator(
            gateway_ip=GATEWAY_IP,
            baseline_seed={GATEWAY_IP: GATEWAY_MAC},
        )
        sim.freeze()

        events = classic_arp_spoof_sequence(
            victim_ip=GATEWAY_IP,
            legitimate_mac=GATEWAY_MAC,
            attacker_mac=ATTACKER_MAC,
        )
        alerts = sim.inject(events)

        critical_alerts = [
            a for a in alerts if a.severity == Severity.CRITICAL
        ]
        assert len(critical_alerts) > 0, (
            "Gateway impersonation must trigger CRITICAL severity alert"
        )
        assert any(a.rule_id == "RULE-002" for a in critical_alerts)

    def test_non_gateway_ip_spoof_is_not_critical(self) -> None:
        """Spoofing a non-gateway IP should not trigger RULE-002."""
        sim = AttackSimulator(
            gateway_ip=GATEWAY_IP,
            baseline_seed={GATEWAY_IP: GATEWAY_MAC, HOST_A_IP: HOST_A_MAC},
        )
        sim.freeze()

        # Spoof a regular host, not the gateway
        events = classic_arp_spoof_sequence(HOST_A_IP, HOST_A_MAC, ATTACKER_MAC)
        alerts = sim.inject(events)

        rule_002_alerts = [a for a in alerts if a.rule_id == "RULE-002"]
        assert len(rule_002_alerts) == 0


# ---------------------------------------------------------------------------
# Scenario 3: Gratuitous ARP Flood (persistent poisoning)
# ---------------------------------------------------------------------------


class TestGratuitousArpFlood:
    """
    Scenario: Attacker continuously re-poisons caches via gratuitous ARP.
    Normal hosts send 1-3 gratuitous ARPs; this scenario sends 10 in 5 seconds.
    Expected: RULE-003 (GRATUITOUS_ARP_FLOOD) fires with MEDIUM severity.
    """

    def test_garp_flood_detected(self) -> None:
        sim = AttackSimulator()

        events = gratuitous_arp_flood_sequence(
            victim_ip=GATEWAY_IP,
            attacker_mac=ATTACKER_MAC,
            count=8,
            interval_ms=100,
        )
        alerts = sim.inject(events)

        rule_ids = {a.rule_id for a in alerts}
        assert "RULE-003" in rule_ids, (
            "Gratuitous ARP flood should trigger RULE-003"
        )

    def test_garp_flood_severity_is_medium(self) -> None:
        sim = AttackSimulator()
        events = gratuitous_arp_flood_sequence(GATEWAY_IP, ATTACKER_MAC, count=8)
        alerts = sim.inject(events)
        flood_alerts = [a for a in alerts if a.rule_id == "RULE-003"]
        assert all(a.severity == Severity.MEDIUM for a in flood_alerts)


# ---------------------------------------------------------------------------
# Scenario 4: MAC Flapping (bidirectional contest)
# ---------------------------------------------------------------------------


class TestMacFlapping:
    """
    Scenario: Victim IP alternates between legitimate and attacker MAC.
    This happens when the real host and attacker are both sending IS_AT replies.
    Expected: RULE-004 (MAC_FLAPPING) fires with HIGH severity.
    """

    def test_mac_flapping_detected(self) -> None:
        sim = AttackSimulator(baseline_seed={HOST_A_IP: HOST_A_MAC})
        sim.freeze()

        events = mac_flapping_sequence(
            victim_ip=HOST_A_IP,
            legit_mac=HOST_A_MAC,
            attacker_mac=ATTACKER_MAC,
            cycles=3,
        )
        alerts = sim.inject(events)

        rule_ids = {a.rule_id for a in alerts}
        assert "RULE-004" in rule_ids, "MAC flapping should be detected"

    def test_stable_mac_does_not_trigger_flapping(self) -> None:
        sim = AttackSimulator()
        # Same MAC repeated many times
        from tests.simulation.attack_harness import make_event
        events = [make_event(HOST_A_IP, HOST_A_MAC) for _ in range(20)]
        alerts = sim.inject(events)
        rule_004_alerts = [a for a in alerts if a.rule_id == "RULE-004"]
        assert len(rule_004_alerts) == 0


# ---------------------------------------------------------------------------
# Scenario 5: Subnet-Wide IP Sprawl
# ---------------------------------------------------------------------------


class TestIpSprawl:
    """
    Scenario: Attacker claims ownership of many IPs (subnet-wide poisoning).
    One MAC → many IPs is a signature of tools like arpspoof in promiscuous mode.
    Expected: RULE-005 (IP_SPRAWL) fires with MEDIUM severity.
    """

    def test_ip_sprawl_detected(self) -> None:
        sim = AttackSimulator()

        events = ip_sprawl_sequence(
            attacker_mac=ATTACKER_MAC,
            base_ip="192.168.1",
            n_ips=5,
        )
        alerts = sim.inject(events)

        rule_ids = {a.rule_id for a in alerts}
        assert "RULE-005" in rule_ids, "IP sprawl attack should be detected"

    def test_low_ip_count_does_not_trigger(self) -> None:
        sim = AttackSimulator()
        events = ip_sprawl_sequence(ATTACKER_MAC, n_ips=2)
        alerts = sim.inject(events)
        rule_005_alerts = [a for a in alerts if a.rule_id == "RULE-005"]
        assert len(rule_005_alerts) == 0


# ---------------------------------------------------------------------------
# Scenario 6: ARP Reply Flood
# ---------------------------------------------------------------------------


class TestArpReplyFlood:
    """
    Scenario: High volume of ARP replies from a single source.
    Expected: RULE-006 (ARP_REPLY_RATE_ANOMALY) fires with LOW severity.
    """

    def test_reply_flood_detected(self) -> None:
        sim = AttackSimulator()

        events = arp_reply_flood_sequence(
            source_ip=ATTACKER_IP,
            source_mac=ATTACKER_MAC,
            n_replies=12,
            interval_ms=10,  # Very rapid — 100 replies/sec
        )
        alerts = sim.inject(events)

        rule_ids = {a.rule_id for a in alerts}
        assert "RULE-006" in rule_ids, "High ARP reply rate should trigger RULE-006"

    def test_normal_rate_does_not_trigger(self) -> None:
        sim = AttackSimulator()
        events = arp_reply_flood_sequence(HOST_A_IP, HOST_A_MAC, n_replies=3)
        alerts = sim.inject(events)
        rule_006_alerts = [a for a in alerts if a.rule_id == "RULE-006"]
        assert len(rule_006_alerts) == 0


# ---------------------------------------------------------------------------
# Scenario 7: Combined attack (multiple rules fire simultaneously)
# ---------------------------------------------------------------------------


class TestCombinedAttack:
    """
    Scenario: Full attack sequence using multiple techniques simultaneously.
    A sophisticated attacker running arpspoof + flood would trigger multiple rules.
    """

    def test_multiple_rules_fire_on_full_attack(self) -> None:
        sim = AttackSimulator(
            gateway_ip=GATEWAY_IP,
            baseline_seed={GATEWAY_IP: GATEWAY_MAC, HOST_A_IP: HOST_A_MAC},
        )
        sim.freeze()

        # Combine: gateway impersonation + MAC flapping + gARP flood
        from tests.simulation.attack_harness import make_event
        from datetime import timedelta
        from datetime import datetime

        t = datetime.now()
        events = (
            classic_arp_spoof_sequence(GATEWAY_IP, GATEWAY_MAC, ATTACKER_MAC, n_spoof_packets=2)
            + gratuitous_arp_flood_sequence(GATEWAY_IP, ATTACKER_MAC, count=6, interval_ms=100)
            + mac_flapping_sequence(HOST_A_IP, HOST_A_MAC, ATTACKER_MAC, cycles=2)
        )

        alerts = sim.inject(events)
        rule_ids = {a.rule_id for a in alerts}

        # At minimum, RULE-001 (mismatch) and RULE-003 (gARP flood) should fire
        assert "RULE-001" in rule_ids or "RULE-002" in rule_ids
        assert len(alerts) >= 2, (
            f"A combined attack should trigger multiple rules. Got: {rule_ids}"
        )
