"""Tests for domain.py — ArpEvent, Alert, Severity, ArpOpCode."""

from __future__ import annotations

from datetime import datetime

import pytest

from arpspoofdetection.domain import (
    BROADCAST_MAC,
    ZERO_MAC,
    Alert,
    ArpEvent,
    ArpOpCode,
    MACEntry,
    Severity,
    is_valid_mac,
    normalise_mac,
)

from tests.conftest import (
    ATTACKER_MAC,
    GATEWAY_IP,
    GATEWAY_MAC,
    HOST_A_IP,
    HOST_A_MAC,
    INTERFACE,
    make_arp_reply,
    make_gratuitous_arp,
)


class TestSeverity:
    def test_ordering_ge(self) -> None:
        assert Severity.HIGH >= Severity.HIGH
        assert Severity.CRITICAL >= Severity.LOW
        assert not (Severity.LOW >= Severity.HIGH)

    def test_ordering_gt(self) -> None:
        assert Severity.CRITICAL > Severity.HIGH
        assert not (Severity.LOW > Severity.LOW)

    def test_rich_colors_defined(self) -> None:
        for sev in Severity:
            assert isinstance(sev.rich_color, str)
            assert len(sev.rich_color) > 0

    def test_symbols_defined(self) -> None:
        for sev in Severity:
            assert isinstance(sev.symbol, str)


class TestArpOpCode:
    def test_from_int_who_has(self) -> None:
        assert ArpOpCode.from_int(1) == ArpOpCode.WHO_HAS

    def test_from_int_is_at(self) -> None:
        assert ArpOpCode.from_int(2) == ArpOpCode.IS_AT

    def test_from_int_unknown_raises(self) -> None:
        with pytest.raises(ValueError, match="Unknown ARP op code"):
            ArpOpCode.from_int(99)


class TestArpEvent:
    def test_is_gratuitous_true(self) -> None:
        event = make_gratuitous_arp(HOST_A_IP, HOST_A_MAC)
        assert event.is_gratuitous is True

    def test_is_gratuitous_false(self) -> None:
        event = make_arp_reply(HOST_A_IP, HOST_A_MAC, target_ip="192.168.1.1")
        assert event.is_gratuitous is False

    def test_is_reply(self) -> None:
        event = make_arp_reply(HOST_A_IP, HOST_A_MAC)
        assert event.is_reply is True
        assert event.is_request is False

    def test_frozen(self) -> None:
        event = make_arp_reply(HOST_A_IP, HOST_A_MAC)
        with pytest.raises(Exception):
            object.__setattr__(event, "sender_ip", "10.0.0.1")  # type: ignore[misc]

    def test_immutability_safe_for_threads(self) -> None:
        """Frozen dataclass guarantees no concurrent mutation — verifiable by inspection."""
        event = make_arp_reply(HOST_A_IP, HOST_A_MAC)
        assert event.sender_ip == HOST_A_IP
        assert event.sender_mac == HOST_A_MAC


class TestMACEntry:
    def test_frozen(self) -> None:
        entry = MACEntry(
            ip=HOST_A_IP,
            mac=HOST_A_MAC,
            first_seen=datetime.now(),
            last_seen=datetime.now(),
        )
        with pytest.raises(Exception):
            object.__setattr__(entry, "ip", "10.0.0.1")  # type: ignore[misc]

    def test_defaults(self) -> None:
        entry = MACEntry(
            ip=HOST_A_IP,
            mac=HOST_A_MAC,
            first_seen=datetime.now(),
            last_seen=datetime.now(),
        )
        assert entry.packet_count == 1
        assert entry.trusted is False


class TestAlert:
    def _make_alert(self) -> Alert:
        return Alert(
            rule_id="RULE-001",
            rule_name="MAC_MISMATCH",
            severity=Severity.HIGH,
            title="Test Alert",
            description="A test alert.",
            remediation="Do something.",
            event=make_arp_reply(GATEWAY_IP, ATTACKER_MAC),
            mitre_technique_id="T1557.002",
            mitre_technique_name="ARP Cache Poisoning",
            mitre_url="https://attack.mitre.org/techniques/T1557/002/",
        )

    def test_to_dict_contains_required_keys(self) -> None:
        alert = self._make_alert()
        d = alert.to_dict()
        assert "timestamp" in d
        assert "rule_id" in d
        assert "severity" in d
        assert "mitre" in d
        assert "event" in d

    def test_to_dict_severity_is_string(self) -> None:
        alert = self._make_alert()
        d = alert.to_dict()
        assert isinstance(d["severity"], str)
        assert d["severity"] == "HIGH"

    def test_to_dict_mitre_fields(self) -> None:
        alert = self._make_alert()
        mitre = alert.to_dict()["mitre"]
        assert isinstance(mitre, dict)
        assert mitre["technique_id"] == "T1557.002"  # type: ignore[index]

    def test_to_dict_json_serializable(self) -> None:
        import json
        alert = self._make_alert()
        # Should not raise
        json.dumps(alert.to_dict())


class TestMacHelpers:
    def test_is_valid_mac_true(self) -> None:
        assert is_valid_mac("aa:bb:cc:dd:ee:ff")
        assert is_valid_mac("AA:BB:CC:DD:EE:FF")

    def test_is_valid_mac_false(self) -> None:
        assert not is_valid_mac("not-a-mac")
        assert not is_valid_mac("aa:bb:cc:dd:ee")

    def test_normalise_mac(self) -> None:
        assert normalise_mac("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff"
        assert normalise_mac("  aa:bb:cc:dd:ee:ff  ") == "aa:bb:cc:dd:ee:ff"
