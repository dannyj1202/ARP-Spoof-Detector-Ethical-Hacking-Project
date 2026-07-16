"""Tests for engine/baseline.py — BaselineStore."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from arpspoofdetection.engine.baseline import BaselineStore

from tests.conftest import (
    ATTACKER_IP,
    ATTACKER_MAC,
    GATEWAY_IP,
    GATEWAY_MAC,
    HOST_A_IP,
    HOST_A_MAC,
    HOST_B_IP,
    HOST_B_MAC,
    INTERFACE,
    make_arp_reply,
)


class TestObserve:
    def test_first_observation_creates_entry(self, empty_baseline: BaselineStore) -> None:
        event = make_arp_reply(HOST_A_IP, HOST_A_MAC)
        empty_baseline.observe(event)
        entry = empty_baseline.get(HOST_A_IP)
        assert entry is not None
        assert entry.ip == HOST_A_IP
        assert entry.mac == HOST_A_MAC
        assert entry.packet_count == 1
        assert entry.trusted is False

    def test_repeated_observation_increments_count(self, empty_baseline: BaselineStore) -> None:
        for _ in range(5):
            empty_baseline.observe(make_arp_reply(HOST_A_IP, HOST_A_MAC))
        entry = empty_baseline.get(HOST_A_IP)
        assert entry is not None
        assert entry.packet_count == 5

    def test_observation_updates_mac(self, empty_baseline: BaselineStore) -> None:
        empty_baseline.observe(make_arp_reply(HOST_A_IP, HOST_A_MAC))
        empty_baseline.observe(make_arp_reply(HOST_A_IP, ATTACKER_MAC))
        entry = empty_baseline.get(HOST_A_IP)
        assert entry is not None
        assert entry.mac == ATTACKER_MAC  # Latest claimed MAC

    def test_observation_preserves_first_seen(self, empty_baseline: BaselineStore) -> None:
        t0 = datetime(2024, 1, 1, 12, 0, 0)
        t1 = datetime(2024, 1, 1, 12, 0, 5)
        empty_baseline.observe(make_arp_reply(HOST_A_IP, HOST_A_MAC, timestamp=t0))
        empty_baseline.observe(make_arp_reply(HOST_A_IP, HOST_A_MAC, timestamp=t1))
        entry = empty_baseline.get(HOST_A_IP)
        assert entry is not None
        assert entry.first_seen == t0
        assert entry.last_seen == t1


class TestSeed:
    def test_seeded_entries_are_trusted(self, empty_baseline: BaselineStore) -> None:
        empty_baseline.seed({HOST_A_IP: HOST_A_MAC, GATEWAY_IP: GATEWAY_MAC})
        assert empty_baseline.get_trusted_mac(HOST_A_IP) == HOST_A_MAC
        assert empty_baseline.get_trusted_mac(GATEWAY_IP) == GATEWAY_MAC

    def test_seed_normalises_mac(self, empty_baseline: BaselineStore) -> None:
        empty_baseline.seed({HOST_A_IP: "AA:BB:CC:DD:EE:02"})
        entry = empty_baseline.get(HOST_A_IP)
        assert entry is not None
        assert entry.mac == "aa:bb:cc:dd:ee:02"

    def test_unseen_ip_returns_none(self, trusted_baseline: BaselineStore) -> None:
        assert trusted_baseline.get_trusted_mac("10.0.0.1") is None


class TestFreezeBaseline:
    def test_freeze_marks_all_entries_trusted(self, empty_baseline: BaselineStore) -> None:
        empty_baseline.observe(make_arp_reply(HOST_A_IP, HOST_A_MAC))
        empty_baseline.observe(make_arp_reply(HOST_B_IP, HOST_B_MAC))
        assert empty_baseline.get(HOST_A_IP) is not None
        assert empty_baseline.get(HOST_A_IP).trusted is False  # type: ignore[union-attr]

        empty_baseline.freeze_baseline()

        assert empty_baseline.get(HOST_A_IP).trusted is True  # type: ignore[union-attr]
        assert empty_baseline.get(HOST_B_IP).trusted is True  # type: ignore[union-attr]


class TestFlappingDetection:
    def test_no_flapping_same_mac(self, empty_baseline: BaselineStore) -> None:
        for _ in range(10):
            empty_baseline.observe(make_arp_reply(HOST_A_IP, HOST_A_MAC))
        assert not empty_baseline.is_flapping(HOST_A_IP)

    def test_flapping_detected_multiple_macs(self, empty_baseline: BaselineStore) -> None:
        macs = [
            "aa:bb:cc:dd:ee:01",
            "aa:bb:cc:dd:ee:02",
            "aa:bb:cc:dd:ee:03",
        ]
        for mac in macs:
            empty_baseline.observe(make_arp_reply(HOST_A_IP, mac))
        assert empty_baseline.is_flapping(HOST_A_IP)

    def test_no_flapping_unknown_ip(self, empty_baseline: BaselineStore) -> None:
        assert not empty_baseline.is_flapping("10.0.0.1")


class TestIpSprawl:
    def test_single_ip_per_mac(self, empty_baseline: BaselineStore) -> None:
        empty_baseline.observe(make_arp_reply(HOST_A_IP, HOST_A_MAC))
        assert empty_baseline.get_ip_count_for_mac(HOST_A_MAC) == 1

    def test_multiple_ips_same_mac(self, empty_baseline: BaselineStore) -> None:
        for i in range(6):
            empty_baseline.observe(
                make_arp_reply(f"192.168.1.{10 + i}", ATTACKER_MAC)
            )
        assert empty_baseline.get_ip_count_for_mac(ATTACKER_MAC) == 6


class TestPrune:
    def test_prune_removes_stale_untrusted_entries(self) -> None:
        store = BaselineStore(ttl_seconds=1)
        old_ts = datetime.now() - timedelta(seconds=10)
        store.observe(make_arp_reply(HOST_A_IP, HOST_A_MAC, timestamp=old_ts))
        assert len(store) == 1

        removed = store.prune()
        assert removed == 1
        assert len(store) == 0

    def test_prune_preserves_trusted_entries(self) -> None:
        store = BaselineStore(ttl_seconds=1)
        store.seed({HOST_A_IP: HOST_A_MAC})  # Trusted
        pruned = store.prune()
        assert pruned == 0
        assert len(store) == 1

    def test_prune_preserves_recent_entries(self, empty_baseline: BaselineStore) -> None:
        empty_baseline.observe(make_arp_reply(HOST_A_IP, HOST_A_MAC))
        pruned = empty_baseline.prune()
        assert pruned == 0
        assert len(empty_baseline) == 1


class TestSnapshot:
    def test_snapshot_is_copy(self, empty_baseline: BaselineStore) -> None:
        empty_baseline.observe(make_arp_reply(HOST_A_IP, HOST_A_MAC))
        snap = empty_baseline.snapshot()
        # Modifying the snapshot should not affect the store
        snap.clear()
        assert len(empty_baseline) == 1

    def test_snapshot_contains_all_entries(self, trusted_baseline: BaselineStore) -> None:
        snap = trusted_baseline.snapshot()
        assert GATEWAY_IP in snap
        assert HOST_A_IP in snap
        assert HOST_B_IP in snap


class TestContains:
    def test_contains_observed_ip(self, empty_baseline: BaselineStore) -> None:
        empty_baseline.observe(make_arp_reply(HOST_A_IP, HOST_A_MAC))
        assert HOST_A_IP in empty_baseline

    def test_not_contains_unknown_ip(self, empty_baseline: BaselineStore) -> None:
        assert "10.0.0.1" not in empty_baseline
