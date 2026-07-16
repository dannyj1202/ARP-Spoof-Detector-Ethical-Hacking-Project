"""
Shared pytest fixtures for arpspoofdetection tests.

Design philosophy
-----------------
All tests in this suite are network-free. The detection logic is exercised
using synthetic ArpEvent objects constructed directly from Python — no real
network interface, no scapy capture, no root required.

This is the correct way to test detection engines:
  - Deterministic: synthetic packets always produce the same events
  - Fast: no I/O, no timing dependencies
  - CI-friendly: runs in any environment without hardware or privileges
  - Exhaustive: we can craft edge-case packets that would be hard to reproduce
    on a real network (e.g., exact replay of a known attack sequence)

The attack simulation tests in tests/simulation/ also use synthetic packets
but exercise the full pipeline (queue → analyzer → alert).
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from arpspoofdetection.config import Config
from arpspoofdetection.domain import ArpEvent, ArpOpCode
from arpspoofdetection.engine.baseline import BaselineStore

# ---------------------------------------------------------------------------
# Well-known test addresses
# ---------------------------------------------------------------------------

GATEWAY_IP = "192.168.1.1"
GATEWAY_MAC = "aa:bb:cc:dd:ee:01"

HOST_A_IP = "192.168.1.100"
HOST_A_MAC = "aa:bb:cc:dd:ee:02"

HOST_B_IP = "192.168.1.101"
HOST_B_MAC = "aa:bb:cc:dd:ee:03"

ATTACKER_IP = "192.168.1.200"
ATTACKER_MAC = "de:ad:be:ef:00:01"

INTERFACE = "eth0"


# ---------------------------------------------------------------------------
# Event factories
# ---------------------------------------------------------------------------


def make_arp_reply(
    sender_ip: str,
    sender_mac: str,
    target_ip: str = "192.168.1.255",
    target_mac: str = "ff:ff:ff:ff:ff:ff",
    interface: str = INTERFACE,
    timestamp: datetime | None = None,
) -> ArpEvent:
    """Create a synthetic ARP IS_AT (reply) event."""
    return ArpEvent(
        timestamp=timestamp or datetime.now(),
        sender_ip=sender_ip,
        sender_mac=sender_mac,
        target_ip=target_ip,
        target_mac=target_mac,
        op_code=ArpOpCode.IS_AT,
        interface=interface,
    )


def make_arp_request(
    sender_ip: str,
    sender_mac: str,
    target_ip: str,
    interface: str = INTERFACE,
    timestamp: datetime | None = None,
) -> ArpEvent:
    """Create a synthetic ARP WHO_HAS (request) event."""
    return ArpEvent(
        timestamp=timestamp or datetime.now(),
        sender_ip=sender_ip,
        sender_mac=sender_mac,
        target_ip=target_ip,
        target_mac="00:00:00:00:00:00",
        op_code=ArpOpCode.WHO_HAS,
        interface=interface,
    )


def make_gratuitous_arp(
    sender_ip: str,
    sender_mac: str,
    interface: str = INTERFACE,
    timestamp: datetime | None = None,
) -> ArpEvent:
    """Create a gratuitous ARP event (sender_ip == target_ip)."""
    return make_arp_reply(
        sender_ip=sender_ip,
        sender_mac=sender_mac,
        target_ip=sender_ip,  # gratuitous: tpa == spa
        target_mac="ff:ff:ff:ff:ff:ff",
        interface=interface,
        timestamp=timestamp,
    )


# ---------------------------------------------------------------------------
# Baseline fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def empty_baseline() -> BaselineStore:
    """A fresh, empty baseline store."""
    return BaselineStore(ttl_seconds=3600, flap_window_seconds=10, flap_threshold=3)


@pytest.fixture
def trusted_baseline() -> BaselineStore:
    """
    A baseline pre-seeded with known-good gateway, host A, and host B entries,
    already frozen (trusted=True). This simulates a detector that has completed
    its learning period.
    """
    store = BaselineStore(ttl_seconds=3600, flap_window_seconds=10, flap_threshold=3)
    store.seed(
        {
            GATEWAY_IP: GATEWAY_MAC,
            HOST_A_IP: HOST_A_MAC,
            HOST_B_IP: HOST_B_MAC,
        }
    )
    return store


@pytest.fixture
def default_config() -> Config:
    """A default Config with no file loading."""
    return Config()
