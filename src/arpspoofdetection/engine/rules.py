"""
Detection rules for arpspoofdetection.

Architecture
------------
Each rule is a class that implements the Rule protocol:

    def evaluate(self, event: ArpEvent, baseline: BaselineStore) -> Alert | None

A rule returns an Alert if it fires, or None if the event is benign.
The Analyzer calls every registered rule for every packet.

Design goals:
  - Each rule is self-contained and independently testable with synthetic packets
  - Rules never mutate baseline state (observe() is called by the Analyzer before rules)
  - Rules are pure functions of (event, baseline) — no hidden state, no I/O

MITRE ATT&CK mapping
---------------------
All rules map to T1557.002 (Adversary-in-the-Middle: ARP Cache Poisoning):
  https://attack.mitre.org/techniques/T1557/002/

Rules targeting discovery/scanning also map to T1046 (Network Service Discovery).
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from datetime import datetime
from typing import Deque, Protocol

from arpspoofdetection.domain import Alert, ArpEvent, ArpOpCode, Severity, normalise_mac
from arpspoofdetection.engine.baseline import BaselineStore

# Shared MITRE constant used by most rules
_MITRE_ARP_ID = "T1557.002"
_MITRE_ARP_NAME = "Adversary-in-the-Middle: ARP Cache Poisoning"
_MITRE_ARP_URL = "https://attack.mitre.org/techniques/T1557/002/"


# ---------------------------------------------------------------------------
# Protocol (interface contract)
# ---------------------------------------------------------------------------


class Rule(Protocol):
    """
    Structural protocol that all detection rules must satisfy.

    Using Protocol (structural subtyping) rather than ABC means rules don't
    need to inherit from anything — duck typing is sufficient, which makes
    unit testing with simple mock objects trivial.
    """

    rule_id: str
    rule_name: str

    def evaluate(
        self, event: ArpEvent, baseline: BaselineStore
    ) -> Alert | None:
        """Return an Alert if the event matches this rule, else None."""
        ...


# ---------------------------------------------------------------------------
# Rule 1: MAC Mismatch — the core check from the original script, hardened
# ---------------------------------------------------------------------------


class MacMismatchRule:
    """
    RULE-001: MAC Mismatch (ARP Cache Poisoning Core Check)

    Fires when an ARP IS_AT reply claims a MAC for an IP that contradicts
    the trusted baseline table.

    Why this works: In a poisoning attack, the attacker sends an IS_AT reply
    saying "192.168.1.1 is at <attacker_mac>". Any host receiving this will
    update their ARP cache, routing traffic to the attacker instead of the
    real gateway. This rule catches that discrepancy the moment it happens.

    Limitation: only fires once the learning period has ended and the baseline
    has been frozen. Events seen during learning are silently observed (not alerted).
    """

    rule_id = "RULE-001"
    rule_name = "MAC_MISMATCH"

    def evaluate(
        self, event: ArpEvent, baseline: BaselineStore
    ) -> Alert | None:
        # Only care about IS_AT (reply) packets
        if not event.is_reply:
            return None

        trusted_mac = baseline.get_trusted_mac(event.sender_ip)
        if trusted_mac is None:
            # IP not in trusted baseline — cannot determine mismatch
            return None

        claimed_mac = normalise_mac(event.sender_mac)
        if claimed_mac == trusted_mac:
            return None  # Consistent with baseline — benign

        return Alert(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            severity=Severity.HIGH,
            title=f"ARP Cache Poisoning Detected — {event.sender_ip}",
            description=(
                f"Host {event.sender_ip} is claiming MAC {event.sender_mac} "
                f"but the trusted baseline recorded {trusted_mac}. "
                f"This is the classic signature of an ARP cache poisoning attack "
                f"(MITM). All traffic destined for {event.sender_ip} may now be "
                f"intercepted by the host at {event.sender_mac}."
            ),
            remediation=(
                "1. Identify the device at MAC address "
                f"{event.sender_mac} on your network switch port table. "
                "2. If unauthorised, isolate that port immediately. "
                "3. Flush ARP caches on affected hosts: "
                "`arp -d <ip>` (Linux/macOS) or `arp -d <ip>` (Windows). "
                "4. Consider enabling Dynamic ARP Inspection (DAI) on managed switches."
            ),
            event=event,
            mitre_technique_id=_MITRE_ARP_ID,
            mitre_technique_name=_MITRE_ARP_NAME,
            mitre_url=_MITRE_ARP_URL,
        )


# ---------------------------------------------------------------------------
# Rule 2: Gateway Impersonation — highest severity
# ---------------------------------------------------------------------------


class GatewayImpersonationRule:
    """
    RULE-002: Gateway Impersonation

    Fires when an ARP reply claims the gateway's IP but uses a different MAC.

    This is the most dangerous ARP attack variant: redirecting all outbound
    traffic through the attacker's machine enables full MITM on every
    internet-bound connection. Severity is CRITICAL.

    The gateway IP is discovered at startup (auto-detect) or configured
    explicitly. If 'auto', we fall back to skipping this rule until the
    gateway is known.
    """

    rule_id = "RULE-002"
    rule_name = "GATEWAY_IMPERSONATION"

    def __init__(self, gateway_ip: str | None = None) -> None:
        self.gateway_ip = gateway_ip

    def evaluate(
        self, event: ArpEvent, baseline: BaselineStore
    ) -> Alert | None:
        if not event.is_reply or self.gateway_ip is None:
            return None

        if event.sender_ip != self.gateway_ip:
            return None

        trusted_mac = baseline.get_trusted_mac(self.gateway_ip)
        if trusted_mac is None:
            return None

        claimed_mac = normalise_mac(event.sender_mac)
        if claimed_mac == trusted_mac:
            return None

        return Alert(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            severity=Severity.CRITICAL,
            title=f"Gateway Impersonation — {event.sender_ip} IS your default route",
            description=(
                f"CRITICAL: Your default gateway ({self.gateway_ip}) is being "
                f"impersonated. Trusted MAC is {trusted_mac}, but an IS_AT reply "
                f"claims it is at {event.sender_mac}. "
                f"ALL outbound internet traffic on this host may now be routed "
                f"through the attacker's machine at {event.sender_mac}, enabling "
                f"full man-in-the-middle interception including HTTPS if SSL "
                f"stripping is used."
            ),
            remediation=(
                "IMMEDIATE ACTION REQUIRED. "
                "1. Stop all sensitive activity (banking, VPN credentials, etc.) immediately. "
                "2. Manually set a static ARP entry for your gateway: "
                f"`arp -s {self.gateway_ip} {trusted_mac}`. "
                "3. Identify and isolate the host at MAC {event.sender_mac}. "
                "4. Enable Dynamic ARP Inspection (DAI) on the switch. "
                "5. Consider using VPN to encrypt traffic at the IP layer."
            ),
            event=event,
            mitre_technique_id=_MITRE_ARP_ID,
            mitre_technique_name=_MITRE_ARP_NAME,
            mitre_url=_MITRE_ARP_URL,
        )


# ---------------------------------------------------------------------------
# Rule 3: Gratuitous ARP Flood
# ---------------------------------------------------------------------------


class GratuitousArpFloodRule:
    """
    RULE-003: Gratuitous ARP Flood

    Fires when a single IP sends N+ gratuitous ARPs within a sliding window.

    Gratuitous ARP (sender_ip == target_ip) is a legitimate protocol feature
    used at boot or after VRRP failover. However, legitimate use produces at
    most 1-3 gratuitous ARPs. An attacker continuously re-poisoning caches
    (because hosts eventually expire ARP entries) will produce a continuous
    flood. This rule catches the flood pattern regardless of whether the MAC
    matches the baseline.
    """

    rule_id = "RULE-003"
    rule_name = "GRATUITOUS_ARP_FLOOD"

    def __init__(
        self, window_seconds: int = 5, threshold: int = 10
    ) -> None:
        self._window = window_seconds
        self._threshold = threshold
        # ip → deque of timestamps of gratuitous ARP events
        self._garp_times: dict[str, Deque[float]] = defaultdict(deque)

    def evaluate(
        self, event: ArpEvent, baseline: BaselineStore
    ) -> Alert | None:
        if not event.is_gratuitous:
            return None

        ip = event.sender_ip
        now = event.timestamp.timestamp()
        cutoff = now - self._window

        dq = self._garp_times[ip]
        dq.append(now)
        # Prune events outside the window
        while dq and dq[0] < cutoff:
            dq.popleft()

        count = len(dq)
        if count < self._threshold:
            return None

        return Alert(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            severity=Severity.MEDIUM,
            title=f"Gratuitous ARP Flood from {ip}",
            description=(
                f"Host {ip} (MAC {event.sender_mac}) has sent {count} gratuitous "
                f"ARP replies in the last {self._window} seconds. "
                f"Legitimate hosts send gratuitous ARPs at boot or during failover "
                f"(typically 1–3 packets). This rate indicates persistent ARP cache "
                f"poisoning: the attacker is re-poisoning caches to overcome the "
                f"natural ARP TTL expiry."
            ),
            remediation=(
                "1. Identify the device at IP/MAC "
                f"{ip} / {event.sender_mac}. "
                "2. If the high rate persists and is not explained by a failover event, "
                "isolate the host. "
                "3. Configure rate-limiting on ARP traffic on managed switches "
                "(ARP storm control)."
            ),
            event=event,
            mitre_technique_id=_MITRE_ARP_ID,
            mitre_technique_name=_MITRE_ARP_NAME,
            mitre_url=_MITRE_ARP_URL,
        )


# ---------------------------------------------------------------------------
# Rule 4: MAC Flapping
# ---------------------------------------------------------------------------


class MacFlappingRule:
    """
    RULE-004: MAC Flapping

    Fires when the same IP is associated with multiple distinct MAC addresses
    within a short time window (detected via BaselineStore.is_flapping()).

    During an ARP poisoning attack, the victim's ARP table alternates between
    the legitimate MAC (from real replies) and the attacker's MAC (from spoofed
    replies). This manifests as rapid MAC changes for the same IP — i.e., flapping.
    """

    rule_id = "RULE-004"
    rule_name = "MAC_FLAPPING"

    def evaluate(
        self, event: ArpEvent, baseline: BaselineStore
    ) -> Alert | None:
        # observe() is called before evaluate() in Analyzer, so history is current
        if not baseline.is_flapping(event.sender_ip):
            return None

        return Alert(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            severity=Severity.HIGH,
            title=f"MAC Flapping Detected — {event.sender_ip}",
            description=(
                f"IP {event.sender_ip} has been claimed by multiple distinct MAC "
                f"addresses within a short time window. Current claim: "
                f"{event.sender_mac}. "
                f"MAC flapping on a single IP is a strong indicator of ARP cache "
                f"poisoning: legitimate hosts change their MAC only on NIC replacement "
                f"or VM live migration (rare). Rapid alternation indicates competing "
                f"IS_AT replies from a legitimate host and an attacker."
            ),
            remediation=(
                "1. Check your switch's MAC address table for the port(s) associated "
                f"with {event.sender_ip}. Multiple ports for one IP is a red flag. "
                "2. Enable port security or 802.1X authentication on your switch. "
                "3. Consider static ARP entries for critical hosts."
            ),
            event=event,
            mitre_technique_id=_MITRE_ARP_ID,
            mitre_technique_name=_MITRE_ARP_NAME,
            mitre_url=_MITRE_ARP_URL,
        )


# ---------------------------------------------------------------------------
# Rule 5: IP Sprawl (one MAC claiming many IPs)
# ---------------------------------------------------------------------------


class IpSprawlRule:
    """
    RULE-005: IP Sprawl

    Fires when a single MAC address claims ownership of more than N IP addresses.

    Normal hosts own 1–2 IPs (main address + optional alias or IPv6). An attacker
    broadcasting IS_AT replies for an entire subnet to intercept all traffic will
    claim many IPs with one MAC. This rule catches broad-sweep poisoning attacks.
    """

    rule_id = "RULE-005"
    rule_name = "IP_SPRAWL"

    def __init__(self, threshold: int = 5) -> None:
        self._threshold = threshold

    def evaluate(
        self, event: ArpEvent, baseline: BaselineStore
    ) -> Alert | None:
        count = baseline.get_ip_count_for_mac(event.sender_mac)
        if count < self._threshold:
            return None

        return Alert(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            severity=Severity.MEDIUM,
            title=f"IP Sprawl — MAC {event.sender_mac} claims {count} IPs",
            description=(
                f"MAC address {event.sender_mac} is currently claiming {count} "
                f"distinct IP addresses in the ARP baseline. "
                f"Threshold: {self._threshold}. "
                f"Normal hosts own 1–2 IPs. A high count indicates an attacker "
                f"broadcasting IS_AT replies across a broad IP range — a subnet-wide "
                f"poisoning attempt designed to intercept traffic for many hosts "
                f"simultaneously."
            ),
            remediation=(
                f"1. Identify the physical device at MAC {event.sender_mac} via your "
                f"switch's MAC address table. "
                "2. If this is not a legitimate multi-homed host or router, isolate it. "
                "3. Review the list of IPs it claims and notify owners of affected hosts."
            ),
            event=event,
            mitre_technique_id=_MITRE_ARP_ID,
            mitre_technique_name=_MITRE_ARP_NAME,
            mitre_url=_MITRE_ARP_URL,
        )


# ---------------------------------------------------------------------------
# Rule 6: ARP Reply Rate Anomaly
# ---------------------------------------------------------------------------


class ArpReplyRateRule:
    """
    RULE-006: ARP Reply Rate Anomaly

    Fires when a single MAC sends more than N ARP IS_AT replies per second.

    Legitimate hosts reply to ARP requests as they arrive — typically a handful
    per second even on busy networks. An attacker flooding the segment with
    unsolicited IS_AT replies to quickly poison many caches will generate a
    reply rate several orders of magnitude higher than normal.

    This rule uses a per-MAC sliding window counter. It runs independently of
    the baseline trust state so it catches attacks during the learning period too.
    """

    rule_id = "RULE-006"
    rule_name = "ARP_REPLY_RATE_ANOMALY"

    def __init__(
        self, window_seconds: int = 1, threshold: int = 50
    ) -> None:
        self._window = window_seconds
        self._threshold = threshold
        # mac → deque of timestamps of IS_AT events
        self._reply_times: dict[str, Deque[float]] = defaultdict(deque)

    def evaluate(
        self, event: ArpEvent, baseline: BaselineStore
    ) -> Alert | None:
        if not event.is_reply:
            return None

        mac = normalise_mac(event.sender_mac)
        now = event.timestamp.timestamp()
        cutoff = now - self._window

        dq = self._reply_times[mac]
        dq.append(now)
        while dq and dq[0] < cutoff:
            dq.popleft()

        count = len(dq)
        if count < self._threshold:
            return None

        return Alert(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            severity=Severity.LOW,
            title=f"High ARP Reply Rate — {mac} ({count}/s)",
            description=(
                f"MAC {mac} (IP {event.sender_ip}) sent {count} ARP IS_AT replies "
                f"in the last {self._window} second(s). "
                f"Expected: <{self._threshold}/s for a legitimate host. "
                f"An elevated reply rate often accompanies ARP flood-based poisoning "
                f"attacks or network scanning tools in ARP mode."
            ),
            remediation=(
                f"1. Investigate the host at MAC {mac}. "
                "2. Check for scanning tools (nmap -PR, arpspoof, ettercap) running. "
                "3. If not authorised, isolate and investigate."
            ),
            event=event,
            mitre_technique_id=_MITRE_ARP_ID,
            mitre_technique_name=_MITRE_ARP_NAME,
            mitre_url=_MITRE_ARP_URL,
        )


# ---------------------------------------------------------------------------
# Factory: build the default rule set from config
# ---------------------------------------------------------------------------


def build_default_rules(
    gateway_ip: str | None = None,
    flap_window: int = 10,
    flap_threshold: int = 3,
    flood_window: int = 5,
    flood_threshold: int = 10,
    ip_sprawl_threshold: int = 5,
    reply_rate_window: int = 1,
    reply_rate_threshold: int = 50,
) -> list[Rule]:
    """
    Construct and return the full default rule set.

    Called by the CLI / Analyzer setup code. All parameters map 1:1 to
    DetectionConfig fields so callers can pass config values directly.
    """
    return [
        MacMismatchRule(),
        GatewayImpersonationRule(gateway_ip=gateway_ip),
        GratuitousArpFloodRule(window_seconds=flood_window, threshold=flood_threshold),
        MacFlappingRule(),
        IpSprawlRule(threshold=ip_sprawl_threshold),
        ArpReplyRateRule(window_seconds=reply_rate_window, threshold=reply_rate_threshold),
    ]
