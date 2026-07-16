"""
Core domain objects for arpspoofdetection.

These are the vocabulary of the entire system: immutable value objects and
enums that every other module depends on. Nothing here imports from any other
project module — it is the dependency root of the architecture.

Design rationale
----------------
- frozen=True dataclasses guarantee immutability. ArpEvent and MACEntry cross
  thread boundaries (capture thread → queue → analyzer thread), so mutability
  would be a data-race waiting to happen.
- Enums over string literals give IDE completion, exhaustive match checking,
  and prevent silent typos like "HIHG" making it into production logs.
- to_dict() on Alert produces a JSON-safe dict so structured log sinks never
  need to know the internal representation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BROADCAST_MAC: str = "ff:ff:ff:ff:ff:ff"
ZERO_MAC: str = "00:00:00:00:00:00"
_MAC_RE: re.Pattern[str] = re.compile(
    r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$"
)


def is_valid_mac(mac: str) -> bool:
    """Return True if mac looks like a well-formed Ethernet address."""
    return bool(_MAC_RE.match(mac))


def normalise_mac(mac: str) -> str:
    """Lowercase and strip a MAC address for consistent comparison."""
    return mac.lower().strip()


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class Severity(Enum):
    """
    Alert severity, loosely mapped to CVSS risk tiers.

    The ordering is intentional — higher ordinal = more severe. This lets
    callers filter with `alert.severity.value >= Severity.HIGH.value` using
    a min_severity config option.
    """

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    _ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}  # type: ignore[assignment]

    def __ge__(self, other: "Severity") -> bool:  # type: ignore[override]
        order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        return order[self.value] >= order[other.value]

    def __gt__(self, other: "Severity") -> bool:  # type: ignore[override]
        order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        return order[self.value] > order[other.value]

    @property
    def rich_color(self) -> str:
        """Rich markup color for terminal output."""
        return {
            Severity.LOW: "cyan",
            Severity.MEDIUM: "yellow",
            Severity.HIGH: "red",
            Severity.CRITICAL: "bold bright_red",
        }[self]

    @property
    def symbol(self) -> str:
        """Short symbol used in compact display."""
        return {
            Severity.LOW: "ℹ",
            Severity.MEDIUM: "⚠",
            Severity.HIGH: "✖",
            Severity.CRITICAL: "☠",
        }[self]


class ArpOpCode(Enum):
    """
    ARP operation codes as defined in RFC 826.

    WHO_HAS (1) = ARP Request:  "Who has <target_ip>? Tell <sender_ip>"
    IS_AT   (2) = ARP Reply:    "<target_ip> is at <sender_mac>"

    Spoofing predominantly abuses IS_AT replies — an attacker sends unsolicited
    IS_AT replies claiming that their MAC is the address for the victim's IP,
    poisoning caches across the segment.
    """

    WHO_HAS = 1
    IS_AT = 2

    @classmethod
    def from_int(cls, value: int) -> "ArpOpCode":
        try:
            return cls(value)
        except ValueError:
            raise ValueError(f"Unknown ARP op code: {value}") from None


# ---------------------------------------------------------------------------
# Value objects
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ArpEvent:
    """
    Immutable snapshot of a single ARP packet observed on the wire.

    Produced by the capture layer and consumed by the detection engine.
    frozen=True is critical: events cross thread boundaries via queue.Queue,
    and any in-place mutation would be an unsynchronised write.

    Field names mirror the ARP header fields from RFC 826 / scapy naming:
      sha = sender hardware address (MAC)
      spa = sender protocol address (IP)
      tha = target hardware address (MAC)
      tpa = target protocol address (IP)
    """

    timestamp: datetime
    sender_ip: str    # ARP spa
    sender_mac: str   # ARP sha (normalised to lowercase)
    target_ip: str    # ARP tpa
    target_mac: str   # ARP tha
    op_code: ArpOpCode
    interface: str

    @property
    def is_gratuitous(self) -> bool:
        """
        A gratuitous ARP is one where sender_ip == target_ip.

        Legitimate uses: IP conflict detection at boot, NIC failover, cache
        refresh after VRRP/HSRP failover.

        Malicious use: An attacker broadcasts gratuitous IS_AT replies to
        rewrite every host's ARP cache without waiting for a WHO_HAS query.
        This is the most common ARP poisoning vector because it requires no
        prior interaction with the target.
        """
        return self.sender_ip == self.target_ip

    @property
    def is_reply(self) -> bool:
        return self.op_code == ArpOpCode.IS_AT

    @property
    def is_request(self) -> bool:
        return self.op_code == ArpOpCode.WHO_HAS


@dataclass(frozen=True)
class MACEntry:
    """
    A single IP↔MAC association stored in the trusted baseline table.

    'trusted' is set True after the learning period ends (or on manual seed).
    An entry with trusted=False was learned after the learning window closed
    and should be treated as potentially adversarial until verified.
    """

    ip: str
    mac: str
    first_seen: datetime
    last_seen: datetime
    packet_count: int = 1
    trusted: bool = False


@dataclass
class Alert:
    """
    A detection finding raised by a rule against an ArpEvent.

    Each Alert is self-contained: an analyst should be able to understand
    the finding, its severity, the underlying network event, and the
    recommended remediation without consulting any other resource.

    MITRE ATT&CK fields are included so SOC tooling can automatically
    correlate findings with the adversary technique taxonomy.
    """

    # --- Detection metadata ---
    rule_id: str             # e.g. "RULE-001"
    rule_name: str           # e.g. "MAC_MISMATCH"
    severity: Severity

    # --- Human-readable context ---
    title: str
    description: str
    remediation: str

    # --- The raw event that triggered this alert ---
    event: ArpEvent

    # --- MITRE ATT&CK mapping ---
    mitre_technique_id: str    # e.g. "T1557.002"
    mitre_technique_name: str  # e.g. "ARP Cache Poisoning"
    mitre_url: str             # e.g. "https://attack.mitre.org/techniques/T1557/002/"

    # --- When ---
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> dict[str, object]:
        """
        Serialise to a JSON-safe dict for structured log sinks.

        All datetime objects are converted to ISO-8601 strings.
        All Enum values are converted to their string representation.
        """
        return {
            "timestamp": self.timestamp.isoformat(),
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "remediation": self.remediation,
            "mitre": {
                "technique_id": self.mitre_technique_id,
                "technique_name": self.mitre_technique_name,
                "url": self.mitre_url,
            },
            "event": {
                "timestamp": self.event.timestamp.isoformat(),
                "op_code": self.event.op_code.name,
                "sender_ip": self.event.sender_ip,
                "sender_mac": self.event.sender_mac,
                "target_ip": self.event.target_ip,
                "target_mac": self.event.target_mac,
                "interface": self.event.interface,
                "is_gratuitous": self.event.is_gratuitous,
            },
        }
