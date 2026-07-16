"""
IP↔MAC baseline / state store.

The baseline serves two purposes:
  1. Learning mode  — build a trusted map of IP→MAC during a quiet initial window
  2. Detection mode — flag any IP→MAC mapping that deviates from the trusted table

Thread safety
-------------
All public methods acquire a reentrant lock (RLock) because the store is shared
between the capture/analyzer thread and the TUI thread (which reads snapshots for
display). RLock (vs Lock) lets the same thread acquire the lock multiple times
without deadlocking — relevant if a method calls another locked method internally.

The 'already-under-attack-at-startup' problem
----------------------------------------------
If the network is being spoofed when the detector starts, the poisoned MAC may
be learned as the trusted entry. We mitigate this in three ways:

  a) The learning period is configurable. Defenders on a known-good network can
     use a very short window; defenders on an unknown network can use a longer
     one and cross-reference DHCP lease files.

  b) seed() lets callers pre-populate the table from an external trusted source
     (DHCP server lease file, network documentation). Pre-seeded entries are
     immediately trusted and override anything learned from the wire.

  c) The --verify-gateway flag (CLI) sends a single ARP probe to the gateway at
     startup before the learning window opens. This detects a gateway being
     spoofed before any entries are committed to the baseline.

See ARCHITECTURE.md ADR-001 for the full tradeoff analysis.
"""

from __future__ import annotations

import threading
from collections import defaultdict, deque
from datetime import datetime
from typing import Deque

from arpspoofdetection.domain import ArpEvent, MACEntry, normalise_mac


class BaselineStore:
    """
    Thread-safe store tracking IP↔MAC associations with TTL-based pruning.

    Internal layout
    ---------------
    _table   : dict[ip_str, MACEntry]          — the current baseline
    _history : dict[ip_str, deque[(ts, mac)]]  — sliding-window history per IP
                                                  used for flapping detection
    """

    def __init__(
        self,
        ttl_seconds: int = 3600,
        flap_window_seconds: int = 10,
        flap_threshold: int = 3,
    ) -> None:
        self._lock = threading.RLock()
        self._table: dict[str, MACEntry] = {}
        self._ttl_seconds = ttl_seconds

        # MAC flapping detection: per-IP sliding-window of (timestamp, mac)
        self._history: dict[str, Deque[tuple[datetime, str]]] = defaultdict(
            lambda: deque(maxlen=200)
        )
        self._flap_window = flap_window_seconds
        self._flap_threshold = flap_threshold

    # -----------------------------------------------------------------------
    # Write operations
    # -----------------------------------------------------------------------

    def observe(self, event: ArpEvent) -> None:
        """
        Record one ARP event into the baseline.

        If this IP was not seen before, a new entry is created (untrusted).
        If seen before, the entry is updated to reflect the latest MAC and
        bump the packet count. The 'trusted' flag is preserved — it is only
        set by freeze_baseline() or seed(), never here.
        """
        ip = event.sender_ip
        mac = normalise_mac(event.sender_mac)
        now = event.timestamp

        with self._lock:
            existing = self._table.get(ip)
            if existing is None:
                self._table[ip] = MACEntry(
                    ip=ip,
                    mac=mac,
                    first_seen=now,
                    last_seen=now,
                    packet_count=1,
                    trusted=False,
                )
            else:
                # Rebuild (frozen dataclass) — keeps first_seen, bumps count
                self._table[ip] = MACEntry(
                    ip=existing.ip,
                    mac=mac,
                    first_seen=existing.first_seen,
                    last_seen=now,
                    packet_count=existing.packet_count + 1,
                    trusted=existing.trusted,
                )

            self._history[ip].append((now, mac))

    def seed(self, entries: dict[str, str]) -> None:
        """
        Pre-populate the baseline with a manually curated IP→MAC map.

        Pre-seeded entries are immediately trusted. This is the recommended
        way to defeat the startup-under-attack problem: feed the detector a
        DHCP lease file or a network documentation table before it starts
        reading live traffic.
        """
        now = datetime.now()
        with self._lock:
            for ip, mac in entries.items():
                self._table[ip] = MACEntry(
                    ip=ip,
                    mac=normalise_mac(mac),
                    first_seen=now,
                    last_seen=now,
                    packet_count=0,
                    trusted=True,
                )

    def freeze_baseline(self) -> None:
        """
        Mark every current entry as trusted.

        Called once at the end of the learning period. After this point the
        store enters 'detection mode': any IP→MAC mapping that contradicts
        the frozen baseline triggers an alert.
        """
        with self._lock:
            updated: dict[str, MACEntry] = {}
            for ip, entry in self._table.items():
                updated[ip] = MACEntry(
                    ip=entry.ip,
                    mac=entry.mac,
                    first_seen=entry.first_seen,
                    last_seen=entry.last_seen,
                    packet_count=entry.packet_count,
                    trusted=True,
                )
            self._table = updated

    def mark_trusted(self, ip: str) -> None:
        """Mark a single IP's entry as trusted."""
        with self._lock:
            entry = self._table.get(ip)
            if entry is not None:
                self._table[ip] = MACEntry(
                    ip=entry.ip,
                    mac=entry.mac,
                    first_seen=entry.first_seen,
                    last_seen=entry.last_seen,
                    packet_count=entry.packet_count,
                    trusted=True,
                )

    # -----------------------------------------------------------------------
    # Read operations
    # -----------------------------------------------------------------------

    def get(self, ip: str) -> MACEntry | None:
        """Look up the current baseline entry for an IP."""
        with self._lock:
            return self._table.get(ip)

    def get_trusted_mac(self, ip: str) -> str | None:
        """Return the trusted MAC for an IP, or None if not in trusted baseline."""
        with self._lock:
            entry = self._table.get(ip)
            if entry is not None and entry.trusted:
                return entry.mac
            return None

    def snapshot(self) -> dict[str, MACEntry]:
        """
        Return a shallow copy of the current table for read-only use (TUI).

        The copy avoids holding the lock while the TUI iterates, preventing
        a slow render from starving the analyzer thread.
        """
        with self._lock:
            return dict(self._table)

    # -----------------------------------------------------------------------
    # Heuristic queries (called by rule classes)
    # -----------------------------------------------------------------------

    def is_flapping(self, ip: str) -> bool:
        """
        Return True if a single IP has been associated with >= flap_threshold
        distinct MAC addresses within the flap_window_seconds sliding window.

        MAC flapping is a strong indicator of ARP spoofing: legitimate hosts
        change their MAC only on NIC replacement or VM migration (rare events),
        whereas an attacker cycling through spoofed replies will flip between
        their own MAC and the legitimate MAC rapidly.
        """
        with self._lock:
            history = self._history.get(ip)
            if not history:
                return False

            cutoff = datetime.now().timestamp() - self._flap_window
            recent_macs = {
                mac for ts, mac in history if ts.timestamp() >= cutoff
            }
            return len(recent_macs) >= self._flap_threshold

    def get_ip_count_for_mac(self, mac: str) -> int:
        """
        Count how many distinct IPs are claimed by a single MAC address.

        A MAC claiming many IPs is a red flag: legitimate hosts own one (or at
        most a handful) of IPs. An attacker broadcasting IS_AT replies for many
        IPs — attempting to intercept traffic for an entire subnet — will have
        a high count here.
        """
        norm_mac = normalise_mac(mac)
        with self._lock:
            return sum(
                1 for entry in self._table.values() if entry.mac == norm_mac
            )

    # -----------------------------------------------------------------------
    # Maintenance
    # -----------------------------------------------------------------------

    def prune(self) -> int:
        """
        Remove entries that have not been observed within the TTL window.

        Should be called periodically (e.g., every 5 minutes via a timer thread)
        to prevent unbounded memory growth on networks with many ephemeral IPs
        (DHCP churn, scanning activity, etc.).

        Returns the number of entries removed.
        """
        cutoff = datetime.now().timestamp() - self._ttl_seconds
        with self._lock:
            stale = [
                ip
                for ip, entry in self._table.items()
                if entry.last_seen.timestamp() < cutoff and not entry.trusted
            ]
            for ip in stale:
                del self._table[ip]
                self._history.pop(ip, None)
            return len(stale)

    def __len__(self) -> int:
        with self._lock:
            return len(self._table)

    def __contains__(self, ip: str) -> bool:
        with self._lock:
            return ip in self._table
