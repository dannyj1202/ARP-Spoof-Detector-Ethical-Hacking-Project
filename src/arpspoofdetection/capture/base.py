"""
Abstract capture source interface.

All capture implementations (live sniffer, pcap reader) expose the same
interface so the Analyzer and CLI are agnostic to the source. New sources
(e.g., a remote packet broker, a DPDK ring) can be added without touching
any other module.

Why Protocol instead of ABC?
  Using typing.Protocol (structural subtyping / duck typing) rather than an
  explicit ABC means test doubles and mocks don't need to inherit from anything.
  Any object with the right method signatures satisfies CaptureSource.
"""

from __future__ import annotations

import queue
from typing import Protocol, runtime_checkable

from arpspoofdetection.domain import ArpEvent


@runtime_checkable
class CaptureSource(Protocol):
    """
    Protocol that every capture backend must satisfy.

    start() — begin producing ArpEvent objects into the provided queue.
               Returns immediately (capture runs in a background thread).
    stop()  — signal the capture thread to halt and block until it joins.
    """

    def start(self, event_queue: "queue.Queue[ArpEvent | None]") -> None:
        """Start capture, pushing ArpEvent objects onto event_queue."""
        ...

    def stop(self) -> None:
        """Stop capture and put None sentinel on the queue to unblock consumers."""
        ...

    @property
    def interface(self) -> str:
        """Human-readable identifier of the capture source."""
        ...
