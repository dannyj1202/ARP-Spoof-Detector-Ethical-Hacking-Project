"""
AlertSink protocol — the interface every alert output backend must satisfy.

Adding a new sink
-----------------
1. Create a new file in alerts/ (e.g., alerts/pagerduty.py)
2. Define a class that implements the two methods below
3. Register it in cli.py's sink-building logic
4. No other files need changing — the Protocol ensures loose coupling

The Protocol approach (structural subtyping) means sinks don't need to inherit
from anything. A class is a valid AlertSink if it has an emit() and close() method
with the right signatures. This makes testing trivial: any object with those
methods works as a sink.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from arpspoofdetection.domain import Alert


@runtime_checkable
class AlertSink(Protocol):
    """Output backend for alerts produced by the detection engine."""

    def emit(self, alert: Alert) -> None:
        """
        Deliver one alert to this sink.

        Implementations should handle their own exceptions — the Analyzer
        wraps each emit() call in a try/except so a failing sink never
        kills the detection loop. Slow sinks (e.g., HTTP webhooks) should
        do their I/O in a background thread or use a fire-and-forget approach
        to avoid blocking the Analyzer's consumer loop.
        """
        ...

    def close(self) -> None:
        """Flush and release any resources held by this sink (file handles, etc.)."""
        ...
