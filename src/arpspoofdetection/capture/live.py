"""
Live packet capture via scapy + libpcap.

BPF filter: why it matters
---------------------------
We pass bpf_filter="arp" to scapy's sniff(). This is a Berkeley Packet Filter
expression compiled and executed inside the kernel's packet socket layer, before
any data is copied to userspace. On a typical 1 Gbps office network carrying
50,000 packets/sec of mixed traffic, ARP is perhaps 0.1–1% of frames (~50–500/s).

Without BPF: Python receives all 50,000 pps, checks each for ARP, discards 99%.
With BPF:    Python receives only the ~500 ARP pps.

That's a ~100x reduction in userspace CPU just from a 3-character filter string.
This is the same reason firewalls, IDS systems, and tcpdump all use BPF — it's
the industry-standard approach for efficient capture. See PERFORMANCE.md for
measured numbers.

Producer/consumer decoupling
-----------------------------
scapy.sniff() blocks the calling thread and invokes a callback for each packet.
The callback (_packet_callback) converts the scapy Packet to an ArpEvent and puts
it on a queue.Queue without blocking (put_nowait). The Analyzer thread reads off
the queue at its own pace. This means:
  - The sniffer never blocks waiting for analysis to complete
  - A slow webhook sink or heavy rule doesn't cause packet drops at capture
  - The queue.maxsize acts as a memory bound; overflow silently drops the oldest
    item (see _put_nonblocking) to avoid unbounded growth

Root requirement
----------------
libpcap requires the process to have CAP_NET_RAW capability (Linux) or run as
root (macOS). The CLI checks for this and provides a clear error message.
"""

from __future__ import annotations

import logging
import queue
import threading
from datetime import datetime

import scapy.all as scapy  # type: ignore[import-untyped]

from arpspoofdetection.domain import ArpEvent, ArpOpCode, normalise_mac

logger = logging.getLogger(__name__)


class LiveCapture:
    """
    Captures live ARP packets from a network interface using scapy + libpcap.

    The sniffer runs in a dedicated daemon thread. Packets are converted to
    ArpEvent objects and pushed onto the shared queue for the Analyzer to consume.

    Usage:
        cap = LiveCapture(interface="en0")
        cap.start(event_queue)
        # ... runs until cap.stop() is called
        cap.stop()
    """

    def __init__(
        self,
        interface: str,
        bpf_filter: str = "arp",
        promiscuous: bool = False,
    ) -> None:
        self._interface = interface
        self._bpf_filter = bpf_filter
        self._promiscuous = promiscuous
        self._queue: "queue.Queue[ArpEvent | None] | None" = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        # Telemetry
        self.packets_captured = 0
        self.packets_dropped = 0

    @property
    def interface(self) -> str:
        return self._interface

    def start(self, event_queue: "queue.Queue[ArpEvent | None]") -> None:
        """Start the capture thread. Returns immediately."""
        self._queue = event_queue
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._capture_loop,
            name="arp-sniffer",
            daemon=True,  # Daemon: dies when main thread exits without explicit stop()
        )
        self._thread.start()
        logger.info(
            "Live capture started on interface '%s' with BPF filter '%s'",
            self._interface,
            self._bpf_filter,
        )

    def stop(self) -> None:
        """Signal the capture thread to stop and block until it exits."""
        self._stop_event.set()
        if self._thread is not None:
            # scapy.sniff() will return when stop_filter fires; give it 3s
            self._thread.join(timeout=3.0)
        # Send sentinel so the Analyzer's queue.get() unblocks
        if self._queue is not None:
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
        logger.info(
            "Live capture stopped. Captured: %d, Dropped (queue full): %d",
            self.packets_captured,
            self.packets_dropped,
        )

    # -----------------------------------------------------------------------
    # Internal
    # -----------------------------------------------------------------------

    def _capture_loop(self) -> None:
        """
        The body of the sniffer thread.

        scapy.sniff() blocks until stop_filter returns True. stop_filter is
        checked after every packet, so we rely on at least one more ARP packet
        arriving after stop() is called. In practice this is fine — if no
        packets arrive for a while, the thread will be torn down when the process
        exits anyway (daemon=True).
        """
        try:
            scapy.sniff(
                iface=self._interface,
                filter=self._bpf_filter,
                prn=self._packet_callback,
                store=False,           # Don't accumulate packets in memory
                promisc=self._promiscuous,
                stop_filter=lambda _: self._stop_event.is_set(),
            )
        except Exception:
            logger.exception("Fatal error in capture loop on interface '%s'", self._interface)

    def _packet_callback(self, packet: scapy.Packet) -> None:  # type: ignore[name-defined]
        """
        Called by scapy for each captured packet (runs in the sniffer thread).

        Converts the raw scapy Packet to an immutable ArpEvent and enqueues it.
        This method must return quickly — any blocking here stalls the sniffer.
        """
        if not packet.haslayer(scapy.ARP):
            return

        arp = packet[scapy.ARP]

        try:
            op = ArpOpCode.from_int(int(arp.op))
        except ValueError:
            return  # Unknown op code — ignore

        event = ArpEvent(
            timestamp=datetime.now(),
            sender_ip=str(arp.psrc),
            sender_mac=normalise_mac(str(arp.hwsrc)),
            target_ip=str(arp.pdst),
            target_mac=normalise_mac(str(arp.hwdst)),
            op_code=op,
            interface=self._interface,
        )

        self._put_nonblocking(event)

    def _put_nonblocking(self, event: ArpEvent) -> None:
        """
        Enqueue an event without blocking the sniffer thread.

        If the queue is full, drop the *oldest* item to make room, then retry.
        This ensures the queue always reflects the most recent events (recency
        over completeness) and the sniffer thread is never delayed by backpressure.
        """
        if self._queue is None:
            return
        try:
            self._queue.put_nowait(event)
            self.packets_captured += 1
        except queue.Full:
            try:
                self._queue.get_nowait()  # Drop oldest
            except queue.Empty:
                pass
            try:
                self._queue.put_nowait(event)
                self.packets_captured += 1
                self.packets_dropped += 1
            except queue.Full:
                pass
