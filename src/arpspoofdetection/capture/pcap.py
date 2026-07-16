"""
Pcap file reader — reads a pre-recorded .pcap and replays it through the
same pipeline as live capture.

Why pcap replay matters
-----------------------
1. Demo / portfolio: anyone can run `arpspoofdetection replay demo/sample_attack.pcap`
   and see the tool detect an attack — without needing root access, a second machine,
   or a real network. This is invaluable for interviews and code reviews.

2. Regression testing: recorded captures of known-bad traffic make it easy to
   verify that a new detection rule fires correctly on real-world packet sequences,
   not just synthetic crafted packets.

3. Incident response: a PCAP captured during an incident can be replayed in
   slow motion for forensic analysis with full alerting output.

Speed modes
-----------
  realtime  — inject packets at original inter-packet timing (default for demos)
  fast      — inject as fast as possible (default for testing, benchmarks)

The PcapCapture class satisfies the same CaptureSource protocol as LiveCapture,
so the Analyzer and CLI need no special cases for replay mode.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from datetime import datetime
from pathlib import Path

import scapy.all as scapy  # type: ignore[import-untyped]

from arpspoofdetection.domain import ArpEvent, ArpOpCode, normalise_mac

logger = logging.getLogger(__name__)


class PcapCapture:
    """
    Reads ARP packets from a .pcap file and feeds them into the analysis queue.

    Satisfies the CaptureSource protocol — drop-in replacement for LiveCapture.
    """

    def __init__(
        self,
        pcap_path: Path,
        realtime: bool = True,
        speed_multiplier: float = 1.0,
    ) -> None:
        """
        Args:
            pcap_path:         Path to the .pcap file to replay.
            realtime:          If True, inject packets at original timing.
                               If False, inject as fast as possible.
            speed_multiplier:  Scale factor for inter-packet delays.
                               2.0 = half speed, 0.5 = double speed.
                               Ignored when realtime=False.
        """
        if not pcap_path.exists():
            raise FileNotFoundError(f"Pcap file not found: {pcap_path}")
        self._pcap_path = pcap_path
        self._realtime = realtime
        self._speed_multiplier = speed_multiplier
        self._queue: "queue.Queue[ArpEvent | None] | None" = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self.packets_replayed = 0

    @property
    def interface(self) -> str:
        return f"pcap:{self._pcap_path.name}"

    def start(self, event_queue: "queue.Queue[ArpEvent | None]") -> None:
        """Start the replay thread. Returns immediately."""
        self._queue = event_queue
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._replay_loop,
            name="pcap-replay",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Pcap replay started: %s (realtime=%s, speed=%.1fx)",
            self._pcap_path,
            self._realtime,
            self._speed_multiplier,
        )

    def stop(self) -> None:
        """Signal the replay thread to stop."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        if self._queue is not None:
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
        logger.info("Pcap replay stopped. Replayed %d packets.", self.packets_replayed)

    # -----------------------------------------------------------------------
    # Internal
    # -----------------------------------------------------------------------

    def _replay_loop(self) -> None:
        """Read packets from pcap and push onto the queue."""
        try:
            packets: list[scapy.Packet] = list(  # type: ignore[name-defined]
                scapy.rdpcap(str(self._pcap_path))
            )
        except Exception:
            logger.exception("Failed to read pcap file '%s'", self._pcap_path)
            if self._queue is not None:
                self._queue.put_nowait(None)
            return

        arp_packets = [p for p in packets if p.haslayer(scapy.ARP)]
        logger.info(
            "Pcap loaded: %d total packets, %d ARP packets to replay",
            len(packets),
            len(arp_packets),
        )

        prev_ts: float | None = None

        for packet in arp_packets:
            if self._stop_event.is_set():
                break

            # Honour original inter-packet timing in realtime mode
            if self._realtime and prev_ts is not None:
                # scapy Packet.time is the capture timestamp in seconds
                pkt_ts: float = float(packet.time)
                delay = (pkt_ts - prev_ts) * self._speed_multiplier
                if delay > 0:
                    # Split into small sleeps so stop_event is checked frequently
                    elapsed = 0.0
                    while elapsed < delay and not self._stop_event.is_set():
                        sleep_chunk = min(0.05, delay - elapsed)
                        time.sleep(sleep_chunk)
                        elapsed += sleep_chunk

            prev_ts = float(packet.time)

            event = self._packet_to_event(packet)
            if event is not None and self._queue is not None:
                try:
                    self._queue.put_nowait(event)
                    self.packets_replayed += 1
                except queue.Full:
                    pass  # Drop if queue is full during replay

        # Done — send sentinel
        if self._queue is not None:
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass

        logger.info("Pcap replay complete. Replayed %d packets.", self.packets_replayed)

    def _packet_to_event(self, packet: scapy.Packet) -> ArpEvent | None:  # type: ignore[name-defined]
        """Convert a scapy Packet to an ArpEvent. Returns None on parse error."""
        if not packet.haslayer(scapy.ARP):
            return None

        arp = packet[scapy.ARP]
        try:
            op = ArpOpCode.from_int(int(arp.op))
        except ValueError:
            return None

        # Use packet capture timestamp, not wall clock, for accurate timing analysis
        try:
            ts = datetime.fromtimestamp(float(packet.time))
        except (OSError, OverflowError):
            ts = datetime.now()

        return ArpEvent(
            timestamp=ts,
            sender_ip=str(arp.psrc),
            sender_mac=normalise_mac(str(arp.hwsrc)),
            target_ip=str(arp.pdst),
            target_mac=normalise_mac(str(arp.hwdst)),
            op_code=op,
            interface=self.interface,
        )
