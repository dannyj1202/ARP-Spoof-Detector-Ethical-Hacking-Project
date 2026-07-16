"""
Live Textual TUI dashboard for arpspoofdetection.

Layout
------
┌─────────────────────────────────────────────────────────────────────────────┐
│  arpspoofdetection  v0.1.0  |  Interface: en0  |  Gateway: 192.168.1.1      │
├───────────────────────────────────┬─────────────────────────────────────────┤
│  ARP BASELINE TABLE               │  ALERT FEED                             │
│  IP             MAC        Trust  │  [CRITICAL] Gateway Impersonation ...   │
│  192.168.1.1    aa:bb:...  ✓      │  [HIGH]     MAC Mismatch — 192.168.1.5  │
│  192.168.1.100  cc:dd:...  ✓      │  [MEDIUM]   Gratuitous ARP Flood ...    │
│  ...                              │  ...                                    │
├───────────────────────────────────┴─────────────────────────────────────────┤
│  Packets: 12,847  |  Alerts: 3  |  Rate: 42 pkt/s  |  Mode: DETECTING      │
└─────────────────────────────────────────────────────────────────────────────┘

Threading bridge
----------------
Textual is asyncio-based; our capture/analyzer stack is threading-based.
We bridge this via app.call_from_thread(): the analyzer's on_alert callback
and a periodic refresh timer call Textual's reactive update methods from the
worker thread and timer, respectively.

The Textual app runs on the main thread's asyncio event loop.
The capture and analyzer run in daemon threads as usual.
"""

from __future__ import annotations

import queue
import signal
import threading
from datetime import datetime
from typing import ClassVar

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.reactive import reactive
from textual.widgets import (
    DataTable,
    Footer,
    Header,
    Label,
    RichLog,
    Static,
)

from arpspoofdetection import __version__
from arpspoofdetection.alerts.base import AlertSink
from arpspoofdetection.capture.live import LiveCapture
from arpspoofdetection.config import Config
from arpspoofdetection.domain import Alert, ArpEvent, Severity
from arpspoofdetection.engine.analyzer import Analyzer
from arpspoofdetection.engine.baseline import BaselineStore
from arpspoofdetection.engine.rules import build_default_rules

# ---------------------------------------------------------------------------
# Alert severity → Textual CSS color mapping
# ---------------------------------------------------------------------------

_SEV_COLORS: dict[Severity, str] = {
    Severity.LOW: "cyan",
    Severity.MEDIUM: "yellow",
    Severity.HIGH: "red",
    Severity.CRITICAL: "bright_red",
}


# ---------------------------------------------------------------------------
# TUI App
# ---------------------------------------------------------------------------


class ArpDashboard(App[None]):
    """
    Textual TUI dashboard showing live ARP table and alert feed.

    Reactive attributes drive the UI updates — Textual re-renders only
    the affected widgets when these change, which keeps the UI snappy even
    at high packet rates.
    """

    CSS = """
    Screen {
        layout: vertical;
    }

    #main-panel {
        height: 1fr;
        layout: horizontal;
    }

    #baseline-pane {
        width: 55%;
        border: solid $primary;
        padding: 0 1;
    }

    #alert-pane {
        width: 45%;
        border: solid $error;
        padding: 0 1;
    }

    #stats-bar {
        height: 3;
        background: $surface;
        border: solid $primary-darken-2;
        padding: 0 2;
        layout: horizontal;
        content-align: left middle;
    }

    .pane-title {
        background: $primary;
        color: $text;
        padding: 0 1;
        text-style: bold;
    }

    .stat-label {
        margin-right: 3;
        color: $text-muted;
    }

    .stat-value {
        color: $text;
        text-style: bold;
    }
    """

    BINDINGS: ClassVar[list[Binding]] = [
        Binding("q", "quit", "Quit"),
        Binding("c", "clear_alerts", "Clear Alerts"),
        Binding("p", "pause", "Pause/Resume"),
    ]

    # Reactive attributes — Textual watches these and re-renders on change
    packets_processed: reactive[int] = reactive(0)
    alerts_fired: reactive[int] = reactive(0)
    packets_per_second: reactive[float] = reactive(0.0)
    mode: reactive[str] = reactive("LEARNING")

    def __init__(
        self,
        config: Config,
        sinks: list[AlertSink],
        interface: str,
        gateway_ip: str | None,
    ) -> None:
        super().__init__()
        self._config = config
        self._extra_sinks = sinks
        self._interface = interface
        self._gateway_ip = gateway_ip
        self._paused = False

        # Set up detection pipeline
        self._baseline = BaselineStore(
            ttl_seconds=config.detection.mac_ttl_seconds,
            flap_window_seconds=config.detection.flap_window_seconds,
            flap_threshold=config.detection.flap_threshold,
        )
        rules = build_default_rules(
            gateway_ip=gateway_ip,
            flap_window=config.detection.flap_window_seconds,
            flap_threshold=config.detection.flap_threshold,
            flood_window=config.detection.flood_window_seconds,
            flood_threshold=config.detection.flood_threshold,
            ip_sprawl_threshold=config.detection.ip_sprawl_threshold,
            reply_rate_window=config.detection.reply_rate_window_seconds,
            reply_rate_threshold=config.detection.reply_rate_threshold,
        )
        self._analyzer = Analyzer(
            baseline=self._baseline,
            rules=rules,
            alert_sinks=sinks,
            learning_period_seconds=config.detection.learning_period_seconds,
            on_alert=self._on_alert_from_thread,
        )

        self._event_queue: queue.Queue[ArpEvent | None] = queue.Queue(
            maxsize=config.capture.queue_maxsize
        )
        self._capture = LiveCapture(
            interface=interface,
            bpf_filter=config.capture.bpf_filter,
            promiscuous=config.capture.promiscuous,
        )

    # -----------------------------------------------------------------------
    # Compose UI
    # -----------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)

        with Horizontal(id="main-panel"):
            with Vertical(id="baseline-pane"):
                yield Static("ARP BASELINE TABLE", classes="pane-title")
                yield DataTable(id="baseline-table")

            with Vertical(id="alert-pane"):
                yield Static("ALERT FEED", classes="pane-title")
                yield RichLog(id="alert-log", highlight=True, markup=True, wrap=True)

        with Horizontal(id="stats-bar"):
            yield Label("Interface:", classes="stat-label")
            yield Label(self._interface, id="stat-iface", classes="stat-value")
            yield Label("  |  Packets:", classes="stat-label")
            yield Label("0", id="stat-packets", classes="stat-value")
            yield Label("  |  Rate:", classes="stat-label")
            yield Label("0 pkt/s", id="stat-rate", classes="stat-value")
            yield Label("  |  Alerts:", classes="stat-label")
            yield Label("0", id="stat-alerts", classes="stat-value")
            yield Label("  |  Mode:", classes="stat-label")
            yield Label("LEARNING", id="stat-mode", classes="stat-value")

        yield Footer()

    # -----------------------------------------------------------------------
    # Lifecycle
    # -----------------------------------------------------------------------

    def on_mount(self) -> None:
        """Called when the TUI is ready. Start capture and set up periodic refresh."""
        table: DataTable = self.query_one("#baseline-table", DataTable)
        table.add_columns("IP Address", "MAC Address", "Trusted", "Packets", "Last Seen")
        table.cursor_type = "row"

        # Start the capture pipeline in background threads
        self._capture.start(self._event_queue)
        analyzer_thread = threading.Thread(
            target=self._analyzer.run,
            args=(self._event_queue,),
            name="analyzer",
            daemon=True,
        )
        analyzer_thread.start()

        # Refresh baseline table every 2 seconds
        self.set_interval(2.0, self._refresh_baseline_table)
        # Refresh stats every 1 second
        self.set_interval(1.0, self._refresh_stats)

    def on_unmount(self) -> None:
        """Clean shutdown when the TUI exits."""
        self._capture.stop()

    # -----------------------------------------------------------------------
    # Periodic refresh callbacks (run on asyncio event loop — safe to call
    # Textual widget methods directly)
    # -----------------------------------------------------------------------

    def _refresh_baseline_table(self) -> None:
        """Sync the DataTable with the current baseline snapshot."""
        if self._paused:
            return

        table: DataTable = self.query_one("#baseline-table", DataTable)
        table.clear()

        snapshot = self._baseline.snapshot()
        for ip, entry in sorted(snapshot.items()):
            trust_marker = "[green]✓[/]" if entry.trusted else "[dim]○[/]"
            last_seen = entry.last_seen.strftime("%H:%M:%S")
            table.add_row(
                ip,
                entry.mac,
                Text.from_markup(trust_marker),
                str(entry.packet_count),
                last_seen,
                key=ip,
            )

    def _refresh_stats(self) -> None:
        """Update the stats bar labels."""
        self.query_one("#stat-packets", Label).update(
            f"{self._analyzer.packets_processed:,}"
        )
        self.query_one("#stat-rate", Label).update(
            f"{self._analyzer.packets_per_second:.0f} pkt/s"
        )
        self.query_one("#stat-alerts", Label).update(
            str(self._analyzer.alerts_fired)
        )
        mode_label = self.query_one("#stat-mode", Label)
        if self._analyzer.is_learning:
            mode_label.update("[yellow]LEARNING[/]")
        else:
            mode_label.update("[green]DETECTING[/]")

    # -----------------------------------------------------------------------
    # Thread-safe alert callback
    # -----------------------------------------------------------------------

    def _on_alert_from_thread(self, alert: Alert) -> None:
        """
        Called from the analyzer thread when an alert fires.

        Textual's call_from_thread() safely schedules the UI update onto
        the asyncio event loop from an OS thread.
        """
        self.call_from_thread(self._add_alert_to_log, alert)

    def _add_alert_to_log(self, alert: Alert) -> None:
        """Append an alert entry to the RichLog widget (runs on event loop)."""
        log: RichLog = self.query_one("#alert-log", RichLog)
        color = _SEV_COLORS.get(alert.severity, "white")
        ts = alert.timestamp.strftime("%H:%M:%S")

        log.write(
            f"[{color}][{ts}] {alert.severity.symbol} [{alert.severity.value}] "
            f"{alert.title}[/{color}]"
        )
        log.write(
            f"[dim]  {alert.event.sender_ip} ({alert.event.sender_mac})"
            f"  Rule: {alert.rule_name}  MITRE: {alert.mitre_technique_id}[/dim]"
        )

    # -----------------------------------------------------------------------
    # Key bindings
    # -----------------------------------------------------------------------

    def action_clear_alerts(self) -> None:
        self.query_one("#alert-log", RichLog).clear()

    def action_pause(self) -> None:
        self._paused = not self._paused
        state = "PAUSED" if self._paused else "LIVE"
        self.notify(f"Display {state}", severity="information")


# ---------------------------------------------------------------------------
# Launch helper (called from cli.py)
# ---------------------------------------------------------------------------


def launch_tui(
    config: Config,
    sinks: list[AlertSink],
    interface: str,
    gateway_ip: str | None,
) -> None:
    """
    Create and run the ArpDashboard TUI app.

    Blocks until the user quits (q or Ctrl+C).
    """
    app = ArpDashboard(
        config=config,
        sinks=sinks,
        interface=interface,
        gateway_ip=gateway_ip,
    )
    app.run()
