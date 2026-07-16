"""
Command-line interface for arpspoofdetection.

Entry point: arpspoofdetection (defined in pyproject.toml [project.scripts])

Subcommands:
  monitor   — Live detection on a network interface (requires root/CAP_NET_RAW)
  replay    — Offline analysis of a .pcap file (no privileges required)
  learn     — Run in learning-only mode to build a baseline without alerting

AUTHORIZED USE ONLY
--------------------
This tool captures network packets and performs passive network analysis.
Use only on networks you own or have explicit written permission to monitor.
Unauthorized packet capture may violate:
  - Computer Fraud and Abuse Act (CFAA), 18 U.S.C. § 1030
  - Electronic Communications Privacy Act (ECPA), 18 U.S.C. § 2511
  - Equivalent laws in your jurisdiction

See the README for full legal notice.
"""

from __future__ import annotations

import os
import queue
import signal
import sys
import threading
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console

from arpspoofdetection import __version__
from arpspoofdetection.alerts.base import AlertSink
from arpspoofdetection.alerts.console import ConsoleAlertSink
from arpspoofdetection.alerts.desktop import DesktopAlertSink
from arpspoofdetection.alerts.logfile import LogfileAlertSink
from arpspoofdetection.alerts.webhook import WebhookAlertSink
from arpspoofdetection.capture.live import LiveCapture
from arpspoofdetection.capture.pcap import PcapCapture
from arpspoofdetection.config import Config
from arpspoofdetection.domain import ArpEvent, Severity
from arpspoofdetection.engine.analyzer import Analyzer
from arpspoofdetection.engine.baseline import BaselineStore
from arpspoofdetection.engine.rules import build_default_rules
from arpspoofdetection.utils.logger import configure_logging
from arpspoofdetection.utils.network import (
    get_default_gateway,
    get_default_interface,
    get_mac_for_ip,
)

console = Console()
app = typer.Typer(
    name="arpspoofdetection",
    help=(
        "Defensive ARP spoofing detector for authorized network monitoring.\n\n"
        "[bold red]AUTHORIZED USE ONLY.[/] Use only on networks you own or have "
        "explicit written permission to monitor."
    ),
    rich_markup_mode="rich",
    no_args_is_help=True,
)

# ---------------------------------------------------------------------------
# Shared option types
# ---------------------------------------------------------------------------

InterfaceOpt = Annotated[
    Optional[str],
    typer.Option("--interface", "-i", help="Network interface to monitor (default: auto-detect)"),
]
ConfigOpt = Annotated[
    Optional[Path],
    typer.Option("--config", "-c", help="Path to TOML config file"),
]
LearningOpt = Annotated[
    Optional[int],
    typer.Option("--learning-period", help="Seconds to build baseline before alerting (0=disabled)"),
]
MinSeverityOpt = Annotated[
    Optional[str],
    typer.Option("--min-severity", help="Minimum alert severity: LOW | MEDIUM | HIGH | CRITICAL"),
]
LogfileOpt = Annotated[
    Optional[str],
    typer.Option("--logfile", help="Append alerts as JSON to this file"),
]
WebhookOpt = Annotated[
    Optional[str],
    typer.Option("--webhook", help="POST alerts to this URL (Slack or generic)"),
]
PassiveOpt = Annotated[
    bool,
    typer.Option("--passive/--active", help="Passive-only mode: never send packets (default: passive)"),
]
NoColorOpt = Annotated[
    bool,
    typer.Option("--no-color", help="Disable colorised console output"),
]
TuiOpt = Annotated[
    bool,
    typer.Option("--tui/--no-tui", help="Launch the live Textual TUI dashboard"),
]
QuietOpt = Annotated[
    bool,
    typer.Option("--quiet", "-q", help="Suppress informational log output"),
]
VerboseOpt = Annotated[
    bool,
    typer.Option("--verbose", "-v", help="Enable debug logging"),
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _require_root() -> None:
    """Exit with a clear error if the process lacks the privileges for raw capture."""
    if os.geteuid() != 0:  # type: ignore[attr-defined]
        console.print(
            "[bold red]Error:[/] Live packet capture requires root privileges "
            "(or CAP_NET_RAW capability on Linux).\n"
            "Run with: [cyan]sudo arpspoofdetection monitor[/]\n"
            "Or use [cyan]arpspoofdetection replay <file.pcap>[/] for offline analysis "
            "(no privileges required).",
            highlight=False,
        )
        raise typer.Exit(code=1)


def _build_sinks(config: Config) -> list[AlertSink]:
    """Instantiate and return all configured alert sinks."""
    sinks: list[AlertSink] = []
    if config.alerts.console:
        sinks.append(ConsoleAlertSink(color=config.alerts.console_color))
    if config.alerts.logfile:
        sinks.append(
            LogfileAlertSink(
                path=config.alerts.logfile_path,
                fmt=config.alerts.logfile_format,
            )
        )
    if config.alerts.webhook and config.alerts.webhook_url:
        sinks.append(
            WebhookAlertSink(
                url=config.alerts.webhook_url,
                timeout_seconds=config.alerts.webhook_timeout_seconds,
            )
        )
    if config.alerts.desktop_notify:
        sinks.append(DesktopAlertSink())
    return sinks


def _resolve_interface(config: Config) -> str:
    iface = config.capture.interface
    if iface == "auto":
        iface = get_default_interface()
    return iface


def _resolve_gateway(config: Config, interface: str, passive: bool) -> str | None:
    gw = config.detection.gateway_ip
    if gw == "auto":
        gw = get_default_gateway()

    # Probe the gateway to get its real MAC (defeats startup-under-attack)
    if gw and not passive:
        real_mac = get_mac_for_ip(gw, interface)
        if real_mac:
            console.print(
                f"[dim]Gateway verified: {gw} → {real_mac}[/]",
                highlight=False,
            )
        return gw

    return gw


def _build_analyzer(
    config: Config,
    sinks: list[AlertSink],
    gateway_ip: str | None,
    learning_override: int | None,
    min_severity_override: str | None,
    on_alert: object | None = None,
) -> tuple[BaselineStore, Analyzer]:
    """Wire up baseline, rules, and analyzer from config."""
    dc = config.detection

    baseline = BaselineStore(
        ttl_seconds=dc.mac_ttl_seconds,
        flap_window_seconds=dc.flap_window_seconds,
        flap_threshold=dc.flap_threshold,
    )

    rules = build_default_rules(
        gateway_ip=gateway_ip,
        flap_window=dc.flap_window_seconds,
        flap_threshold=dc.flap_threshold,
        flood_window=dc.flood_window_seconds,
        flood_threshold=dc.flood_threshold,
        ip_sprawl_threshold=dc.ip_sprawl_threshold,
        reply_rate_window=dc.reply_rate_window_seconds,
        reply_rate_threshold=dc.reply_rate_threshold,
    )

    learning = (
        learning_override
        if learning_override is not None
        else dc.learning_period_seconds
    )

    min_sev_str = (
        min_severity_override or config.alerts.min_severity
    ).upper()
    min_severity = Severity[min_sev_str] if min_sev_str in Severity.__members__ else Severity.LOW

    analyzer = Analyzer(
        baseline=baseline,
        rules=rules,
        alert_sinks=sinks,
        learning_period_seconds=learning,
        min_severity=min_severity,
        on_alert=on_alert,  # type: ignore[arg-type]
    )
    return baseline, analyzer


def _run_pipeline(
    capture: LiveCapture | PcapCapture,
    analyzer: Analyzer,
    sinks: list[AlertSink],
    config: Config,
) -> None:
    """Start capture + analyzer threads and block until interrupted."""
    event_queue: queue.Queue[ArpEvent | None] = queue.Queue(
        maxsize=config.capture.queue_maxsize
    )

    capture.start(event_queue)
    analyzer_thread = threading.Thread(
        target=analyzer.run,
        args=(event_queue,),
        name="analyzer",
        daemon=True,
    )
    analyzer_thread.start()

    def _shutdown(signum: int, frame: object) -> None:
        console.print("\n[dim]Shutting down...[/]")
        capture.stop()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    analyzer_thread.join()

    for sink in sinks:
        sink.close()

    console.print(
        f"\n[dim]Done. Processed {analyzer.packets_processed} packets, "
        f"fired {analyzer.alerts_fired} alerts.[/]"
    )


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------


@app.command()
def monitor(
    interface: InterfaceOpt = None,
    config_path: ConfigOpt = None,
    learning_period: LearningOpt = None,
    min_severity: MinSeverityOpt = None,
    logfile: LogfileOpt = None,
    webhook: WebhookOpt = None,
    passive: PassiveOpt = True,
    no_color: NoColorOpt = False,
    tui: TuiOpt = False,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """
    [bold]Live ARP spoofing detection[/] on a network interface.

    Requires root / CAP_NET_RAW. Starts a learning period (default 60s) to build
    a trusted IP↔MAC baseline, then alerts on any deviations.

    [dim]AUTHORIZED USE ONLY — use only on networks you own or have written permission to monitor.[/]

    Examples:
      sudo arpspoofdetection monitor
      sudo arpspoofdetection monitor --interface en0 --learning-period 30
      sudo arpspoofdetection monitor --tui --logfile alerts.log
    """
    _require_root()
    configure_logging(
        level="DEBUG" if verbose else "INFO",
        quiet=quiet,
    )

    config = Config.load(config_path)
    config.apply_overrides(
        interface=interface,
        passive=passive,
        learning_period=learning_period,
        min_severity=min_severity,
        no_color=no_color,
        logfile=logfile,
        webhook_url=webhook,
    )

    iface = _resolve_interface(config)
    gateway_ip = _resolve_gateway(config, iface, passive)

    console.print(
        f"[bold green]arpspoofdetection v{__version__}[/] | "
        f"Interface: [cyan]{iface}[/] | "
        f"Gateway: [cyan]{gateway_ip or 'unknown'}[/] | "
        f"Learning: [cyan]{config.detection.learning_period_seconds}s[/]",
        highlight=False,
    )

    sinks = _build_sinks(config)

    if tui:
        # Launch TUI — it manages its own event loop and calls the pipeline internally
        from arpspoofdetection.tui.dashboard import launch_tui

        launch_tui(config=config, sinks=sinks, interface=iface, gateway_ip=gateway_ip)
        return

    _, analyzer = _build_analyzer(
        config=config,
        sinks=sinks,
        gateway_ip=gateway_ip,
        learning_override=learning_period,
        min_severity_override=min_severity,
    )

    capture = LiveCapture(
        interface=iface,
        bpf_filter=config.capture.bpf_filter,
        promiscuous=config.capture.promiscuous,
    )

    _run_pipeline(capture, analyzer, sinks, config)


@app.command()
def replay(
    pcap_file: Annotated[Path, typer.Argument(help="Path to the .pcap file to replay")],
    realtime: Annotated[
        bool,
        typer.Option("--realtime/--fast", help="Replay at original speed vs as fast as possible"),
    ] = True,
    speed: Annotated[
        float,
        typer.Option("--speed", help="Speed multiplier (1.0=normal, 2.0=half speed, 0.5=double)"),
    ] = 1.0,
    learning_period: LearningOpt = None,
    min_severity: MinSeverityOpt = None,
    config_path: ConfigOpt = None,
    no_color: NoColorOpt = False,
    logfile: LogfileOpt = None,
    quiet: QuietOpt = False,
    verbose: VerboseOpt = False,
) -> None:
    """
    [bold]Offline ARP analysis[/] from a .pcap file.

    No root required. Replays the capture through the full detection pipeline.
    Perfect for demos, forensic analysis, and regression testing.

    Examples:
      arpspoofdetection replay demo/sample_attack.pcap
      arpspoofdetection replay attack.pcap --fast --learning-period 0
      arpspoofdetection replay attack.pcap --logfile results.json
    """
    configure_logging(level="DEBUG" if verbose else "INFO", quiet=quiet)

    config = Config.load(config_path)
    config.apply_overrides(
        learning_period=learning_period,
        min_severity=min_severity,
        no_color=no_color,
        logfile=logfile,
    )

    console.print(
        f"[bold green]arpspoofdetection v{__version__}[/] replay mode | "
        f"File: [cyan]{pcap_file}[/] | "
        f"Speed: [cyan]{speed}x[/]",
        highlight=False,
    )

    sinks = _build_sinks(config)
    _, analyzer = _build_analyzer(
        config=config,
        sinks=sinks,
        gateway_ip=None,
        learning_override=learning_period,
        min_severity_override=min_severity,
    )

    capture = PcapCapture(
        pcap_path=pcap_file,
        realtime=realtime,
        speed_multiplier=speed,
    )

    _run_pipeline(capture, analyzer, sinks, config)


@app.command()
def learn(
    interface: InterfaceOpt = None,
    duration: Annotated[
        int,
        typer.Option("--duration", "-d", help="Learning duration in seconds"),
    ] = 120,
    output: Annotated[
        Optional[Path],
        typer.Option("--output", "-o", help="Save baseline to TOML file"),
    ] = None,
    config_path: ConfigOpt = None,
    quiet: QuietOpt = False,
) -> None:
    """
    [bold]Learning-only mode[/] — build an IP↔MAC baseline without alerting.

    Run this on a known-good network to capture a trusted baseline, then use
    the saved file as a seed for subsequent monitoring sessions. This mitigates
    the 'already-under-attack-at-startup' problem.

    Examples:
      sudo arpspoofdetection learn --duration 300 --output baseline.toml
    """
    _require_root()
    configure_logging(quiet=quiet)

    config = Config.load(config_path)
    config.apply_overrides(interface=interface, learning_period=duration)
    config.detection.learning_period_seconds = 0  # Never exit learning during 'learn' command

    iface = _resolve_interface(config)

    console.print(
        f"[bold green]Learning mode[/] on [cyan]{iface}[/] for [cyan]{duration}s[/] ...",
        highlight=False,
    )

    baseline = BaselineStore(ttl_seconds=config.detection.mac_ttl_seconds)
    event_queue: queue.Queue[ArpEvent | None] = queue.Queue(
        maxsize=config.capture.queue_maxsize
    )

    capture = LiveCapture(interface=iface, bpf_filter=config.capture.bpf_filter)

    # Minimal analyzer: just observe events, no rules, no sinks
    analyzer = Analyzer(
        baseline=baseline,
        rules=[],
        alert_sinks=[],
        learning_period_seconds=0,
    )

    capture.start(event_queue)
    analyzer_thread = threading.Thread(
        target=analyzer.run, args=(event_queue,), daemon=True
    )
    analyzer_thread.start()

    import time

    try:
        time.sleep(duration)
    except KeyboardInterrupt:
        pass

    capture.stop()
    analyzer_thread.join(timeout=5)

    snapshot = baseline.snapshot()
    console.print(
        f"\n[bold]Baseline captured:[/] {len(snapshot)} IP↔MAC entries.",
        highlight=False,
    )
    for ip, entry in sorted(snapshot.items()):
        console.print(f"  {ip:18s} → {entry.mac}  ({entry.packet_count} packets)")

    if output:
        import tomllib

        lines = ["[baseline]\n"]
        for ip, entry in sorted(snapshot.items()):
            lines.append(f'"{ip}" = "{entry.mac}"\n')
        output.write_text("".join(lines))
        console.print(f"\nBaseline saved to [cyan]{output}[/]")


@app.callback(invoke_without_command=True)
def version_callback(
    version: Annotated[
        Optional[bool],
        typer.Option("--version", "-V", is_eager=True, help="Show version and exit"),
    ] = None,
) -> None:
    if version:
        console.print(f"arpspoofdetection {__version__}")
        raise typer.Exit()
