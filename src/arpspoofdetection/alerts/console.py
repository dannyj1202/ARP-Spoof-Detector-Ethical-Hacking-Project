"""
Console alert sink — colorised Rich output to stdout/stderr.

Uses the Rich library for structured, colorised terminal output. Each severity
level has a distinct color and symbol to allow analysts to scan for HIGH/CRITICAL
findings at a glance even in a busy terminal.

Output format (example):
─────────────────────────────────────────────────────────────────────────────────
 ✖  [HIGH] ARP Cache Poisoning Detected — 192.168.1.1          2024-01-15 14:23:01
    Rule: MAC_MISMATCH (RULE-001) | MITRE: T1557.002
    192.168.1.1 is claiming MAC de:ad:be:ef:00:01 but baseline has aa:bb:cc:dd:ee:ff
    Remediation: Identify device at de:ad:be:ef:00:01 on your switch port table...
─────────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

from datetime import datetime

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from arpspoofdetection.domain import Alert, Severity

# Module-level console instance — shared so Rich tracks terminal width correctly
_console = Console(highlight=False)
_err_console = Console(stderr=True, highlight=False)


class ConsoleAlertSink:
    """Writes colorised alert panels to the terminal via Rich."""

    def __init__(self, color: bool = True, use_stderr: bool = False) -> None:
        self._console = _err_console if use_stderr else _console
        if not color:
            self._console = Console(highlight=False, no_color=True)

    def emit(self, alert: Alert) -> None:
        """Render a Rich-styled panel for the alert."""
        color = alert.severity.rich_color
        symbol = alert.severity.symbol
        ts = alert.timestamp.strftime("%Y-%m-%d %H:%M:%S")

        # Header line
        header = Text()
        header.append(f" {symbol}  ", style=f"bold {color}")
        header.append(f"[{alert.severity.value}] ", style=f"bold {color}")
        header.append(alert.title, style="bold white")
        header.append(f"  {ts}", style="dim")

        # Body
        body = Text()
        body.append(f"Rule: ", style="dim")
        body.append(f"{alert.rule_name} ({alert.rule_id})", style="cyan")
        body.append("  |  MITRE: ", style="dim")
        body.append(alert.mitre_technique_id, style="blue underline")
        body.append(f"\n{alert.description}", style="white")
        body.append(f"\n\nRemediation: ", style="bold green")
        body.append(alert.remediation, style="green")

        # Network event details
        event_line = Text()
        event_line.append("\nEvent: ", style="dim")
        event_line.append(
            f"src={alert.event.sender_ip} ({alert.event.sender_mac})"
            f"  →  dst={alert.event.target_ip}  op={alert.event.op_code.name}"
            f"  iface={alert.event.interface}",
            style="dim white",
        )
        body.append_text(event_line)

        panel = Panel(
            body,
            title=header,
            border_style=color,
            padding=(0, 1),
        )
        self._console.print(panel)

    def close(self) -> None:
        pass  # Console needs no teardown
