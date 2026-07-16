"""
Configuration loading and validation for arpspoofdetection.

Configuration is read from a TOML file and can be overridden by CLI flags.
The dataclass hierarchy mirrors the TOML table structure for a 1:1 mapping
between file and code.

Resolution order (highest priority first):
  1. CLI flags (handled in cli.py — passed as overrides to Config)
  2. ./arpspoofdetection.toml  (project-local config)
  3. ~/.config/arpspoofdetection/config.toml  (user-level config)
  4. Built-in defaults in the dataclasses below

Why TOML over YAML?
  - Python 3.11+ ships tomllib in the stdlib (zero extra dependencies)
  - TOML has strict, unambiguous types — YAML's "Norway problem" (the country
    code 'NO' parsing as boolean False) and implicit type coercion have caused
    real production incidents
  - TOML is already the format Python devs use for pyproject.toml, so it feels
    native to the ecosystem
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path


# ---------------------------------------------------------------------------
# Config search paths (lowest to highest priority)
# ---------------------------------------------------------------------------

DEFAULT_CONFIG_PATHS: list[Path] = [
    Path.home() / ".config" / "arpspoofdetection" / "config.toml",
    Path("arpspoofdetection.toml"),
]


# ---------------------------------------------------------------------------
# Config dataclasses
# ---------------------------------------------------------------------------


@dataclass
class CaptureConfig:
    """
    Controls how packets are captured from the network.

    bpf_filter defaults to 'arp' — this tells libpcap to discard all non-ARP
    frames at the kernel level before they ever reach Python. On a busy gigabit
    link, this is the difference between ~100 Kpps vs ~1 Kpps hitting userspace.
    See PERFORMANCE.md for measured throughput numbers.
    """

    interface: str = "auto"      # "auto" → detect default interface at startup
    bpf_filter: str = "arp"      # BPF expression; "arp" captures only ARP frames
    queue_maxsize: int = 10_000  # Drop oldest if queue fills (memory bound)
    promiscuous: bool = False    # Promiscuous mode rarely needed for ARP detection


@dataclass
class DetectionConfig:
    """
    Tuning knobs for the detection heuristics.

    The learning_period_seconds determines how long the detector observes
    traffic passively before freezing the baseline and emitting alerts.
    See ARCHITECTURE.md ADR-001 for the tradeoffs.
    """

    learning_period_seconds: int = 60   # Build baseline silently before alerting
    mac_ttl_seconds: int = 3600         # Prune baseline entries idle for this long
    flap_window_seconds: int = 10       # Window for MAC-flapping detection
    flap_threshold: int = 3             # Distinct MACs for one IP within window
    flood_window_seconds: int = 5       # Window for gratuitous ARP flood detection
    flood_threshold: int = 10           # Gratuitous ARPs within window = flood
    ip_sprawl_threshold: int = 5        # IPs per MAC = suspicious
    reply_rate_window_seconds: int = 1  # Window for reply-rate detection
    reply_rate_threshold: int = 50      # Replies/sec from one MAC = suspicious
    gateway_ip: str = "auto"            # "auto" → detect default gateway
    passive_only: bool = True           # Never send any packets (safe default)


@dataclass
class AlertConfig:
    """
    Controls which alert sinks are active and their individual settings.

    min_severity acts as a global threshold — only alerts at or above this
    level reach any sink. Useful for noisy environments.
    """

    min_severity: str = "LOW"            # LOW | MEDIUM | HIGH | CRITICAL
    deduplicate_window_seconds: int = 30  # Suppress identical (rule+IP) within window

    # Console sink
    console: bool = True
    console_color: bool = True

    # Log-file sink
    logfile: bool = False
    logfile_path: str = "arpspoofdetection.log"
    logfile_format: str = "json"         # "json" | "text"

    # Webhook sink (Slack / generic HTTP POST)
    webhook: bool = False
    webhook_url: str = ""
    webhook_timeout_seconds: int = 5

    # Desktop notification sink (stub — requires OS-specific libraries)
    desktop_notify: bool = False


@dataclass
class Config:
    """
    Root configuration object. Passed through the whole application.

    Instantiate via Config.load() — never construct directly in production
    code, or you lose the file-based override capability.
    """

    capture: CaptureConfig = field(default_factory=CaptureConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    alerts: AlertConfig = field(default_factory=AlertConfig)

    # -----------------------------------------------------------------------
    # Factory methods
    # -----------------------------------------------------------------------

    @classmethod
    def load(cls, path: Path | None = None) -> "Config":
        """
        Load configuration, searching DEFAULT_CONFIG_PATHS if no path given.

        Falls back gracefully to all-defaults if no config file is found —
        the tool should always work out of the box with zero configuration.
        """
        if path is not None:
            return cls._from_toml(path)

        for candidate in reversed(DEFAULT_CONFIG_PATHS):
            if candidate.exists():
                return cls._from_toml(candidate)

        return cls()  # Pure defaults

    @classmethod
    def _from_toml(cls, path: Path) -> "Config":
        """Parse a TOML file into a Config instance."""
        with open(path, "rb") as fh:
            data = tomllib.load(fh)

        cfg = cls()
        cls._apply_section(cfg.capture, data.get("capture", {}))
        cls._apply_section(cfg.detection, data.get("detection", {}))
        cls._apply_section(cfg.alerts, data.get("alerts", {}))
        return cfg

    @staticmethod
    def _apply_section(target: object, data: dict[str, object]) -> None:
        """
        Apply key/value pairs from a TOML table to a dataclass instance.

        Unknown keys are silently ignored so that forward-compatible config
        files don't break older versions of the tool.
        """
        for key, value in data.items():
            if hasattr(target, key):
                setattr(target, key, value)

    # -----------------------------------------------------------------------
    # Helpers for CLI overrides
    # -----------------------------------------------------------------------

    def apply_overrides(
        self,
        interface: str | None = None,
        passive: bool | None = None,
        learning_period: int | None = None,
        min_severity: str | None = None,
        no_color: bool = False,
        logfile: str | None = None,
        webhook_url: str | None = None,
    ) -> None:
        """Apply CLI flag overrides in-place (mutates self)."""
        if interface is not None:
            self.capture.interface = interface
        if passive is not None:
            self.detection.passive_only = passive
        if learning_period is not None:
            self.detection.learning_period_seconds = learning_period
        if min_severity is not None:
            self.alerts.min_severity = min_severity.upper()
        if no_color:
            self.alerts.console_color = False
        if logfile is not None:
            self.alerts.logfile = True
            self.alerts.logfile_path = logfile
        if webhook_url is not None:
            self.alerts.webhook = True
            self.alerts.webhook_url = webhook_url
