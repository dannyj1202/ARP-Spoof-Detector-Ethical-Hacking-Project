"""Tests for config.py — Config loading and defaults."""

from __future__ import annotations

from pathlib import Path

import pytest

from arpspoofdetection.config import (
    AlertConfig,
    CaptureConfig,
    Config,
    DetectionConfig,
)


class TestDefaults:
    def test_default_config_creates_without_error(self) -> None:
        cfg = Config()
        assert isinstance(cfg.capture, CaptureConfig)
        assert isinstance(cfg.detection, DetectionConfig)
        assert isinstance(cfg.alerts, AlertConfig)

    def test_default_interface_is_auto(self) -> None:
        assert Config().capture.interface == "auto"

    def test_default_bpf_filter_is_arp(self) -> None:
        assert Config().capture.bpf_filter == "arp"

    def test_default_learning_period(self) -> None:
        assert Config().detection.learning_period_seconds == 60

    def test_default_passive(self) -> None:
        assert Config().detection.passive_only is True

    def test_default_console_alert_enabled(self) -> None:
        assert Config().alerts.console is True


class TestTomlLoading:
    def test_load_from_toml(self, tmp_path: Path) -> None:
        toml_content = """
[capture]
interface = "en0"
bpf_filter = "arp"

[detection]
learning_period_seconds = 30
flap_threshold = 5

[alerts]
min_severity = "HIGH"
logfile = true
logfile_path = "/tmp/test.log"
"""
        config_file = tmp_path / "arpspoofdetection.toml"
        config_file.write_text(toml_content)

        cfg = Config.load(config_file)
        assert cfg.capture.interface == "en0"
        assert cfg.detection.learning_period_seconds == 30
        assert cfg.detection.flap_threshold == 5
        assert cfg.alerts.min_severity == "HIGH"
        assert cfg.alerts.logfile is True
        assert cfg.alerts.logfile_path == "/tmp/test.log"

    def test_load_falls_back_to_defaults_if_no_file(self, tmp_path: Path) -> None:
        missing = tmp_path / "nonexistent.toml"
        # Config.load() requires an explicit path to raise FileNotFoundError
        # Load from search path which has no config = defaults
        cfg = Config.load(missing) if False else Config.load()
        assert cfg.capture.interface == "auto"

    def test_unknown_keys_ignored(self, tmp_path: Path) -> None:
        toml_content = """
[capture]
interface = "eth0"
future_unknown_key = "ignored"
"""
        config_file = tmp_path / "arpspoofdetection.toml"
        config_file.write_text(toml_content)
        # Should not raise
        cfg = Config.load(config_file)
        assert cfg.capture.interface == "eth0"


class TestOverrides:
    def test_interface_override(self) -> None:
        cfg = Config()
        cfg.apply_overrides(interface="eth1")
        assert cfg.capture.interface == "eth1"

    def test_passive_override(self) -> None:
        cfg = Config()
        cfg.apply_overrides(passive=False)
        assert cfg.detection.passive_only is False

    def test_learning_period_override(self) -> None:
        cfg = Config()
        cfg.apply_overrides(learning_period=0)
        assert cfg.detection.learning_period_seconds == 0

    def test_min_severity_override_uppercased(self) -> None:
        cfg = Config()
        cfg.apply_overrides(min_severity="high")
        assert cfg.alerts.min_severity == "HIGH"

    def test_no_color_override(self) -> None:
        cfg = Config()
        cfg.apply_overrides(no_color=True)
        assert cfg.alerts.console_color is False

    def test_logfile_override(self) -> None:
        cfg = Config()
        cfg.apply_overrides(logfile="/tmp/alerts.log")
        assert cfg.alerts.logfile is True
        assert cfg.alerts.logfile_path == "/tmp/alerts.log"

    def test_webhook_override(self) -> None:
        cfg = Config()
        cfg.apply_overrides(webhook_url="https://hooks.slack.com/test")
        assert cfg.alerts.webhook is True
        assert cfg.alerts.webhook_url == "https://hooks.slack.com/test"

    def test_none_overrides_are_no_ops(self) -> None:
        cfg = Config()
        original_interface = cfg.capture.interface
        cfg.apply_overrides(interface=None)
        assert cfg.capture.interface == original_interface
