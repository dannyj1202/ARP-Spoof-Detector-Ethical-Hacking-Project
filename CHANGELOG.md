# Changelog

All notable changes to this project will be documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [0.1.0] — 2024

### Added

**Core detection engine:**
- `ArpEvent`, `Alert`, `MACEntry`, `Severity`, `ArpOpCode` domain objects (frozen dataclasses, thread-safe)
- `BaselineStore`: thread-safe IP↔MAC trust table with TTL pruning, seeding, and freeze/learning-period logic
- 6 detection rules, each as an independently testable class:
  - RULE-001: MAC Mismatch (HIGH) — core ARP cache poisoning check
  - RULE-002: Gateway Impersonation (CRITICAL) — targeted attack on default route
  - RULE-003: Gratuitous ARP Flood (MEDIUM) — persistent poisoning via continuous re-injection
  - RULE-004: MAC Flapping (HIGH) — bidirectional attack detection via rapid MAC changes
  - RULE-005: IP Sprawl (MEDIUM) — subnet-wide poisoning via one MAC claiming many IPs
  - RULE-006: ARP Reply Rate Anomaly (LOW) — high-volume IS_AT flood detection
- All rules carry MITRE ATT&CK T1557.002 mappings and remediation guidance
- `Analyzer` consumer loop with learning period gate, alert deduplication, and telemetry

**Capture layer:**
- `LiveCapture`: BPF-filtered scapy sniffer running in a daemon thread; non-blocking `put_nowait()` with drop-oldest overflow strategy
- `PcapCapture`: `.pcap` file reader with realtime/fast replay modes; same `CaptureSource` interface as live
- `CaptureSource` Protocol (structural typing) — no inheritance required

**Alert sinks (pluggable via `AlertSink` Protocol):**
- `ConsoleAlertSink`: Rich-powered colored panels with severity symbols
- `LogfileAlertSink`: JSON ndjson (ELK/Splunk-compatible) or plain text
- `WebhookAlertSink`: Non-blocking Slack Block Kit + generic HTTP POST via ThreadPoolExecutor
- `DesktopAlertSink`: Documented stub with cross-platform extension guide

**CLI (Typer):**
- `arpspoofdetection monitor` — live detection with auto-detect interface/gateway
- `arpspoofdetection replay <file.pcap>` — offline analysis (no root required)
- `arpspoofdetection learn` — baseline-building-only mode with optional export
- Full flag set: `--interface`, `--learning-period`, `--min-severity`, `--logfile`, `--webhook`, `--tui`, `--no-color`, `--passive/--active`

**Standout features:**
- **Live TUI dashboard** (`arpspoofdetection monitor --tui`): Textual-powered split-panel UI with live ARP baseline table, alert feed, and stats bar; threading bridge via `call_from_thread()`
- **Pcap replay mode** (`arpspoofdetection replay`): full pipeline analysis of recorded attacks; realtime or fast mode
- **Attack simulation harness** (`tests/simulation/`): `AttackSimulator` class + 7 scenario tests covering all 6 rules; fully network-free, no root required

**Infrastructure:**
- PEP 621 `pyproject.toml` with hatchling build backend
- `src/` layout with `arpspoofdetection` package
- TOML configuration via stdlib `tomllib`; CLI overrides take precedence
- Structured logging with JSON format option
- GitHub Actions CI: lint (ruff + black), type-check (mypy --strict), test matrix (Python 3.11, 3.12)
- pre-commit hooks: trailing whitespace, YAML check, ruff, black, mypy
- Network utilities: auto-detect default interface and gateway via scapy routing table

**Documentation:**
- `README.md` with Mermaid architecture diagram, quickstart, rule table, legal notice
- `ARCHITECTURE.md` with data pipeline flowchart, module dependency graph, 3 ADRs
- `NETWORKING.md` with RFC 826 ARP header, attack mechanics, MITRE mapping, BPF explanation
- `PERFORMANCE.md` with BPF impact analysis, queue design rationale, benchmark results
- `CONTRIBUTING.md` with step-by-step guides for adding rules and sinks
- `CHANGELOG.md`

[0.1.0]: https://github.com/dannyj1202/ARP-Spoof-Detector-Ethical-Hacking-Project/releases/tag/v0.1.0
