# arpspoofdetection

[![CI](https://github.com/dannyj1202/ARP-Spoof-Detector-Ethical-Hacking-Project/actions/workflows/ci.yml/badge.svg)](https://github.com/dannyj1202/ARP-Spoof-Detector-Ethical-Hacking-Project/actions)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![MITRE ATT&CK T1557.002](https://img.shields.io/badge/MITRE-T1557.002-red)](https://attack.mitre.org/techniques/T1557/002/)

**A defensive, blue-team ARP spoofing detector for authorized network monitoring.**

ARP (Address Resolution Protocol) has no authentication — it's a 1982 protocol designed for trusted local networks, and nearly every man-in-the-middle (MITM) attack on a local segment starts with ARP cache poisoning. `arpspoofdetection` watches your network in real time, builds a trusted IP↔MAC baseline, and alerts you the moment something looks wrong.

---

> **AUTHORIZED USE ONLY.** This tool captures network packets. Use only on networks you own or have **explicit written permission** to monitor. Unauthorized packet capture may violate the Computer Fraud and Abuse Act (CFAA), ECPA, and equivalent laws in your jurisdiction.

---

## What It Does

| Capability | Description |
|---|---|
| **Real-time detection** | Captures ARP traffic via libpcap with a BPF kernel filter (zero unnecessary CPU on non-ARP frames) |
| **6 detection rules** | MAC mismatch, gateway impersonation, gratuitous ARP flood, MAC flapping, IP sprawl, reply rate anomaly |
| **Learning mode** | Builds a trusted baseline before alerting — won't cry wolf on legitimate traffic |
| **Live TUI dashboard** | Textual-powered terminal UI with live ARP table, alert feed, and stats |
| **Pcap replay** | Replay recorded `.pcap` files through the full pipeline (no root, great for demos) |
| **Attack simulation** | pytest harness that injects synthetic attacks and asserts detections fire correctly |
| **Pluggable alerts** | Console (Rich colors), JSON log file, Slack/webhook, desktop notification stub |
| **MITRE ATT&CK** | All alerts mapped to T1557.002 with technique ID and remediation guidance |

---

## Architecture

```mermaid
flowchart TD
    A[Network Interface<br/>libpcap + BPF filter: arp] -->|ARP frames only| B[LiveCapture Thread]
    P[Pcap File] -->|rdpcap| R[PcapCapture Thread]
    B --> Q[(queue.Queue<br/>bounded, thread-safe)]
    R --> Q
    Q -->|ArpEvent objects| C[Analyzer Thread<br/>consumer loop]
    C --> D{Learning<br/>Period?}
    D -->|Yes| E[BaselineStore.observe<br/>build trusted IP↔MAC table]
    D -->|No| F[Apply Detection Rules]
    F --> G[RULE-001 MAC Mismatch]
    F --> H[RULE-002 Gateway Impersonation]
    F --> I[RULE-003 Gratuitous ARP Flood]
    F --> J[RULE-004 MAC Flapping]
    F --> K[RULE-005 IP Sprawl]
    F --> L[RULE-006 Reply Rate Anomaly]
    G & H & I & J & K & L -->|Alert objects| M{Deduplication<br/>+ Severity Filter}
    M --> N[ConsoleAlertSink<br/>Rich colored panels]
    M --> O[LogfileAlertSink<br/>JSON ndjson]
    M --> P2[WebhookAlertSink<br/>Slack / HTTP POST]
    M --> Q2[TUI on_alert callback<br/>call_from_thread]
    Q2 --> R2[ArpDashboard<br/>Textual TUI]
```

**Key design decisions:**
- **Threading over asyncio** — scapy's `sniff()` is blocking C code; threads are simpler and avoid executor wrapping
- **BPF filter at kernel level** — drops non-ARP frames before userspace, ~100x CPU reduction on busy links
- **Frozen dataclasses** — `ArpEvent` and `MACEntry` are immutable; safe across thread boundaries without locks
- **Protocol interfaces** — `CaptureSource` and `AlertSink` are structural protocols; swappable without inheritance

See [ARCHITECTURE.md](ARCHITECTURE.md) for full ADRs and module dependency graph.

---

## Quickstart

### Prerequisites
- Python 3.11+
- libpcap (`brew install libpcap` on macOS, `sudo apt install libpcap-dev` on Ubuntu)
- Root / `sudo` for live capture (not needed for pcap replay)

### Install

```bash
git clone https://github.com/dannyj1202/ARP-Spoof-Detector-Ethical-Hacking-Project.git
cd ARP-Spoof-Detector-Ethical-Hacking-Project
pip install -e .
```

### Run the demo (no root required)

```bash
arpspoofdetection replay demo/sample_attack.pcap --fast
```

This replays a recorded ARP spoofing attack through the full pipeline and shows detections in your terminal.

### Live monitoring

```bash
sudo arpspoofdetection monitor
# Auto-detects interface and gateway
# 60-second learning period, then detection mode

sudo arpspoofdetection monitor --interface en0 --learning-period 30 --tui
# Launches the Textual TUI dashboard
```

### All subcommands

```bash
arpspoofdetection --help
arpspoofdetection monitor --help
arpspoofdetection replay --help
arpspoofdetection learn --help
```

---

## Usage Examples

```bash
# Basic live monitoring on auto-detected interface
sudo arpspoofdetection monitor

# Specify interface, 30s learning, log alerts to JSON file
sudo arpspoofdetection monitor --interface en0 --learning-period 30 --logfile alerts.log

# TUI dashboard (requires root)
sudo arpspoofdetection monitor --tui

# Only alert on HIGH or CRITICAL severity
sudo arpspoofdetection monitor --min-severity HIGH

# Send alerts to Slack
sudo arpspoofdetection monitor --webhook https://hooks.slack.com/services/YOUR/WEBHOOK/URL

# Offline analysis of a captured attack
arpspoofdetection replay attack.pcap

# Replay at 2x speed with JSON output
arpspoofdetection replay attack.pcap --speed 0.5 --logfile replay_output.log

# Build and export a trusted baseline
sudo arpspoofdetection learn --duration 120 --output baseline.toml
```

---

## Detection Rules

| Rule | ID | Severity | What It Detects | MITRE |
|---|---|---|---|---|
| MAC Mismatch | RULE-001 | HIGH | IS_AT reply contradicts trusted baseline MAC | T1557.002 |
| Gateway Impersonation | RULE-002 | **CRITICAL** | Default gateway IP claimed by wrong MAC | T1557.002 |
| Gratuitous ARP Flood | RULE-003 | MEDIUM | N+ gratuitous ARPs from one IP in T seconds | T1557.002 |
| MAC Flapping | RULE-004 | HIGH | Same IP rapidly alternating between MACs | T1557.002 |
| IP Sprawl | RULE-005 | MEDIUM | One MAC claiming many IPs (subnet-wide attack) | T1557.002 |
| Reply Rate Anomaly | RULE-006 | LOW | Abnormally high ARP IS_AT rate from one source | T1557.002 |

---

## Configuration

Create `arpspoofdetection.toml` in your project directory:

```toml
[capture]
interface = "en0"      # or "auto" to detect automatically
bpf_filter = "arp"    # BPF expression — rarely needs changing
queue_maxsize = 10000  # Bound memory; drop oldest on overflow

[detection]
learning_period_seconds = 60   # Silent baseline building time
mac_ttl_seconds = 3600         # Prune idle entries after this long
flap_threshold = 3             # Distinct MACs per IP to flag flapping
flood_threshold = 10           # Gratuitous ARPs/window to flag flood
gateway_ip = "auto"            # "auto" = detect; or set e.g. "192.168.1.1"
passive_only = true            # Never send packets (safe default)

[alerts]
min_severity = "LOW"           # LOW | MEDIUM | HIGH | CRITICAL
console = true
logfile = false
logfile_path = "arpspoofdetection.log"
webhook = false
webhook_url = ""
```

---

## Running Tests

```bash
pip install -e ".[dev]"

# All unit tests
pytest tests/ -v

# Attack simulation only
pytest tests/simulation/ -v

# With coverage
pytest tests/ --cov=arpspoofdetection --cov-report=term-missing
```

The test suite is **network-free** — all tests use synthetic `ArpEvent` objects. No root, no real interface, no hardware required.

---

## Project Structure

```
src/arpspoofdetection/
├── cli.py                # Typer CLI — monitor / replay / learn subcommands
├── config.py             # TOML config loading (stdlib tomllib)
├── domain.py             # ArpEvent, Alert, Severity, MACEntry (frozen dataclasses)
├── capture/
│   ├── base.py           # CaptureSource Protocol
│   ├── live.py           # BPF-filtered scapy sniffer (producer thread)
│   └── pcap.py           # Pcap file reader (same interface)
├── engine/
│   ├── baseline.py       # Thread-safe IP↔MAC trust store with TTL pruning
│   ├── rules.py          # 6 detection rules (each independently testable)
│   └── analyzer.py       # Consumer loop with dedup + learning period gate
├── alerts/
│   ├── base.py           # AlertSink Protocol
│   ├── console.py        # Rich colorised terminal output
│   ├── logfile.py        # JSON ndjson log file
│   ├── webhook.py        # Slack / HTTP webhook (non-blocking thread pool)
│   └── desktop.py        # Desktop notification stub
├── tui/
│   └── dashboard.py      # Textual TUI — ARP table + alert feed + stats
└── utils/
    ├── network.py        # Auto-detect interface / gateway via scapy routing
    └── logger.py         # Structured logging (JSON option)

tests/
├── conftest.py           # Shared fixtures and synthetic packet factories
├── test_domain.py
├── test_baseline.py
├── test_rules.py
├── test_analyzer.py
├── test_config.py
└── simulation/
    ├── attack_harness.py            # AttackSimulator + sequence factories
    └── test_attack_simulation.py    # 7 end-to-end attack scenarios
```

---

## How ARP Spoofing Works

ARP is stateless and unauthenticated. When your computer wants to send traffic to `192.168.1.1`, it broadcasts "Who has 192.168.1.1?" Any host can reply "192.168.1.1 is at MY_MAC" — and the asking computer will believe it, updating its ARP cache.

An attacker exploits this to insert themselves between two hosts:

```
Normal:   Host A ──→ Gateway ──→ Internet
Attack:   Host A ──→ Attacker ──→ Gateway ──→ Internet
                      ↑ decrypts, re-encrypts, forwards — full MITM
```

This is why ARP spoofing is the foundation of nearly every local-network MITM attack — SSL stripping, credential harvesting, session hijacking all require this first step.

See [NETWORKING.md](NETWORKING.md) for a full technical deep-dive.

---

## Performance

The BPF filter `"arp"` is the key performance optimization: it instructs the kernel to discard all non-ARP frames before they reach Python. On a typical office network with 50,000 pkt/s of mixed traffic, only ~500 pkt/s are ARP — a ~100x reduction in userspace work.

The producer/consumer queue decouples capture timing from analysis timing, ensuring no packet is ever delayed by a slow alert sink (e.g., a webhook with a 5-second timeout).

See [PERFORMANCE.md](PERFORMANCE.md) for benchmark results and architectural analysis.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for:
- Development setup (pre-commit, mypy strict, ruff, black)
- How to add a new detection rule
- How to add a new alert sink
- PR checklist

---

## Legal & Ethical Notice

This tool is designed for **defensive, blue-team use** only:
- Monitoring networks you own
- Authorized penetration testing engagements (with written scope)
- Educational lab environments
- Security research in controlled settings

**Do not use on networks you do not own or have explicit written permission to monitor.** The author assumes no liability for misuse.

---

## License

MIT © 2024 Daniel Varghese. See [LICENSE](LICENSE).
