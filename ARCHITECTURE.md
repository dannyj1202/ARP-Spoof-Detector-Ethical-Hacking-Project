# Architecture — arpspoofdetection

> **MITRE ATT&CK Coverage:** T1557.002 — ARP Cache Poisoning
> **Repository:** https://github.com/dannyj1202/ARP-Spoof-Detector-Ethical-Hacking-Project

---

## Table of Contents

1. [Data Pipeline Flowchart](#data-pipeline-flowchart)
2. [Module Dependency Graph](#module-dependency-graph)
3. [Component Descriptions](#component-descriptions)
4. [ADR-001 — Threading vs asyncio](#adr-001--threading-vs-asyncio)
5. [ADR-002 — TOML Configuration](#adr-002--toml-configuration)
6. [ADR-003 — BPF Filtering at the Kernel Level](#adr-003--bpf-filtering-at-the-kernel-level)
7. [The Startup-Under-Attack Problem](#the-startup-under-attack-problem)

---

## Data Pipeline Flowchart

```mermaid
flowchart TD
    NIC["Network Interface\n(eth0 / en0)"]
    BPF["BPF Filter\n(kernel space)\nfilter: 'arp'"]
    CAP["LiveCapture Thread\nscapy.sniff()\ndaemon thread"]
    PCAP["PcapCapture Thread\nscapy.rdpcap()\nfor replay/demo mode"]
    QUEUE["queue.Queue\nbounded maxsize=10 000\nthread-safe"]
    ANA["Analyzer Thread\nconsumer loop\nlearning period gate"]
    BASE["BaselineStore\nIP↔MAC trust table\nRLock + TTL pruning"]

    R1["RULE-001\nMAC Mismatch\nHIGH"]
    R2["RULE-002\nGateway Impersonation\nCRITICAL"]
    R3["RULE-003\nGratuitous ARP Flood\nMEDIUM"]
    R4["RULE-004\nMAC Flapping\nHIGH"]
    R5["RULE-005\nIP Sprawl\nMEDIUM"]
    R6["RULE-006\nReply Rate Anomaly\nLOW"]

    DEDUP["Deduplication Window\n+ Severity Filter"]
    ALERT["Alert object\n(to_dict → JSON-safe)"]

    C1["ConsoleAlertSink\nRich panels"]
    C2["LogfileAlertSink\nJSON ndjson"]
    C3["WebhookAlertSink\nSlack / HTTP POST\nThreadPoolExecutor"]
    C4["DesktopAlertSink\nstub"]
    TUI["ArpDashboard\nTextual TUI\nasyncio event loop\ncall_from_thread()"]

    NIC --> BPF
    BPF -->|"ARP frames only\n~100x fewer pps"| CAP
    PCAP --> QUEUE
    CAP --> QUEUE
    QUEUE --> ANA
    ANA <-->|"observe / get"| BASE
    ANA --> R1 & R2 & R3 & R4 & R5 & R6
    R1 & R2 & R3 & R4 & R5 & R6 --> DEDUP
    DEDUP --> ALERT
    ALERT --> C1 & C2 & C3 & C4 & TUI
    BASE -->|"snapshot()"| TUI
```

---

## Module Dependency Graph

```mermaid
graph LR
    CLI["cli.py\nTyper entry point"]
    CFG["config.py\nTOML + dataclasses"]
    DOM["domain.py\nArpEvent, Alert\nMACEntry, Severity\n(frozen dataclasses)"]
    BASE["engine/baseline.py\nBaselineStore"]
    RULES["engine/rules.py\n6 Rule classes\n+ Rule Protocol"]
    ANA["engine/analyzer.py\nAnalyzer"]
    LIVE["capture/live.py\nLiveCapture"]
    PCAP["capture/pcap.py\nPcapCapture"]
    CAP_BASE["capture/base.py\nCaptureSource Protocol"]
    SINKS["alerts/\nconsole, logfile\nwebhook, desktop"]
    SINK_BASE["alerts/base.py\nAlertSink Protocol"]
    TUI["tui/dashboard.py\nArpDashboard"]
    NET["utils/network.py"]
    LOG["utils/logger.py"]

    CLI --> CFG
    CLI --> LIVE & PCAP
    CLI --> ANA
    CLI --> SINKS
    CLI --> TUI
    CLI --> NET
    CLI --> LOG
    LIVE --> DOM
    LIVE --> CAP_BASE
    PCAP --> DOM
    PCAP --> CAP_BASE
    ANA --> BASE
    ANA --> RULES
    ANA --> SINK_BASE
    ANA --> DOM
    RULES --> BASE
    RULES --> DOM
    SINKS --> SINK_BASE
    SINKS --> DOM
    TUI --> ANA
    TUI --> BASE
    TUI --> DOM
    BASE --> DOM
    CFG -.->|"tomllib"| DOM
```

`domain.py` is the dependency root — it imports nothing from the project. All other modules import from it.

---

## Component Descriptions

### `domain.py` — Value Objects

The vocabulary of the system. Every module imports from here; nothing else does.

- **`ArpEvent`** — frozen dataclass representing one captured ARP packet (`sha/spa/tha/tpa` per RFC 826). Immutable so it is safe to pass between threads without locks.
- **`MACEntry`** — frozen dataclass for one IP↔MAC trust table row, with `trusted` flag and timestamps.
- **`Alert`** — mutable dataclass carrying a rule finding, severity, MITRE ATT&CK mapping, and remediation text. `to_dict()` produces a JSON-safe dict for structured log sinks.
- **`Severity`** — enum with ordering operators (`>=`) for threshold filtering.
- **`ArpOpCode`** — WHO_HAS (1) / IS_AT (2) per RFC 826.

### `engine/baseline.py` — BaselineStore

Thread-safe IP↔MAC trust store.

- Protected by `threading.RLock` (reentrant — permits one thread to acquire multiple times without deadlock).
- `observe()` updates entries; `freeze_baseline()` marks all entries trusted at learning-period end.
- `seed()` pre-populates from an external source (defeats the startup-under-attack problem).
- `prune()` removes TTL-expired entries to bound memory on high-churn networks.
- `snapshot()` returns a copy of the table — safe to iterate without holding the lock.

### `engine/rules.py` — Detection Rules

Six rule classes, each independently testable (no global state, no I/O):

```
Rule Protocol:
  rule_id:  str
  rule_name: str
  evaluate(event: ArpEvent, baseline: BaselineStore) -> Alert | None
```

Each rule returns an `Alert` if it fires, `None` if the event is benign. The `Protocol` (structural typing) approach means test doubles don't need to inherit from anything.

### `engine/analyzer.py` — Analyzer

Consumer thread that reads `ArpEvent` objects from the queue, applies rules, and dispatches alerts.

Key responsibilities:
- Learning period gate: suppresses alerts during the learning window, then calls `freeze_baseline()`
- Per-rule exception isolation: a crashing rule never kills the loop
- Alert deduplication: same `(rule_id, sender_ip)` within a configurable window = suppressed
- Telemetry: `packets_processed`, `alerts_fired`, `packets_per_second`

### `capture/` — Capture Backends

Both implement `CaptureSource` Protocol — drop-in replaceable.

- **`LiveCapture`**: Runs `scapy.sniff()` in a daemon thread with BPF filter `"arp"`. Uses `put_nowait()` for non-blocking queue writes; drops oldest entry if full.
- **`PcapCapture`**: Reads a `.pcap` via `rdpcap()`; supports realtime (original packet timing) and fast (as-fast-as-possible) modes. Same queue interface as live.

---

## ADR-001 — Threading vs asyncio

**Status:** Accepted

**Context:** The core capture primitive is `scapy.sniff()` — a blocking call into native C (`libpcap`). It cannot be `await`ed.

**Options evaluated:**

| Option | Verdict |
|---|---|
| `threading` (chosen) | scapy-native; GIL released during C I/O; simple model |
| `asyncio` + `run_in_executor` | Creates a thread anyway; adds abstraction with no gain |
| `multiprocessing` | True parallelism but inter-process queue serialization overhead |

**Decision:** Threading. `scapy.sniff()` integrates natively. `queue.Queue` provides the thread-safe producer/consumer bridge. Alert sinks fire at most a few times per second — async I/O adds no value there. For a security tool where correctness is paramount, the simpler, more auditable model wins.

**Consequences:** Shared state (`BaselineStore`, counters) requires lock discipline — addressed by `RLock` in `BaselineStore` and atomic `Queue` operations.

---

## ADR-002 — TOML Configuration

**Status:** Accepted

**Context:** The tool needs user-configurable thresholds, interfaces, and sink destinations.

**Options evaluated:**

| Format | Library | Decision |
|---|---|---|
| TOML (chosen) | `tomllib` (stdlib 3.11+) | Zero extra deps; strict types; Python-native |
| YAML | `PyYAML` | External dep; infamous type coercions (`NO` → `False`, etc.) |
| JSON | stdlib | No comments; poor human ergonomics for config |
| INI | `configparser` | All-string values; no nested structure |

**Decision:** TOML via `tomllib`. An integer in the config is always an `int` in Python — no silent string coercion. The format is already familiar to Python developers from `pyproject.toml`. No extra install for Python 3.11+.

---

## ADR-003 — BPF Filtering at the Kernel Level

**Status:** Accepted

**Context:** On a busy gigabit link (50,000 pkt/s mixed traffic), ARP is ~0.1–1% of frames. Copying every packet to userspace to filter in Python wastes ~100x CPU.

**Decision:** Apply BPF expression `"arp"` via `scapy.sniff(filter=...)`. This instructs the kernel socket layer to evaluate an EtherType check before any data is copied to userspace. On Linux with eBPF JIT, this runs at near-native speed.

**Consequence:** BPF requires `CAP_NET_RAW` / root. The CLI checks at startup and provides a clear error. The filter string is user-configurable for advanced use (e.g., `"arp and src net 192.168.1.0/24"`).

---

## The Startup-Under-Attack Problem

**Problem:** If a spoofing attack is already in progress when the detector starts, the poisoned MAC may be learned as the trusted baseline entry — defeating detection.

**Mitigations (applied in order of strength):**

1. **`seed()`** — Pre-populate from an external trusted source before observing live traffic. Use your DHCP server's lease file or network documentation. Seeded entries are `trusted=True` immediately.

2. **Learning period with contested-entry exclusion** — During the learning window, any IP seen with multiple distinct MACs is flagged `contested` and excluded from the trusted baseline. An IP observed with a consistent MAC across the whole window is promoted to `trusted`.

3. **Gateway pinning** — `detection.gateway_ip` in TOML sets a pinned gateway IP. Combined with `seed()` for the gateway MAC, this provides the strongest protection for the most critical entry.

4. **`learn` subcommand** — Run `sudo arpspoofdetection learn --duration 300 --output baseline.toml` on a known-clean network to capture and export a trusted baseline, then use it as a seed in production.

**Residual risk:** No purely passive detector eliminates this risk completely. The combination of seeding + learning period + gateway pinning reduces it to near-zero for practical scenarios.
