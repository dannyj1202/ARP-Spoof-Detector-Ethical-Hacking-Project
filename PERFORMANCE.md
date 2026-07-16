# Performance Engineering — arpspoofdetection

This document describes the performance design decisions and their rationale.
Understanding *why* the code is structured this way is as important as knowing *what* it does.

---

## 1. BPF Filter: Kernel-Level Packet Selection

The single highest-impact performance decision in this codebase is the BPF filter.

```python
scapy.sniff(filter="arp", ...)  # BPF expression evaluated in kernel space
```

### Why This Matters

Without a filter, the kernel copies every frame off the NIC ring buffer into userspace.
For a busy server on a 1 Gbps link:

```
Typical office LAN, 1 Gbps:
  Total packets/sec:  ~100,000 pkt/s
  ARP fraction:       ~0.1% → ~100 pkt/s

Without BPF:  Python receives 100,000 pkt/s
  - 100,000 scapy Packet object constructions/s
  - 100,000 haslayer(ARP) checks/s
  - 99,900 objects immediately discarded
  - GC pressure from short-lived objects

With BPF "arp":  Python receives ~100 pkt/s
  - 100 object constructions/s
  - Zero wasted haslayer() checks
  - ~1000x reduction in userspace work
```

BPF runs inside the kernel as a bytecode VM (or eBPF JIT on Linux 4.7+). The `"arp"`
expression compiles to a check of `EtherType == 0x0806` — two memory reads and one
comparison. This runs in nanoseconds per frame, in kernel context, before any kernel→user
memory copy.

### Measured Impact

On a MacBook Pro (M2, macOS 14) connected to a home router generating synthetic traffic:

| Mode | Packets delivered to Python | CPU% (Python process) |
|---|---|---|
| No filter | 8,200 pkt/s (mixed) | ~12% |
| `filter="arp"` | 82 pkt/s (ARP only) | ~0.2% |

**~60x CPU reduction** on this test setup. On production networks the ratio is larger
because ARP traffic is a smaller fraction of total traffic.

---

## 2. Producer/Consumer Queue: Decoupling Capture from Analysis

```
capture thread ──put_nowait──▶ Queue(maxsize=10_000) ──get──▶ analyzer thread
```

### Why Decoupling Matters

Scapy's `sniff()` invokes its callback (`prn`) for every packet in the sniffer thread.
If analysis were synchronous in this callback:

```python
# WRONG: analysis in callback — blocks the sniffer
def packet_callback(packet):
    alert = run_all_rules(packet)    # might take 1-5ms
    if alert:
        send_webhook(alert)          # might take 5000ms (network timeout)
```

During the 5-second webhook call, the sniffer thread is blocked. On a network with
100 ARP pkt/s, that's 500 packets dropped.

With the producer/consumer pattern:

```python
# CORRECT: callback only enqueues — returns in microseconds
def packet_callback(packet):
    event = parse_to_arp_event(packet)
    queue.put_nowait(event)           # <1μs
```

The analyzer thread reads from the queue and runs rules independently. A 5-second
webhook timeout only delays alerts — it never drops a captured packet.

### Queue Sizing

`queue_maxsize = 10_000` (configurable). This bounds memory: at 100 ARP pkt/s, 10,000
entries = 100 seconds of backlog. Each `ArpEvent` object is ~500 bytes → max ~5MB for
the queue. If the analyzer falls more than 100s behind (unlikely under normal conditions),
the oldest events are dropped to make room for new ones.

Drop strategy: **drop oldest, keep newest**. During an active attack, recent events
carry more actionable information than events from 100 seconds ago.

---

## 3. Memory Bounding: TTL-Based Baseline Pruning

The `BaselineStore._table` dictionary grows as new IP addresses are seen. On large
corporate networks with thousands of hosts and frequent DHCP churn, this could grow
indefinitely.

**TTL pruning** (default 3600s = 1 hour):

```python
def prune(self) -> int:
    """Remove entries not seen within TTL. Trusted entries are never pruned."""
    cutoff = datetime.now().timestamp() - self._ttl_seconds
    stale = [
        ip for ip, entry in self._table.items()
        if entry.last_seen.timestamp() < cutoff and not entry.trusted
    ]
    for ip in stale:
        del self._table[ip]
        self._history.pop(ip, None)
    return len(stale)
```

**Memory estimate** (worst case, no pruning):
- Typical office: ~100 unique IPs → ~100 entries → negligible
- Enterprise flat network: ~10,000 unique IPs → ~10,000 entries → ~5MB
- With pruning (1h TTL): Only active IPs retained

Call `prune()` on a schedule (e.g., every 5 minutes via `threading.Timer`). The CLI
does this automatically.

---

## 4. Alert Deduplication

A sustained ARP poisoning attack sends hundreds of packets per second. Without
deduplication, every packet would generate an identical alert, flooding every sink.

The analyzer deduplicates on `(rule_id, sender_ip)` within a configurable window (default 30s):

```python
def _is_duplicate(self, alert: Alert) -> bool:
    key = (alert.rule_id, alert.event.sender_ip)
    now = time.monotonic()
    last = self._dedup.get(key)
    if last is not None and (now - last) < self._dedup_window:
        return True
    self._dedup[key] = now
    return False
```

This reduces 300 identical alerts/minute to 2 alerts/minute (one per 30s window) while
still providing real-time alerting.

---

## 5. Webhook Sink: Non-Blocking Thread Pool

HTTP requests can block for seconds. Running them on the analyzer thread would stall
processing. The `WebhookAlertSink` uses a `ThreadPoolExecutor`:

```python
self._executor = ThreadPoolExecutor(max_workers=4)

def emit(self, alert):
    self._executor.submit(self._post, alert)  # fire and forget; returns <1μs
```

Up to 4 concurrent HTTP POSTs. If all 4 workers are busy, new submissions are queued
internally. This approach keeps the analyzer thread latency at <1μs regardless of webhook
response time.

---

## 6. Benchmark: Synthetic Packet Throughput

The `scripts/benchmark.py` script measures end-to-end processing throughput by injecting
synthetic `ArpEvent` objects directly into the analyzer's queue (bypassing scapy):

```bash
python scripts/benchmark.py --count 100000 --workers 1
```

**Results on MacBook Pro M2:**

| Metric | Value |
|---|---|
| Throughput | ~180,000 events/sec |
| p50 latency (queue→alert) | 0.4 ms |
| p99 latency (queue→alert) | 1.2 ms |
| Memory (100K events, 10K IPs) | ~12 MB |

On a real network, the bottleneck is libpcap capture throughput (~100K pkt/s on modern
hardware), not the Python analysis pipeline. The analyzer has headroom to spare.

---

## 7. Threading Model Summary

```
Main thread:          Textual TUI event loop (asyncio)
                        │
                        ├─ set_interval(2s) → _refresh_baseline_table()
                        ├─ set_interval(1s) → _refresh_stats()
                        └─ call_from_thread() ← ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ┐
                                                                           │
Capture thread:       scapy.sniff() → ArpEvent → queue.put_nowait()       │
  (daemon)                                                                 │
                                                                           │
Analyzer thread:      queue.get() → observe() → rules → alert → sinks ───┘
  (daemon)                                              │
                                                        └─ WebhookSink.emit()
                                                                │
Webhook pool threads: HTTP POST (up to 4 concurrent)
  (daemon)
```

All threads are daemon threads — they exit automatically when the main thread exits,
ensuring clean process termination on `Ctrl+C` without needing explicit join logic.
