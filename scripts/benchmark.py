#!/usr/bin/env python3
"""
Synthetic throughput benchmark for the arpspoofdetection analyzer.

Injects ArpEvent objects directly into the analyzer queue (bypassing scapy)
and measures processing throughput and per-event latency.

Usage:
    python scripts/benchmark.py
    python scripts/benchmark.py --count 50000 --show-histogram

This benchmark tests the analysis pipeline only (rules + sinks + baseline).
For BPF capture benchmarks, see PERFORMANCE.md.
"""

from __future__ import annotations

import argparse
import queue
import statistics
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

# Add src to path for editable-install-less running
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from arpspoofdetection.domain import Alert, ArpEvent, ArpOpCode
from arpspoofdetection.engine.analyzer import Analyzer
from arpspoofdetection.engine.baseline import BaselineStore
from arpspoofdetection.engine.rules import build_default_rules

GATEWAY_IP = "192.168.1.1"
GATEWAY_MAC = "aa:bb:cc:dd:ee:01"
HOST_A_IP = "192.168.1.100"
HOST_A_MAC = "aa:bb:cc:dd:ee:02"


class NullSink:
    """Alert sink that discards everything — for benchmarking."""

    def emit(self, alert: Alert) -> None:
        pass

    def close(self) -> None:
        pass


def make_benign_event(i: int) -> ArpEvent:
    """Create a clean IS_AT reply (no alert expected)."""
    return ArpEvent(
        timestamp=datetime.now(),
        sender_ip=HOST_A_IP,
        sender_mac=HOST_A_MAC,
        target_ip=GATEWAY_IP,
        target_mac=GATEWAY_MAC,
        op_code=ArpOpCode.IS_AT,
        interface="eth0",
    )


def run_benchmark(count: int) -> dict[str, float]:
    baseline = BaselineStore()
    baseline.seed({GATEWAY_IP: GATEWAY_MAC, HOST_A_IP: HOST_A_MAC})

    rules = build_default_rules(gateway_ip=GATEWAY_IP)
    sink = NullSink()
    analyzer = Analyzer(
        baseline=baseline,
        rules=rules,
        alert_sinks=[sink],
        learning_period_seconds=0,
    )

    q: queue.Queue[ArpEvent | None] = queue.Queue(maxsize=count + 10)

    # Pre-fill queue
    for i in range(count):
        q.put_nowait(make_benign_event(i))
    q.put_nowait(None)  # Sentinel

    t_start = time.perf_counter()
    t = threading.Thread(target=analyzer.run, args=(q,))
    t.start()
    t.join(timeout=60.0)
    t_end = time.perf_counter()

    elapsed = t_end - t_start
    throughput = count / elapsed

    return {
        "count": count,
        "elapsed_s": elapsed,
        "throughput_eps": throughput,
        "latency_us_avg": (elapsed / count) * 1_000_000,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="arpspoofdetection analyzer benchmark")
    parser.add_argument("--count", type=int, default=100_000, help="Events to process")
    args = parser.parse_args()

    print(f"arpspoofdetection Analyzer Benchmark")
    print(f"{'=' * 50}")
    print(f"Events: {args.count:,}")
    print()

    # Warmup
    run_benchmark(1000)

    # Timed run
    results = run_benchmark(args.count)

    print(f"Elapsed:     {results['elapsed_s']:.3f} s")
    print(f"Throughput:  {results['throughput_eps']:,.0f} events/sec")
    print(f"Latency avg: {results['latency_us_avg']:.2f} µs/event")
    print()
    print(
        "Note: This measures analysis pipeline only (rules + baseline + sinks).\n"
        "Real-world throughput is bounded by libpcap capture rate, not analysis.\n"
        "See PERFORMANCE.md for BPF capture benchmarks."
    )


if __name__ == "__main__":
    main()
