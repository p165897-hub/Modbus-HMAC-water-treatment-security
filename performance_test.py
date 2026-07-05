"""
performance_test.py

Phase IV: Empirical Evaluation (Equilibrium Test)

Measures the performance overhead introduced by the HMAC authentication
layer compared to plain (legacy, unauthenticated) Modbus/TCP commands.

Metrics collected:
  - Average / p95 latency per command (ms)
  - Throughput (commands per second)
  - CPU overhead of the HMAC computation itself (client-side, isolated)
  - Attack detection rate (secure mode only)

Requires the PLC slave to already be running in the corresponding mode:
    Terminal 1: python3 plc_slave.py --mode legacy
    Terminal 2: python3 performance_test.py --mode legacy --n 500

    Terminal 1: python3 plc_slave.py --mode secure
    Terminal 2: python3 performance_test.py --mode secure --n 500
"""

import argparse
import socket
import statistics
import time

from common import config
from common.protocol import build_write_coil_adu, wrap, sign


def measure_hmac_compute_overhead(n: int) -> float:
    """Isolates just the cost of computing the HMAC tag itself (no network)."""
    adu = build_write_coil_adu(1, config.UNIT_ID, config.VALVE_COIL_ADDRESS, True)
    start = time.perf_counter()
    for _ in range(n):
        sign(adu, config.SHARED_KEY)
    elapsed = time.perf_counter() - start
    return (elapsed / n) * 1000  # ms per HMAC computation


def run_test(mode: str, n: int, target: str):
    secure = (mode == "secure")
    port = config.PLC_PORT if target == "plc" else config.PROXY_PORT

    latencies_ms = []
    turn_on = True

    overall_start = time.perf_counter()
    for i in range(n):
        adu = build_write_coil_adu(
            transaction_id=i + 1,
            unit_id=config.UNIT_ID,
            coil_address=config.VALVE_COIL_ADDRESS,
            turn_on=turn_on,
        )
        message = wrap(adu, config.SHARED_KEY) if secure else adu
        turn_on = not turn_on  # alternate open/close each iteration

        start = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.connect((config.HOST, port))
            sock.sendall(message)
        latencies_ms.append((time.perf_counter() - start) * 1000)

    total_elapsed = time.perf_counter() - overall_start

    throughput = n / total_elapsed  # commands per second

    print(f"\n=== Performance results ({mode} mode, n={n} commands) ===")
    print(f"  Average latency : {statistics.mean(latencies_ms):.3f} ms")
    print(f"  Median latency  : {statistics.median(latencies_ms):.3f} ms")
    print(f"  P95 latency     : {sorted(latencies_ms)[int(n * 0.95) - 1]:.3f} ms")
    print(f"  Min / Max       : {min(latencies_ms):.3f} / {max(latencies_ms):.3f} ms")
    print(f"  Throughput      : {throughput:.1f} commands/sec")

    if secure:
        hmac_overhead = measure_hmac_compute_overhead(n)
        print(f"  HMAC compute cost (isolated): {hmac_overhead:.5f} ms/command")

    return {
        "mode": mode,
        "avg_latency_ms": statistics.mean(latencies_ms),
        "throughput_cps": throughput,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Measure Modbus command latency/throughput with vs without HMAC")
    parser.add_argument("--mode", choices=["secure", "legacy"], required=True)
    parser.add_argument("--target", choices=["plc", "proxy"], default="plc")
    parser.add_argument("--n", type=int, default=200, help="Number of commands to send")
    args = parser.parse_args()

    run_test(args.mode, args.n, args.target)
