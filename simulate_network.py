"""
simulate_network.py
===================
Network condition simulation script.

Generates a performance report by running transfers under four progressively
harsher network conditions:

  Scenario 1 - Clean network   (0% loss, 0 delay)
  Scenario 2 - Lossy network   (15% packet loss)
  Scenario 3 - High latency    (80-150 ms delay)
  Scenario 4 - Combined        (10% loss + 50-100 ms delay + 5% out-of-order)

For each scenario the script:
  1. Sends a 50 KB test payload to the server.
  2. Collects performance metrics.
  3. Prints a side-by-side comparison table.
  4. Saves a JSON report to logs/.

Usage
-----
    # Start the server first:
    python server.py

    # Then run the simulation:
    python simulate_network.py
    python simulate_network.py --size 102400   # 100 KB payload
"""

import argparse
import json
import os
import sys
import time

# Ensure project root is on path
sys.path.insert(0, os.path.dirname(__file__))

from client import UDPClient, TransferResult
from metrics import get_metrics
from utils import format_bytes, get_config_section, wall_clock

_srv = get_config_section("server")
DEFAULT_HOST = _srv.get("host", "127.0.0.1")
DEFAULT_PORT = _srv.get("port", 9999)

# ---------------------------------------------------------------------------
# Scenario definitions
# ---------------------------------------------------------------------------

SCENARIOS = [
    {
        "name":        "1 - Clean Network",
        "loss":        0.0,
        "delay":       (0, 0),
        "ooo":         0.0,
        "description": "No artificial impairment - baseline performance.",
    },
    {
        "name":        "2 – Packet Loss (15%)",
        "loss":        0.15,
        "delay":       (0, 0),
        "ooo":         0.0,
        "description": "15% of sent packets are silently dropped.",
    },
    {
        "name":        "3 - High Latency (80-150 ms)",
        "loss":        0.0,
        "delay":       (80, 150),
        "ooo":         0.0,
        "description": "Each packet incurs a random 80–150 ms delay.",
    },
    {
        "name":        "4 - Combined Impairment",
        "loss":        0.10,
        "delay":       (50, 100),
        "ooo":         0.05,
        "description": "10% loss + 50–100 ms delay + 5% out-of-order.",
    },
]


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run_scenario(scenario: dict, payload: bytes) -> dict:
    """
    Run a single transfer scenario.

    Returns a dict of result metrics.
    """
    print(f"\n  > Running scenario: {scenario['name']}")
    print(f"    {scenario['description']}")

    client = UDPClient(
        server_host=DEFAULT_HOST,
        server_port=DEFAULT_PORT,
        simulate_loss=scenario["loss"],
        simulate_delay=scenario["delay"],
        simulate_out_of_order=scenario["ooo"],
        timeout=3.0,
        max_retransmissions=5,
    )

    if not client.connect():
        print("    [!] Could not connect to server. Is it running?")
        return {"error": "no_connection", "scenario": scenario["name"]}

    result: TransferResult = client.send_data(payload)
    client.disconnect()

    # Grab session metrics
    metrics_snapshot = get_metrics().get_report()

    return {
        "scenario":       scenario["name"],
        "description":    scenario["description"],
        "payload_size":   len(payload),
        "success":        result.success,
        "total_packets":  result.total_packets,
        "delivered":      result.delivered,
        "failed":         result.failed_packets,
        "retransmissions":result.retransmissions,
        "pdr":            round(result.pdr(), 4),
        "duration_s":     round(result.duration_s, 3),
        "throughput_kbps":round(
            (result.delivered * (len(payload) / max(result.total_packets, 1)) / 1024)
            / max(result.duration_s, 0.001), 2
        ),
        "avg_rtt_ms":     round(metrics_snapshot.get("avg_rtt_ms", 0.0), 2),
        "loss_sim":       scenario["loss"],
        "delay_sim":      scenario["delay"],
        "ooo_sim":        scenario["ooo"],
    }


def print_comparison_table(results: list[dict]) -> None:
    """Print a formatted side-by-side comparison table."""
    COL_W = 22
    COLS  = [
        ("Scenario",        "scenario"),
        ("PDR",             "pdr"),
        ("Retx",            "retransmissions"),
        ("Failed pkts",     "failed"),
        ("Throughput KB/s", "throughput_kbps"),
        ("Duration (s)",    "duration_s"),
    ]

    print("\n" + "=" * (COL_W * len(COLS) + len(COLS) - 1))
    print("  NETWORK SIMULATION - PERFORMANCE COMPARISON")
    print("=" * (COL_W * len(COLS) + len(COLS) - 1))

    # Header
    header = " | ".join(f"{label:<{COL_W}}" for label, _ in COLS)
    print(header)
    print("-" * len(header))

    for r in results:
        if "error" in r:
            row = f"{r['scenario']:<{COL_W}} | (connection failed)"
        else:
            row = " | ".join(
                f"{str(r.get(key, 'N/A')):<{COL_W}}"
                for _, key in COLS
            )
        print(row)

    print("=" * (COL_W * len(COLS) + len(COLS) - 1))


def save_report(results: list[dict], path: str) -> None:
    report = {
        "generated_at": wall_clock(),
        "scenarios":    results,
    }
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(f"\n  Report saved -> {path}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="UDP Network Condition Simulator"
    )
    p.add_argument("--host",   default=DEFAULT_HOST)
    p.add_argument("--port",   type=int, default=DEFAULT_PORT)
    p.add_argument("--size",   type=int, default=51200, help="Payload size in bytes")
    return p.parse_args()


def main() -> None:
    args    = parse_args()
    payload = (b"NetworkSimulationPayload_" * 2048)[: args.size]

    print("\n" + "=" * 62)
    print("  UDP Network Condition Simulation")
    print("=" * 62)
    print(f"  Server          : {args.host}:{args.port}")
    print(f"  Payload size    : {format_bytes(len(payload))}")
    print(f"  Scenarios       : {len(SCENARIOS)}")
    print("=" * 62)

    all_results = []
    for scenario in SCENARIOS:
        result = run_scenario(scenario, payload)
        all_results.append(result)
        time.sleep(1.0)  # Brief pause between scenarios

    print_comparison_table(all_results)

    report_path = os.path.join("logs", f"simulation_report_{int(time.time())}.json")
    save_report(all_results, report_path)


if __name__ == "__main__":
    main()
