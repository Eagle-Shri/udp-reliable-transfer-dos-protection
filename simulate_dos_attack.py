"""
simulate_dos_attack.py
======================
DoS attack simulation script.

Launches multiple threads that rapidly send UDP datagrams to the server,
simulating a Denial-of-Service flood.  The DoS protection layer should
detect and block the attacking IPs while allowing legitimate traffic to
continue.

Usage
-----
    # 1. Start the server in one terminal
    python server.py

    # 2. Run the simulation in another terminal
    python simulate_dos_attack.py
    python simulate_dos_attack.py --attackers 5 --rate 300 --duration 15
    python simulate_dos_attack.py --legitimate 2   # also sends legit traffic

Configuration options
---------------------
  --host        Server host (default: 127.0.0.1)
  --port        Server port (default: 9999)
  --attackers   Number of attacker threads (default: 3)
  --rate        Requests per second per attacker (default: 200)
  --duration    Attack duration in seconds (default: 10)
  --legitimate  Number of concurrent legitimate-client threads (default: 1)
"""

import argparse
import random
import socket
import struct
import threading
import time

from protocol import PacketFactory, PacketType
from utils import get_config_section

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
_srv = get_config_section("server")
DEFAULT_HOST = _srv.get("host", "127.0.0.1")
DEFAULT_PORT = _srv.get("port", 9999)


# ---------------------------------------------------------------------------
# Result accumulators (shared across threads)
# ---------------------------------------------------------------------------

class _Counter:
    def __init__(self):
        self._v    = 0
        self._lock = threading.Lock()

    def inc(self, n: int = 1):
        with self._lock:
            self._v += n

    @property
    def value(self) -> int:
        with self._lock:
            return self._v


_sent_total    = _Counter()
_blocked_total = _Counter()  # We'll check server-side logs for real blocks


# ---------------------------------------------------------------------------
# Attacker thread
# ---------------------------------------------------------------------------

def attacker(ip_suffix: int, host: str, port: int,
             rate: float, duration: float) -> None:
    """
    Simulate one attacker with a spoofed source (identified by thread).

    Note: UDP sockets on a local machine will still use 127.0.0.1 as the
    source.  The DoS protection will see the real source IP.
    In a real multi-machine scenario, each thread represents a different
    compromised host.
    """
    fake_ip = f"10.0.{random.randint(0, 255)}.{ip_suffix}"
    sock    = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.1)

    interval   = 1.0 / rate if rate > 0 else 0
    start_time = time.monotonic()
    count      = 0

    print(f"[Attacker-{ip_suffix}] Started (simulated IP: {fake_ip}, rate={rate}/s)")

    while time.monotonic() - start_time < duration:
        # Build a simple DATA packet (minimal; DoS filter acts on raw datagrams)
        msg_uuid = f"dos-attack-{ip_suffix:03d}"
        pkt      = PacketFactory.data_packet(
            seq=count,
            msg_uuid=msg_uuid,
            total=9999,
            payload=b"ATTACK_PAYLOAD" * 4,
        )
        try:
            sock.sendto(pkt.to_bytes(), (host, port))
            _sent_total.inc()
            count += 1
        except Exception:
            pass

        if interval > 0:
            time.sleep(interval)

    sock.close()
    print(f"[Attacker-{ip_suffix}] Done. Sent {count} packets.")


# ---------------------------------------------------------------------------
# Legitimate client thread
# ---------------------------------------------------------------------------

def legitimate_client(client_id: int, host: str, port: int,
                      duration: float) -> None:
    """
    Simulate a legitimate client that sends one message every 2 seconds.

    Reports whether messages were delivered or blocked.
    """
    import sys
    import os
    sys.path.insert(0, os.path.dirname(__file__))

    from client import UDPClient

    client = UDPClient(server_host=host, server_port=port)
    if not client.connect():
        print(f"[Legit-{client_id}] Could not connect to server.")
        return

    start_time = time.monotonic()
    msg_count  = 0

    while time.monotonic() - start_time < duration:
        msg      = f"Legitimate message #{msg_count} from client {client_id}"
        result   = client.send_message(msg)
        status   = "[Success]" if result.success else "[Failed]"
        print(
            f"[Legit-{client_id}] {status} msg={msg_count} "
            f"PDR={result.pdr():.0%} retx={result.retransmissions}"
        )
        msg_count += 1
        time.sleep(2.0)

    client.disconnect()
    print(f"[Legit-{client_id}] Done. Sent {msg_count} messages.")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="UDP DoS Attack Simulator")
    p.add_argument("--host",       default=DEFAULT_HOST, help="Server host")
    p.add_argument("--port",       type=int, default=DEFAULT_PORT)
    p.add_argument("--attackers",  type=int, default=3,   help="Number of attack threads")
    p.add_argument("--rate",       type=float, default=200, help="Packets/sec per attacker")
    p.add_argument("--duration",   type=float, default=10,  help="Attack duration (seconds)")
    p.add_argument("--legitimate", type=int, default=1,   help="Number of legitimate client threads")
    return p.parse_args()


def main() -> None:
    args = parse_args()

    print("\n" + "=" * 62)
    print("  DoS Attack Simulation")
    print("=" * 62)
    print(f"  Target          : {args.host}:{args.port}")
    print(f"  Attacker threads: {args.attackers}")
    print(f"  Attack rate     : {args.rate:.0f} pkt/s each")
    print(f"  Duration        : {args.duration:.0f}s")
    print(f"  Legit clients   : {args.legitimate}")
    print("=" * 62 + "\n")

    threads: list[threading.Thread] = []

    # Start attackers
    for i in range(args.attackers):
        t = threading.Thread(
            target=attacker,
            args=(i + 1, args.host, args.port, args.rate, args.duration),
            name=f"Attacker-{i+1}",
            daemon=True,
        )
        threads.append(t)

    # Start legitimate clients
    for j in range(args.legitimate):
        t = threading.Thread(
            target=legitimate_client,
            args=(j + 1, args.host, args.port, args.duration + 2),
            name=f"Legit-{j+1}",
            daemon=False,
        )
        threads.append(t)

    start = time.time()
    for t in threads:
        t.start()

    # Wait for all threads
    for t in threads:
        t.join(timeout=args.duration + 30)

    elapsed = time.time() - start
    print(f"\n[Simulation] Complete in {elapsed:.1f}s")
    print(f"[Simulation] Total attack packets sent: {_sent_total.value}")
    print("[Simulation] Check server logs for DoS block events.")


if __name__ == "__main__":
    main()
