"""
metrics.py
==========
Performance metrics collection and reporting for the UDP protocol system.

Tracks
------
* Packets sent / received / lost / duplicated / out-of-order
* ACKs sent / received
* Retransmissions
* Bytes transferred
* Latency samples (RTT per packet)
* DoS-blocked request count
* Per-session statistics

Computed Metrics
----------------
* Packet Delivery Ratio (PDR)     = received / sent
* Retransmission Ratio            = retransmissions / sent
* Average RTT (ms)
* Throughput (KB/s)
* Packet Loss Rate                = 1 − PDR

Usage
-----
    from metrics import MetricsCollector
    m = MetricsCollector()
    m.record_sent(seq=1, size=512)
    m.record_received(seq=1, size=512, rtt_ms=12.4)
    m.record_retransmission(seq=1)
    report = m.get_report()
    m.print_report()
"""

import time
import threading
import json
import os
from dataclasses import dataclass, field
from typing import Optional

from logger import get_logger
from utils import get_config_section, wall_clock, format_bytes, format_duration

_log     = get_logger("metrics")
_met_cfg = get_config_section("metrics")
REPORT_INTERVAL = _met_cfg.get("report_interval", 30)


# ---------------------------------------------------------------------------
# Per-session metrics
# ---------------------------------------------------------------------------

@dataclass
class SessionMetrics:
    """
    Holds performance data for a single transfer session (identified by
    *msg_uuid*).
    """
    msg_uuid:        str
    start_time:      float = field(default_factory=time.monotonic)
    end_time:        float = 0.0
    total_packets:   int   = 0        # expected fragments (from SYN)

    packets_sent:    int   = 0
    packets_received:int   = 0
    bytes_sent:      int   = 0
    bytes_received:  int   = 0

    acks_sent:       int   = 0
    acks_received:   int   = 0

    retransmissions: int   = 0
    packets_lost:    int   = 0
    duplicates:      int   = 0
    out_of_order:    int   = 0

    rtt_samples:     list  = field(default_factory=list)   # ms values

    blocked_requests:int   = 0

    # Simulation counters
    simulated_loss:  int   = 0
    simulated_delay: int   = 0

    def duration(self) -> float:
        """Return the session duration in seconds."""
        end = self.end_time if self.end_time else time.monotonic()
        return max(end - self.start_time, 0.001)

    def pdr(self) -> float:
        """Packet Delivery Ratio (0.0 – 100.0)."""
        delivered = max(self.acks_received, self.packets_received)
        failed = self.packets_lost
        total = delivered + failed
        if total == 0:
            return 0.0
        return (delivered / total) * 100.0

    def loss_rate(self) -> float:
        """Packet Loss Rate (0.0 – 100.0)."""
        delivered = max(self.acks_received, self.packets_received)
        failed = self.packets_lost
        total = delivered + failed
        if total == 0:
            return 0.0
        return (failed / total) * 100.0

    def retransmission_ratio(self) -> float:
        """Retransmission Ratio relative to total packets sent."""
        if self.packets_sent == 0:
            return 0.0
        return self.retransmissions / self.packets_sent

    def avg_rtt_ms(self) -> float:
        """Average round-trip time in milliseconds."""
        if not self.rtt_samples:
            return 0.0
        return sum(self.rtt_samples) / len(self.rtt_samples)

    def throughput_kbps(self) -> float:
        """Throughput in kilobytes per second."""
        dur = self.duration()
        return (self.bytes_received / 1024) / dur if dur > 0 else 0.0

    def to_dict(self) -> dict:
        delivered = max(self.acks_received, self.packets_received)
        failed = self.packets_lost
        total_attempted = delivered + failed
        return {
            "msg_uuid":            self.msg_uuid,
            "duration_s":          round(self.duration(), 3),
            "total_packets":       self.total_packets,
            "total_packets_attempted": total_attempted,
            "delivered_packets":   delivered,
            "failed_packets":      failed,
            "packets_sent":        self.packets_sent,
            "packets_received":    self.packets_received,
            "bytes_sent":          self.bytes_sent,
            "bytes_received":      self.bytes_received,
            "acks_sent":           self.acks_sent,
            "acks_received":       self.acks_received,
            "retransmissions":     self.retransmissions,
            "packets_lost":        self.packets_lost,
            "duplicates":          self.duplicates,
            "out_of_order":        self.out_of_order,
            "pdr":                 round(self.pdr(), 4),
            "loss_rate":           round(self.loss_rate(), 4),
            "retx_ratio":          round(self.retransmission_ratio(), 4),
            "avg_rtt_ms":          round(self.avg_rtt_ms(), 2),
            "throughput_kbps":     round(self.throughput_kbps(), 2),
            "blocked_requests":    self.blocked_requests,
        }


# ---------------------------------------------------------------------------
# Global metrics collector
# ---------------------------------------------------------------------------

class MetricsCollector:
    """
    Thread-safe global metrics collector.

    Maintains:
      - A per-session SessionMetrics object (keyed by msg_uuid)
      - Aggregated totals across all sessions
      - A history of completed session reports (for the final summary)

    Usage
    -----
        collector = MetricsCollector()
        collector.start_session("uuid-001", total_packets=50)
        collector.record_sent("uuid-001", seq=0, size=512)
        ...
        collector.end_session("uuid-001")
        collector.print_report()
    """

    def __init__(self):
        self._lock     = threading.Lock()
        self._sessions: dict[str, SessionMetrics] = {}
        self._history:  list[dict] = []

        # Aggregated globals
        self._agg = SessionMetrics(msg_uuid="__global__")

    # ------------------------------------------------------------------
    # Session lifecycle
    # ------------------------------------------------------------------

    def start_session(self, msg_uuid: str, total_packets: int = 0) -> None:
        """Register a new transfer session."""
        with self._lock:
            if msg_uuid not in self._sessions:
                self._sessions[msg_uuid] = SessionMetrics(
                    msg_uuid=msg_uuid,
                    total_packets=total_packets,
                )
                self._agg.total_packets += total_packets
        _log.debug(f"SESSION_START | uuid={msg_uuid} total_pkts={total_packets}")

    def end_session(self, msg_uuid: str) -> Optional[SessionMetrics]:
        """
        Mark a session as complete.

        Moves the session from active to history and logs the final metrics.

        Returns the completed SessionMetrics or None if not found.
        """
        with self._lock:
            sess = self._sessions.pop(msg_uuid, None)
            if sess:
                sess.end_time = time.monotonic()
                self._history.append(sess.to_dict())
                _log.info(
                    f"SESSION_END  | uuid={msg_uuid} "
                    f"PDR={sess.pdr():.2f}% RTT={sess.avg_rtt_ms():.1f}ms "
                    f"throughput={sess.throughput_kbps():.1f}KB/s "
                    f"retx={sess.retransmissions}"
                )
        return sess

    # ------------------------------------------------------------------
    # Per-event recorders
    # ------------------------------------------------------------------

    def record_sent(self, msg_uuid: str, seq: int, size: int) -> None:
        """Record a packet being sent."""
        with self._lock:
            sess = self._sessions.get(msg_uuid)
            if sess:
                sess.packets_sent += 1
                sess.bytes_sent   += size
            self._agg.packets_sent += 1
            self._agg.bytes_sent   += size

    def record_received(self, msg_uuid: str, seq: int, size: int,
                        rtt_ms: float = 0.0) -> None:
        """Record a packet being successfully received and verified."""
        with self._lock:
            sess = self._sessions.get(msg_uuid)
            if sess:
                sess.packets_received += 1
                sess.bytes_received   += size
                if rtt_ms > 0:
                    sess.rtt_samples.append(rtt_ms)
            self._agg.packets_received += 1
            self._agg.bytes_received   += size
            if rtt_ms > 0:
                self._agg.rtt_samples.append(rtt_ms)

    def record_ack_sent(self, msg_uuid: str) -> None:
        """Record an ACK being sent (server side)."""
        with self._lock:
            sess = self._sessions.get(msg_uuid)
            if sess:
                sess.acks_sent += 1
            self._agg.acks_sent += 1

    def record_ack_received(self, msg_uuid: str, rtt_ms: float = 0.0) -> None:
        """Record an ACK being received (client side)."""
        with self._lock:
            sess = self._sessions.get(msg_uuid)
            if sess:
                sess.acks_received += 1
                if rtt_ms > 0:
                    sess.rtt_samples.append(rtt_ms)
            self._agg.acks_received += 1

    def record_retransmission(self, msg_uuid: str, seq: int) -> None:
        """Record a packet retransmission."""
        with self._lock:
            sess = self._sessions.get(msg_uuid)
            if sess:
                sess.retransmissions += 1
            self._agg.retransmissions += 1

    def record_loss(self, msg_uuid: str, seq: int) -> None:
        """Record a detected packet loss (exceeded max retransmissions)."""
        with self._lock:
            sess = self._sessions.get(msg_uuid)
            if sess:
                sess.packets_lost += 1
            self._agg.packets_lost += 1

    def record_duplicate(self, msg_uuid: str, seq: int) -> None:
        """Record a duplicate packet received."""
        with self._lock:
            sess = self._sessions.get(msg_uuid)
            if sess:
                sess.duplicates += 1
            self._agg.duplicates += 1

    def record_out_of_order(self, msg_uuid: str, seq: int) -> None:
        """Record an out-of-order packet."""
        with self._lock:
            sess = self._sessions.get(msg_uuid)
            if sess:
                sess.out_of_order += 1
            self._agg.out_of_order += 1

    def record_blocked(self, msg_uuid: str = "__global__") -> None:
        """Record a DoS-blocked request."""
        with self._lock:
            sess = self._sessions.get(msg_uuid)
            if sess:
                sess.blocked_requests += 1
            self._agg.blocked_requests += 1

    def record_simulated_loss(self, msg_uuid: str) -> None:
        """Record a packet intentionally dropped by the simulation layer."""
        with self._lock:
            sess = self._sessions.get(msg_uuid)
            if sess:
                sess.simulated_loss += 1
            self._agg.simulated_loss += 1

    def record_simulated_delay(self, msg_uuid: str) -> None:
        """Record an artificial delay injected by the simulation layer."""
        with self._lock:
            sess = self._sessions.get(msg_uuid)
            if sess:
                sess.simulated_delay += 1
            self._agg.simulated_delay += 1

    # ------------------------------------------------------------------
    # Reporting
    # ------------------------------------------------------------------

    def get_session_report(self, msg_uuid: str) -> Optional[dict]:
        """Return metrics dict for an active session, or None if not found."""
        with self._lock:
            sess = self._sessions.get(msg_uuid)
            return sess.to_dict() if sess else None

    def get_report(self) -> dict:
        """Return the aggregated (global) metrics dictionary."""
        with self._lock:
            return self._agg.to_dict()

    def get_history(self) -> list[dict]:
        """Return a list of completed session metric dicts."""
        with self._lock:
            return list(self._history)

    def print_report(self, msg_uuid: Optional[str] = None) -> None:
        """
        Print a formatted performance report to stdout.

        Parameters
        ----------
        msg_uuid : str, optional
            If provided, prints the session report; otherwise prints global.
        """
        if msg_uuid:
            with self._lock:
                sess = self._sessions.get(msg_uuid)
                data = sess.to_dict() if sess else None
        else:
            data = self.get_report()

        if not data:
            print("  No metrics available.")
            return

        print("\n" + "=" * 60)
        print(f"  Performance Metrics Report  [{wall_clock()}]")
        if msg_uuid:
            print(f"  Session: {msg_uuid}")
        print("=" * 60)
        print(f"  {'Total Packets Attempted':<30}: {data['total_packets_attempted']}")
        print(f"  {'Delivered Packets':<30}: {data['delivered_packets']}")
        print(f"  {'ACKs Received':<30}: {data['acks_received']}")
        print(f"  {'Failed Packets':<30}: {data['failed_packets']}")
        print(f"  {'Bytes Sent':<30}: {format_bytes(data['bytes_sent'])}")
        print(f"  {'Bytes Received':<30}: {format_bytes(data['bytes_received'])}")
        print(f"  {'ACKs Sent':<30}: {data['acks_sent']}")
        print(f"  {'Retransmissions':<30}: {data['retransmissions']}")
        print(f"  {'Duplicate Packets':<30}: {data['duplicates']}")
        print(f"  {'Out-of-Order Packets':<30}: {data['out_of_order']}")
        print(f"  {'DoS Blocked Requests':<30}: {data['blocked_requests']}")
        print("  " + "-" * 56)
        print(f"  {'Packet Delivery Ratio':<30}: {data['pdr']:.2f}%")
        print(f"  {'Packet Loss Rate':<30}: {data['loss_rate']:.2f}%")
        print(f"  {'Retransmission Ratio':<30}: {data['retx_ratio']:.2%}")
        print(f"  {'Average RTT':<30}: {data['avg_rtt_ms']:.2f} ms")
        print(f"  {'Throughput':<30}: {data['throughput_kbps']:.2f} KB/s")
        print(f"  {'Session Duration':<30}: {format_duration(data['duration_s'])}")
        print("=" * 60)

    def save_report(self, filepath: Optional[str] = None) -> str:
        """
        Save the metrics report as a JSON file.

        Parameters
        ----------
        filepath : str, optional
            Destination path. Defaults to logs/metrics_report_<timestamp>.json

        Returns
        -------
        str
            The actual file path written.
        """
        if filepath is None:
            ts = int(time.time())
            os.makedirs("logs", exist_ok=True)
            filepath = os.path.join("logs", f"metrics_report_{ts}.json")

        report = {
            "generated_at": wall_clock(),
            "global":       self.get_report(),
            "sessions":     self.get_history(),
        }

        with open(filepath, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)

        _log.info(f"Metrics report saved -> {filepath}")
        return filepath


# ---------------------------------------------------------------------------
# Module-level singleton (shared across server / client in the same process)
# ---------------------------------------------------------------------------
_default_collector: Optional[MetricsCollector] = None


def get_metrics() -> MetricsCollector:
    """Return (or create) the module-level singleton MetricsCollector."""
    global _default_collector
    if _default_collector is None:
        _default_collector = MetricsCollector()
    return _default_collector
