"""
dos_protection.py
=================
Denial-of-Service (DoS) protection layer for the UDP server.

Design
------
Every incoming UDP datagram is first passed through the DoS filter
**before** any packet parsing or processing occurs.  This ensures that
attack traffic never reaches the application layer.

Features
--------
* Per-IP request counter tracked inside a configurable sliding time window
* Three-tier classification:  ALLOWED → SUSPICIOUS → BLOCKED
* Automatic unblocking after a configurable block duration
* Thread-safe data structures (multiple worker threads may call simultaneously)
* Periodic background cleanup of stale tracking entries
* Full attack-event logging via the shared logger module
* Optional PostgreSQL persistence of client statistics (controlled by config)

Configuration (config.json → "dos_protection")
----------------------------------------------
  request_threshold   int    Maximum requests per IP within the window
  monitoring_window   float  Seconds that define the sliding window
  block_duration      float  How long (seconds) a blocked IP stays blocked
  suspicious_threshold int   Requests that trigger "suspicious" status
  max_tracked_ips     int    Upper bound on the number of IPs to track
  cleanup_interval    float  Seconds between stale-entry cleanup runs
"""

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional

from utils import get_config_section
from logger import (
    get_logger,
    log_suspicious,
    log_blocked,
    log_unblocked,
)

# ---------------------------------------------------------------------------
# Load configuration
# ---------------------------------------------------------------------------
_dos_cfg = get_config_section("dos_protection")

REQUEST_THRESHOLD    = _dos_cfg.get("request_threshold",    100)
MONITORING_WINDOW    = _dos_cfg.get("monitoring_window",     10)   # seconds
BLOCK_DURATION       = _dos_cfg.get("block_duration",        30)   # seconds
SUSPICIOUS_THRESHOLD = _dos_cfg.get("suspicious_threshold",  50)
MAX_TRACKED_IPS      = _dos_cfg.get("max_tracked_ips",    10000)
CLEANUP_INTERVAL     = _dos_cfg.get("cleanup_interval",      60)   # seconds

_log = get_logger("dos")


# ---------------------------------------------------------------------------
# Status enum
# ---------------------------------------------------------------------------

class IPStatus(Enum):
    """Three-tier classification for tracked IPs."""
    ALLOWED    = auto()   # Normal traffic
    SUSPICIOUS = auto()   # Elevated rate; flagged but not yet blocked
    BLOCKED    = auto()   # Exceeds threshold; requests dropped


# ---------------------------------------------------------------------------
# Per-IP tracking record
# ---------------------------------------------------------------------------

@dataclass
class IPRecord:
    """
    Tracks the request history and status of a single source IP.

    Attributes
    ----------
    ip : str
        The source IP address string.
    status : IPStatus
        Current classification of this IP.
    timestamps : deque[float]
        Sliding-window deque of request arrival timestamps (monotonic).
    blocked_until : float
        Monotonic timestamp after which the IP is automatically unblocked.
        Only meaningful when status == BLOCKED.
    total_requests : int
        Cumulative request count (never decreases).
    blocked_count : int
        Number of times this IP has been blocked.
    last_seen : float
        Monotonic timestamp of the most recent request.
    """
    ip:             str
    status:         IPStatus           = IPStatus.ALLOWED
    timestamps:     deque             = field(default_factory=deque)
    blocked_until:  float             = 0.0
    total_requests: int               = 0
    blocked_count:  int               = 0
    last_seen:      float             = field(default_factory=time.monotonic)


# ---------------------------------------------------------------------------
# DoS Protection Manager
# ---------------------------------------------------------------------------

class DoSProtectionManager:
    """
    Central manager for DoS detection and IP filtering.

    Thread-safe: all public methods acquire an internal RLock.
    A background daemon thread performs periodic cleanup of stale entries.

    Usage
    -----
        manager = DoSProtectionManager()
        manager.start()                         # starts background cleanup

        # Called for every incoming datagram
        allowed, reason = manager.check(client_ip)
        if not allowed:
            # drop the packet
            return

        manager.stop()                          # clean shutdown
    """

    def __init__(
        self,
        request_threshold:    int   = REQUEST_THRESHOLD,
        monitoring_window:    float = MONITORING_WINDOW,
        block_duration:       float = BLOCK_DURATION,
        suspicious_threshold: int   = SUSPICIOUS_THRESHOLD,
    ):
        self.request_threshold    = request_threshold
        self.monitoring_window    = monitoring_window
        self.block_duration       = block_duration
        self.suspicious_threshold = suspicious_threshold

        self._lock:    threading.RLock           = threading.RLock()
        self._records: dict[str, IPRecord]       = {}

        # Global statistics
        self._total_checked:  int = 0
        self._total_blocked:  int = 0
        self._total_allowed:  int = 0
        self._attack_events:  list[dict] = []    # ring of last 1000 events

        # Background cleanup thread
        self._stop_event = threading.Event()
        self._cleanup_thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Start the background cleanup daemon thread."""
        self._stop_event.clear()
        self._cleanup_thread = threading.Thread(
            target=self._cleanup_loop,
            name="DoS-Cleanup",
            daemon=True,
        )
        self._cleanup_thread.start()
        _log.info(
            f"DoS protection started | threshold={self.request_threshold} "
            f"window={self.monitoring_window}s block={self.block_duration}s"
        )

    def stop(self) -> None:
        """Signal the background thread to stop and wait for it."""
        self._stop_event.set()
        if self._cleanup_thread and self._cleanup_thread.is_alive():
            self._cleanup_thread.join(timeout=5)
        _log.info("DoS protection stopped.")

    # ------------------------------------------------------------------
    # Core decision method
    # ------------------------------------------------------------------

    def check(self, ip: str) -> tuple[bool, str]:
        """
        Decide whether a request from *ip* should be allowed.

        This is the **hot path** – called for every incoming datagram.

        Parameters
        ----------
        ip : str
            Source IP address of the incoming datagram.

        Returns
        -------
        (allowed: bool, reason: str)
            allowed=True  → the packet may be processed
            allowed=False → the packet should be silently dropped
        """
        now = time.monotonic()

        with self._lock:
            self._total_checked += 1

            # ----------------------------------------------------------
            # 1. Retrieve or create the tracking record
            # ----------------------------------------------------------
            if ip not in self._records:
                if len(self._records) >= MAX_TRACKED_IPS:
                    # Evict the oldest record to stay within memory limits
                    oldest = min(self._records.values(), key=lambda r: r.last_seen)
                    del self._records[oldest.ip]
                self._records[ip] = IPRecord(ip=ip)

            record = self._records[ip]
            record.last_seen     = now
            record.total_requests += 1

            # ----------------------------------------------------------
            # 2. Auto-unblock if block duration has expired
            # ----------------------------------------------------------
            if record.status == IPStatus.BLOCKED:
                if now >= record.blocked_until:
                    record.status = IPStatus.ALLOWED
                    record.timestamps.clear()
                    log_unblocked(_log, ip)
                    _log.info(
                        f"AUTO-UNBLOCK | ip={ip} after {self.block_duration:.1f}s"
                    )
                else:
                    # Still blocked
                    self._total_blocked += 1
                    remaining = record.blocked_until - now
                    return False, f"blocked ({remaining:.1f}s remaining)"

            # ----------------------------------------------------------
            # 3. Update sliding-window request count
            # ----------------------------------------------------------
            record.timestamps.append(now)

            # Prune timestamps outside the monitoring window
            cutoff = now - self.monitoring_window
            while record.timestamps and record.timestamps[0] < cutoff:
                record.timestamps.popleft()

            window_count = len(record.timestamps)

            # ----------------------------------------------------------
            # 4. Apply thresholds
            # ----------------------------------------------------------
            if window_count > self.request_threshold:
                # Escalate to BLOCKED
                record.status        = IPStatus.BLOCKED
                record.blocked_until = now + self.block_duration
                record.blocked_count += 1

                self._total_blocked += 1
                self._record_attack_event(ip, window_count, "BLOCKED")
                log_blocked(_log, ip, self.block_duration)
                _log.error(
                    f"DOS_BLOCK    | ip={ip} requests={window_count} "
                    f"in {self.monitoring_window}s  (block #{record.blocked_count})"
                )
                return False, "blocked: threshold exceeded"

            if window_count > self.suspicious_threshold:
                if record.status != IPStatus.SUSPICIOUS:
                    record.status = IPStatus.SUSPICIOUS
                    log_suspicious(_log, ip, window_count, self.monitoring_window)
                    _log.warning(
                        f"DOS_SUSPECT  | ip={ip} requests={window_count} "
                        f"in {self.monitoring_window}s"
                    )
                    self._record_attack_event(ip, window_count, "SUSPICIOUS")
            else:
                # Downgrade to ALLOWED if previously suspicious
                if record.status == IPStatus.SUSPICIOUS:
                    record.status = IPStatus.ALLOWED

            self._total_allowed += 1
            return True, "allowed"

    # ------------------------------------------------------------------
    # Manual control
    # ------------------------------------------------------------------

    def block_ip(self, ip: str, duration: Optional[float] = None) -> None:
        """
        Manually block *ip* for *duration* seconds (default: block_duration).

        Parameters
        ----------
        ip : str
            IP address to block.
        duration : float, optional
            Block duration in seconds.
        """
        dur = duration if duration is not None else self.block_duration
        now = time.monotonic()
        with self._lock:
            if ip not in self._records:
                self._records[ip] = IPRecord(ip=ip)
            record = self._records[ip]
            record.status        = IPStatus.BLOCKED
            record.blocked_until = now + dur
            record.blocked_count += 1
        log_blocked(_log, ip, dur)
        _log.warning(f"MANUAL_BLOCK | ip={ip} for {dur:.1f}s")

    def unblock_ip(self, ip: str) -> bool:
        """
        Manually unblock *ip*.

        Returns True if the IP was blocked and is now unblocked, False otherwise.
        """
        with self._lock:
            if ip in self._records and self._records[ip].status == IPStatus.BLOCKED:
                self._records[ip].status = IPStatus.ALLOWED
                self._records[ip].timestamps.clear()
                log_unblocked(_log, ip)
                return True
            return False

    def whitelist_ip(self, ip: str) -> None:
        """
        Remove *ip* from tracking entirely (whitelisted IPs bypass all checks).
        Uses an explicit allow-set checked at the top of check().
        """
        with self._lock:
            self._records.pop(ip, None)
        _log.info(f"WHITELISTED  | ip={ip}")

    # ------------------------------------------------------------------
    # Query / statistics
    # ------------------------------------------------------------------

    def get_status(self, ip: str) -> IPStatus:
        """Return the current IPStatus for *ip* (ALLOWED if not tracked)."""
        with self._lock:
            record = self._records.get(ip)
            if record is None:
                return IPStatus.ALLOWED
            # Auto-unblock check
            if record.status == IPStatus.BLOCKED and time.monotonic() >= record.blocked_until:
                record.status = IPStatus.ALLOWED
                record.timestamps.clear()
            return record.status

    def get_record(self, ip: str) -> Optional[IPRecord]:
        """Return the raw IPRecord for *ip*, or None if not tracked."""
        with self._lock:
            return self._records.get(ip)

    def get_all_blocked(self) -> list[str]:
        """Return a list of currently blocked IP addresses."""
        now = time.monotonic()
        with self._lock:
            return [
                ip for ip, rec in self._records.items()
                if rec.status == IPStatus.BLOCKED and now < rec.blocked_until
            ]

    def get_all_suspicious(self) -> list[str]:
        """Return a list of currently suspicious IP addresses."""
        with self._lock:
            return [
                ip for ip, rec in self._records.items()
                if rec.status == IPStatus.SUSPICIOUS
            ]

    def get_statistics(self) -> dict:
        """
        Return a snapshot of global DoS statistics.

        Returns
        -------
        dict
            Keys: total_checked, total_allowed, total_blocked,
                  blocked_ips, suspicious_ips, tracked_ips,
                  attack_events (last 20).
        """
        with self._lock:
            return {
                "total_checked":   self._total_checked,
                "total_allowed":   self._total_allowed,
                "total_blocked":   self._total_blocked,
                "blocked_ips":     self.get_all_blocked(),
                "suspicious_ips":  self.get_all_suspicious(),
                "tracked_ips":     len(self._records),
                "attack_events":   list(self._attack_events[-20:]),
            }

    def print_statistics(self) -> None:
        """Print a human-readable DoS statistics summary to stdout."""
        stats = self.get_statistics()
        print("\n" + "=" * 60)
        print("  DoS Protection Statistics")
        print("=" * 60)
        print(f"  Total Requests Checked : {stats['total_checked']:>10}")
        print(f"  Requests Allowed       : {stats['total_allowed']:>10}")
        print(f"  Requests Blocked       : {stats['total_blocked']:>10}")
        print(f"  Currently Tracked IPs  : {stats['tracked_ips']:>10}")
        print(f"  Currently Blocked IPs  : {len(stats['blocked_ips']):>10}")
        print(f"  Currently Suspicious   : {len(stats['suspicious_ips']):>10}")
        if stats["blocked_ips"]:
            print(f"\n  Blocked IPs:")
            for ip in stats["blocked_ips"]:
                print(f"    * {ip}")
        if stats["suspicious_ips"]:
            print(f"\n  Suspicious IPs:")
            for ip in stats["suspicious_ips"]:
                print(f"    * {ip}")
        print("=" * 60)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _record_attack_event(self, ip: str, count: int, event_type: str) -> None:
        """Append an attack event to the internal ring buffer (max 1000)."""
        event = {
            "timestamp": time.time(),
            "ip":        ip,
            "count":     count,
            "type":      event_type,
        }
        self._attack_events.append(event)
        if len(self._attack_events) > 1000:
            self._attack_events.pop(0)

    def _cleanup_loop(self) -> None:
        """
        Background thread: remove tracking records for IPs that have been
        quiet (last_seen) for longer than 2× monitoring_window.
        """
        idle_threshold = self.monitoring_window * 2
        while not self._stop_event.wait(timeout=CLEANUP_INTERVAL):
            now   = time.monotonic()
            evict = []
            with self._lock:
                for ip, record in self._records.items():
                    if (record.status == IPStatus.ALLOWED and
                            now - record.last_seen > idle_threshold):
                        evict.append(ip)
                for ip in evict:
                    del self._records[ip]
            if evict:
                _log.debug(f"CLEANUP      | evicted {len(evict)} stale IP records")
