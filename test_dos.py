"""
test_dos.py
===========
Unit tests for the DoS protection module.

Tests
-----
* Normal traffic is allowed
* Suspicious threshold triggers WARNING status
* Block threshold triggers BLOCKED status
* Automatic unblocking after block_duration expires
* Manual block / unblock
* Statistics counters
* IP cleanup of stale records

Run
---
    python test_dos.py -v
    python -m pytest test_dos.py -v
"""

import time
import threading
import unittest

from dos_protection import DoSProtectionManager, IPStatus


# ---------------------------------------------------------------------------
# Helper factory – uses very small values so tests run fast
# ---------------------------------------------------------------------------

def make_mgr(
    threshold: int   = 10,
    window:    float = 1.0,
    block_dur: float = 0.3,
    suspicious:int   = 5,
) -> DoSProtectionManager:
    """Return a DoSProtectionManager configured for fast unit-test runs."""
    mgr = DoSProtectionManager(
        request_threshold=threshold,
        monitoring_window=window,
        block_duration=block_dur,
        suspicious_threshold=suspicious,
    )
    return mgr


# ---------------------------------------------------------------------------
# Test cases
# ---------------------------------------------------------------------------

class TestNormalTraffic(unittest.TestCase):
    """IPs below the threshold should always be allowed."""

    def setUp(self):
        self.mgr = make_mgr(threshold=10, suspicious=5)

    def test_single_request_allowed(self):
        allowed, reason = self.mgr.check("10.0.0.1")
        self.assertTrue(allowed)
        self.assertIn("allowed", reason)

    def test_below_threshold_allowed(self):
        for _ in range(4):
            allowed, _ = self.mgr.check("10.0.0.2")
            self.assertTrue(allowed)

    def test_status_allowed(self):
        self.mgr.check("10.0.0.3")
        self.assertEqual(self.mgr.get_status("10.0.0.3"), IPStatus.ALLOWED)

    def test_unknown_ip_is_allowed(self):
        status = self.mgr.get_status("1.2.3.4")
        self.assertEqual(status, IPStatus.ALLOWED)


class TestSuspiciousThreshold(unittest.TestCase):
    """IPs above suspicious_threshold but below request_threshold → SUSPICIOUS."""

    def setUp(self):
        self.mgr = make_mgr(threshold=20, suspicious=5)

    def test_exceeds_suspicious(self):
        ip = "192.168.1.10"
        for i in range(7):
            self.mgr.check(ip)

        status = self.mgr.get_status(ip)
        self.assertEqual(status, IPStatus.SUSPICIOUS)

    def test_suspicious_still_allowed(self):
        ip = "192.168.1.11"
        results = []
        for _ in range(7):
            allowed, _ = self.mgr.check(ip)
            results.append(allowed)
        # All should be allowed even if suspicious
        self.assertTrue(all(results))


class TestBlockThreshold(unittest.TestCase):
    """IPs above request_threshold should be blocked."""

    def setUp(self):
        self.mgr = make_mgr(threshold=5, suspicious=3, block_dur=0.5)

    def test_blocked_after_threshold(self):
        ip = "10.10.10.1"
        for _ in range(6):
            self.mgr.check(ip)

        status = self.mgr.get_status(ip)
        self.assertEqual(status, IPStatus.BLOCKED)

    def test_blocked_request_returns_false(self):
        ip = "10.10.10.2"
        for _ in range(6):
            self.mgr.check(ip)

        # Next request should be blocked
        allowed, reason = self.mgr.check(ip)
        self.assertFalse(allowed)
        self.assertIn("block", reason)

    def test_ip_appears_in_blocked_list(self):
        ip = "10.10.10.3"
        for _ in range(6):
            self.mgr.check(ip)

        blocked = self.mgr.get_all_blocked()
        self.assertIn(ip, blocked)


class TestAutoUnblock(unittest.TestCase):
    """Blocked IPs should auto-unblock after block_duration expires."""

    def test_auto_unblock(self):
        mgr = make_mgr(threshold=3, block_dur=0.2)
        ip  = "172.16.0.1"

        for _ in range(4):
            mgr.check(ip)

        self.assertEqual(mgr.get_status(ip), IPStatus.BLOCKED)

        # Wait for block duration to expire
        time.sleep(0.3)

        # Next check should auto-unblock
        allowed, _ = mgr.check(ip)
        self.assertTrue(allowed)
        self.assertEqual(mgr.get_status(ip), IPStatus.ALLOWED)


class TestManualControl(unittest.TestCase):
    """Manual block and unblock operations."""

    def setUp(self):
        self.mgr = make_mgr()

    def test_manual_block(self):
        ip = "203.0.113.1"
        self.mgr.block_ip(ip, duration=60.0)

        status = self.mgr.get_status(ip)
        self.assertEqual(status, IPStatus.BLOCKED)

        allowed, reason = self.mgr.check(ip)
        self.assertFalse(allowed)

    def test_manual_unblock(self):
        ip = "203.0.113.2"
        self.mgr.block_ip(ip, duration=60.0)
        result = self.mgr.unblock_ip(ip)

        self.assertTrue(result)
        self.assertEqual(self.mgr.get_status(ip), IPStatus.ALLOWED)

    def test_unblock_not_blocked(self):
        result = self.mgr.unblock_ip("99.99.99.99")
        self.assertFalse(result)


class TestStatistics(unittest.TestCase):
    """Statistics counters should update correctly."""

    def setUp(self):
        self.mgr = make_mgr(threshold=5, suspicious=3)

    def test_total_checked_increments(self):
        ip = "10.1.1.1"
        for _ in range(3):
            self.mgr.check(ip)

        stats = self.mgr.get_statistics()
        self.assertGreaterEqual(stats["total_checked"], 3)

    def test_total_blocked_increments(self):
        ip = "10.1.1.2"
        for _ in range(6):
            self.mgr.check(ip)

        stats = self.mgr.get_statistics()
        # At least 1 blocked count (the packet that pushed it over)
        self.assertGreaterEqual(stats["total_blocked"], 1)

    def test_tracked_ips_count(self):
        ips = [f"10.2.{i}.1" for i in range(5)]
        for ip in ips:
            self.mgr.check(ip)

        stats = self.mgr.get_statistics()
        self.assertGreaterEqual(stats["tracked_ips"], 5)

    def test_attack_events_populated(self):
        ip = "10.3.1.1"
        for _ in range(6):
            self.mgr.check(ip)

        stats = self.mgr.get_statistics()
        self.assertGreater(len(stats["attack_events"]), 0)


class TestMultipleIPs(unittest.TestCase):
    """Ensure per-IP isolation: blocking one IP does not affect others."""

    def test_isolation(self):
        mgr     = make_mgr(threshold=5)
        bad_ip  = "192.0.2.1"
        good_ip = "192.0.2.2"

        # Flood bad_ip
        for _ in range(6):
            mgr.check(bad_ip)

        # good_ip should still be allowed
        allowed, _ = mgr.check(good_ip)
        self.assertTrue(allowed)
        self.assertEqual(mgr.get_status(bad_ip),  IPStatus.BLOCKED)
        self.assertEqual(mgr.get_status(good_ip), IPStatus.ALLOWED)


class TestConcurrentAccess(unittest.TestCase):
    """Thread-safety: concurrent calls must not raise or corrupt state."""

    def test_concurrent_checks(self):
        mgr     = make_mgr(threshold=1000)
        results = []
        lock    = threading.Lock()

        def worker(ip: str, count: int):
            for _ in range(count):
                ok, _ = mgr.check(ip)
                with lock:
                    results.append(ok)

        threads = [
            threading.Thread(target=worker, args=(f"10.0.{i}.1", 20))
            for i in range(10)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # No exceptions raised; all results should be bool
        self.assertTrue(all(isinstance(r, bool) for r in results))
        self.assertEqual(len(results), 200)


class TestSlidingWindow(unittest.TestCase):
    """
    The window should only count requests within the monitoring window.
    Old requests should slide out.
    """

    def test_old_requests_expire(self):
        mgr = make_mgr(threshold=5, suspicious=3, window=0.3)
        ip  = "10.4.0.1"

        # Send 4 requests (below threshold)
        for _ in range(4):
            mgr.check(ip)

        # Wait for the monitoring window to expire
        time.sleep(0.4)

        # Now send 4 more – old ones have expired so we're still below threshold
        for _ in range(4):
            allowed, _ = mgr.check(ip)
            self.assertTrue(allowed)

        # Should still be ALLOWED (window slid, old count gone)
        self.assertNotEqual(mgr.get_status(ip), IPStatus.BLOCKED)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    unittest.main(verbosity=2)
