"""
test_protocol.py
================
Unit tests for the protocol module.

Tests
-----
* Packet serialisation / deserialisation round-trips
* Checksum verification (valid & corrupted payload)
* SendWindow ACK tracking and timeout detection
* ReceiveBuffer: fragment storage, duplicate detection, reassembly
* PacketFactory helpers produce correct packet types
* Edge cases: empty payload, max-size payload, malformed datagrams

Run
---
    python test_protocol.py -v
    python -m pytest test_protocol.py -v
"""

import struct
import time
import threading
import unittest

from protocol import (
    Packet, PacketType, PacketFlags, PacketFactory, PacketParser,
    SendWindow, ReceiveBuffer, HEADER_SIZE, MAX_PAYLOAD, MAGIC, VERSION,
)
from utils import compute_checksum, verify_checksum, chunk_data


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_data_pkt(seq: int = 0, payload: bytes = b"hello",
                  msg_uuid: str = "test-uuid-0001") -> Packet:
    """Return a DATA packet with the given parameters."""
    return PacketFactory.data_packet(
        seq=seq, msg_uuid=msg_uuid, total=1, payload=payload
    )


# ---------------------------------------------------------------------------
# Test suite: Checksum
# ---------------------------------------------------------------------------

class TestChecksum(unittest.TestCase):
    """Tests for CRC-32 checksum computation and validation."""

    def test_zero_bytes(self):
        cs = compute_checksum(b"")
        self.assertIsInstance(cs, int)

    def test_known_value(self):
        cs = compute_checksum(b"hello world")
        self.assertEqual(cs, compute_checksum(b"hello world"))

    def test_verify_valid(self):
        data = b"The quick brown fox jumps over the lazy dog"
        cs   = compute_checksum(data)
        self.assertTrue(verify_checksum(data, cs))

    def test_verify_invalid(self):
        data = b"original data"
        cs   = compute_checksum(data)
        self.assertFalse(verify_checksum(b"tampered data", cs))

    def test_non_negative(self):
        for s in [b"\x00", b"\xff" * 100, b"abc"]:
            self.assertGreaterEqual(compute_checksum(s), 0)

    def test_different_inputs_differ(self):
        cs1 = compute_checksum(b"aaa")
        cs2 = compute_checksum(b"aab")
        self.assertNotEqual(cs1, cs2)


# ---------------------------------------------------------------------------
# Test suite: Packet serialisation
# ---------------------------------------------------------------------------

class TestPacketSerialisation(unittest.TestCase):
    """Round-trip serialisation / deserialisation tests."""

    def test_data_packet_roundtrip(self):
        pkt = make_data_pkt(seq=42, payload=b"test payload")
        raw = pkt.to_bytes()
        pkt2 = PacketParser.from_bytes(raw)

        self.assertIsNotNone(pkt2)
        self.assertEqual(pkt2.pkt_type, PacketType.DATA)
        self.assertEqual(pkt2.seq_num,  42)
        self.assertEqual(pkt2.payload,  b"test payload")
        self.assertTrue(pkt2.verify())

    def test_ack_packet_roundtrip(self):
        pkt = PacketFactory.ack_packet(seq=7, msg_uuid="uuid-ack-test")
        raw = pkt.to_bytes()
        pkt2 = PacketParser.from_bytes(raw)

        self.assertIsNotNone(pkt2)
        self.assertEqual(pkt2.pkt_type, PacketType.ACK)
        self.assertEqual(pkt2.seq_num,  7)
        self.assertEqual(pkt2.payload,  b"")

    def test_syn_packet_roundtrip(self):
        pkt = PacketFactory.syn_packet("uuid-syn", total_packets=100)
        raw = pkt.to_bytes()
        pkt2 = PacketParser.from_bytes(raw)

        self.assertIsNotNone(pkt2)
        self.assertEqual(pkt2.pkt_type, PacketType.SYN)
        self.assertEqual(pkt2.total_packets, 100)

    def test_fin_packet_roundtrip(self):
        pkt = PacketFactory.fin_packet("uuid-fin")
        raw = pkt.to_bytes()
        pkt2 = PacketParser.from_bytes(raw)

        self.assertIsNotNone(pkt2)
        self.assertEqual(pkt2.pkt_type, PacketType.FIN)

    def test_error_packet_with_reason(self):
        pkt = PacketFactory.error_packet("uuid-err", "checksum_failure")
        raw = pkt.to_bytes()
        pkt2 = PacketParser.from_bytes(raw)

        self.assertIsNotNone(pkt2)
        self.assertEqual(pkt2.pkt_type, PacketType.ERROR)
        self.assertEqual(pkt2.payload.decode("utf-8"), "checksum_failure")

    def test_empty_payload(self):
        pkt = make_data_pkt(payload=b"")
        raw = pkt.to_bytes()
        pkt2 = PacketParser.from_bytes(raw)
        self.assertIsNotNone(pkt2)
        self.assertEqual(pkt2.payload, b"")

    def test_max_payload(self):
        payload = b"X" * MAX_PAYLOAD
        pkt = make_data_pkt(payload=payload)
        raw = pkt.to_bytes()
        pkt2 = PacketParser.from_bytes(raw)
        self.assertIsNotNone(pkt2)
        self.assertEqual(len(pkt2.payload), MAX_PAYLOAD)
        self.assertTrue(pkt2.verify())

    def test_oversized_payload_raises(self):
        payload = b"X" * (MAX_PAYLOAD + 1)
        pkt = make_data_pkt(payload=payload)
        with self.assertRaises(ValueError):
            pkt.to_bytes()

    def test_header_size_constant(self):
        """to_bytes() should produce at least HEADER_SIZE bytes."""
        pkt = make_data_pkt(payload=b"")
        raw = pkt.to_bytes()
        self.assertEqual(len(raw), HEADER_SIZE)

    def test_magic_number_in_wire(self):
        pkt = make_data_pkt(payload=b"magic test")
        raw = pkt.to_bytes()
        magic_in_wire = struct.unpack_from("!I", raw, 0)[0]
        self.assertEqual(magic_in_wire, MAGIC)

    def test_version_in_wire(self):
        pkt = make_data_pkt()
        raw = pkt.to_bytes()
        version_in_wire = struct.unpack_from("!B", raw, 4)[0]
        self.assertEqual(version_in_wire, VERSION)


# ---------------------------------------------------------------------------
# Test suite: PacketParser error handling
# ---------------------------------------------------------------------------

class TestPacketParser(unittest.TestCase):
    """Tests for malformed / truncated datagram handling."""

    def test_too_short(self):
        self.assertIsNone(PacketParser.from_bytes(b"\x00" * 10))

    def test_wrong_magic(self):
        pkt = make_data_pkt()
        raw = bytearray(pkt.to_bytes())
        raw[0] = 0xAA   # corrupt magic byte
        self.assertIsNone(PacketParser.from_bytes(bytes(raw)))

    def test_truncated_payload(self):
        pkt = make_data_pkt(payload=b"12345678")
        raw = pkt.to_bytes()[:-3]   # cut last 3 bytes
        result = PacketParser.from_bytes(raw)
        # Either None or fails verify – must not raise
        if result is not None:
            self.assertFalse(result.verify())

    def test_unknown_type_becomes_error(self):
        pkt = make_data_pkt()
        raw = bytearray(pkt.to_bytes())
        raw[5] = 0xAB   # Unknown type byte
        result = PacketParser.from_bytes(bytes(raw))
        if result:
            self.assertEqual(result.pkt_type, PacketType.ERROR)


# ---------------------------------------------------------------------------
# Test suite: Checksum-based integrity
# ---------------------------------------------------------------------------

class TestPacketIntegrity(unittest.TestCase):
    """Corrupted payload should fail verify()."""

    def test_corrupted_payload_fails_verify(self):
        pkt = make_data_pkt(payload=b"important data")
        raw = bytearray(pkt.to_bytes())
        # Flip a bit in the payload area (after HEADER_SIZE)
        raw[HEADER_SIZE + 3] ^= 0xFF
        pkt2 = PacketParser.from_bytes(bytes(raw))
        self.assertIsNotNone(pkt2)
        self.assertFalse(pkt2.verify())

    def test_valid_packet_passes_verify(self):
        pkt = make_data_pkt(payload=b"integrity test")
        raw = pkt.to_bytes()
        pkt2 = PacketParser.from_bytes(raw)
        self.assertTrue(pkt2.verify())


# ---------------------------------------------------------------------------
# Test suite: Packet flags
# ---------------------------------------------------------------------------

class TestPacketFlags(unittest.TestCase):
    def test_last_packet_flag(self):
        pkt = PacketFactory.data_packet(
            seq=9, msg_uuid="flag-test", total=10,
            payload=b"last", last=True
        )
        raw = pkt.to_bytes()
        pkt2 = PacketParser.from_bytes(raw)
        self.assertTrue(pkt2.is_last())

    def test_retransmit_flag(self):
        pkt = PacketFactory.data_packet(
            seq=3, msg_uuid="flag-test", total=10,
            payload=b"retx", retransmit=True
        )
        raw = pkt.to_bytes()
        pkt2 = PacketParser.from_bytes(raw)
        self.assertTrue(pkt2.is_retransmit())

    def test_no_flags(self):
        pkt = PacketFactory.data_packet(
            seq=0, msg_uuid="flag-test", total=1, payload=b"normal"
        )
        raw = pkt.to_bytes()
        pkt2 = PacketParser.from_bytes(raw)
        self.assertFalse(pkt2.is_last())
        self.assertFalse(pkt2.is_retransmit())


# ---------------------------------------------------------------------------
# Test suite: SendWindow
# ---------------------------------------------------------------------------

class TestSendWindow(unittest.TestCase):
    """Tests for the sliding-window ARQ send buffer."""

    def test_add_and_ack(self):
        win = SendWindow(window_size=4, timeout=0.5)
        win.add(0, b"pkt0")
        win.add(1, b"pkt1")
        self.assertEqual(win.in_flight(), 2)

        self.assertTrue(win.ack(0))
        self.assertEqual(win.in_flight(), 1)

        self.assertTrue(win.ack(1))
        self.assertTrue(win.is_empty())

    def test_ack_unknown_seq(self):
        win = SendWindow(window_size=4, timeout=0.5)
        self.assertFalse(win.ack(999))

    def test_window_full_blocks_briefly(self):
        """Adding beyond window_size should block until ACK frees a slot."""
        win = SendWindow(window_size=2, timeout=2.0)
        win.add(0, b"a")
        win.add(1, b"b")

        # Unblock by ACKing seq 0 after a short delay in another thread
        def ack_later():
            time.sleep(0.15)
            win.ack(0)

        t = threading.Thread(target=ack_later)
        t.start()

        t0 = time.monotonic()
        win.add(2, b"c")   # Should block ≈ 150ms
        elapsed = time.monotonic() - t0
        t.join()

        self.assertGreater(elapsed, 0.05)   # Was indeed blocked

    def test_expired_detection(self):
        win = SendWindow(window_size=4, timeout=0.05)   # 50ms timeout
        win.add(0, b"pkt")
        time.sleep(0.1)   # Wait for timeout

        expired = win.expired()
        self.assertEqual(len(expired), 1)
        seq, raw, retx = expired[0]
        self.assertEqual(seq, 0)
        self.assertEqual(retx, 1)   # First expiry → retx_count = 1

    def test_clear(self):
        win = SendWindow(window_size=4, timeout=1.0)
        win.add(0, b"a")
        win.add(1, b"b")
        win.clear()
        self.assertTrue(win.is_empty())


# ---------------------------------------------------------------------------
# Test suite: ReceiveBuffer
# ---------------------------------------------------------------------------

class TestReceiveBuffer(unittest.TestCase):
    """Tests for the receiver-side reassembly buffer."""

    def test_basic_reassembly(self):
        buf = ReceiveBuffer("uuid-001", total_packets=3)
        buf.add_fragment(0, b"Hello ")
        buf.add_fragment(1, b"World")
        buf.add_fragment(2, b"!")

        self.assertTrue(buf.is_complete())
        self.assertEqual(buf.reassemble(), b"Hello World!")

    def test_out_of_order_reassembly(self):
        buf = ReceiveBuffer("uuid-002", total_packets=4)
        buf.add_fragment(3, b"d")
        buf.add_fragment(1, b"b")
        buf.add_fragment(0, b"a")
        buf.add_fragment(2, b"c")

        self.assertTrue(buf.is_complete())
        self.assertEqual(buf.reassemble(), b"abcd")

    def test_duplicate_detection(self):
        buf = ReceiveBuffer("uuid-003", total_packets=2)
        r1 = buf.add_fragment(0, b"first")
        r2 = buf.add_fragment(0, b"first")   # Duplicate

        self.assertTrue(r1)
        self.assertFalse(r2)    # Duplicate returns False
        self.assertEqual(buf.received_count(), 1)

    def test_incomplete_reassembly_returns_none(self):
        buf = ReceiveBuffer("uuid-004", total_packets=3)
        buf.add_fragment(0, b"only one")
        self.assertFalse(buf.is_complete())
        self.assertIsNone(buf.reassemble())

    def test_missing_seqs(self):
        buf = ReceiveBuffer("uuid-005", total_packets=5)
        buf.add_fragment(0, b"a")
        buf.add_fragment(2, b"c")
        buf.add_fragment(4, b"e")

        missing = buf.missing_seqs()
        self.assertEqual(missing, [1, 3])

    def test_single_fragment(self):
        buf = ReceiveBuffer("uuid-006", total_packets=1)
        buf.add_fragment(0, b"single")
        self.assertTrue(buf.is_complete())
        self.assertEqual(buf.reassemble(), b"single")


# ---------------------------------------------------------------------------
# Test suite: chunk_data helper
# ---------------------------------------------------------------------------

class TestChunkData(unittest.TestCase):
    def test_even_chunks(self):
        data   = b"A" * 300
        chunks = chunk_data(data, 100)
        self.assertEqual(len(chunks), 3)
        for c in chunks:
            self.assertEqual(len(c), 100)

    def test_uneven_chunks(self):
        data   = b"X" * 250
        chunks = chunk_data(data, 100)
        self.assertEqual(len(chunks), 3)
        self.assertEqual(len(chunks[-1]), 50)

    def test_empty_data(self):
        self.assertEqual(chunk_data(b"", 100), [])

    def test_data_smaller_than_chunk(self):
        data   = b"tiny"
        chunks = chunk_data(data, 100)
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0], b"tiny")

    def test_reassembly_correctness(self):
        from utils import merge_chunks
        data   = b"Hello, World! " * 50
        chunks = chunk_data(data, 64)
        merged = merge_chunks(chunks)
        self.assertEqual(merged, data)


# ---------------------------------------------------------------------------
# Integration: Multi-fragment message
# ---------------------------------------------------------------------------

class TestMultiFragmentIntegration(unittest.TestCase):
    """
    End-to-end protocol test (no network):
    Fragment → serialise → parse → reassemble.
    """

    def test_large_message_roundtrip(self):
        message   = ("The quick brown fox jumps over the lazy dog. " * 100).encode()
        msg_uuid  = "integration-test-001"
        chunks    = chunk_data(message, MAX_PAYLOAD)
        total     = len(chunks)

        # Simulate sender
        wire_packets = []
        for seq, chunk in enumerate(chunks):
            pkt = PacketFactory.data_packet(
                seq=seq, msg_uuid=msg_uuid, total=total,
                payload=chunk, last=(seq == total - 1)
            )
            wire_packets.append(pkt.to_bytes())

        # Simulate receiver
        buf = ReceiveBuffer(msg_uuid, total)
        for raw in wire_packets:
            pkt = PacketParser.from_bytes(raw)
            self.assertIsNotNone(pkt)
            self.assertTrue(pkt.verify())
            buf.add_fragment(pkt.seq_num, pkt.payload)

        self.assertTrue(buf.is_complete())
        self.assertEqual(buf.reassemble(), message)

    def test_ooo_delivery_still_reassembles(self):
        import random
        message  = b"X" * (MAX_PAYLOAD * 5)
        msg_uuid = "ooo-test-001"
        chunks   = chunk_data(message, MAX_PAYLOAD)
        total    = len(chunks)

        wire_packets = [
            PacketFactory.data_packet(
                seq=i, msg_uuid=msg_uuid, total=total, payload=c
            ).to_bytes()
            for i, c in enumerate(chunks)
        ]

        # Shuffle delivery order
        shuffled = wire_packets[:]
        random.shuffle(shuffled)

        buf = ReceiveBuffer(msg_uuid, total)
        for raw in shuffled:
            pkt = PacketParser.from_bytes(raw)
            buf.add_fragment(pkt.seq_num, pkt.payload)

        self.assertTrue(buf.is_complete())
        self.assertEqual(buf.reassemble(), message)


# ---------------------------------------------------------------------------
# Test suite: Metrics Calculation
# ---------------------------------------------------------------------------

class TestMetricsCalculation(unittest.TestCase):
    """Verifies SessionMetrics calculation of PDR and Loss Rate."""

    def test_case_1_total_1_delivered_1(self):
        from metrics import SessionMetrics
        # Case 1: delivered_packets = 1, failed_packets = 0 -> total = 1
        m1 = SessionMetrics(msg_uuid="case1-client")
        m1.acks_received = 1
        m1.packets_lost = 0
        self.assertEqual(m1.pdr(), 100.0)
        self.assertEqual(m1.loss_rate(), 0.0)

        m2 = SessionMetrics(msg_uuid="case1-server")
        m2.packets_received = 1
        m2.packets_lost = 0
        self.assertEqual(m2.pdr(), 100.0)
        self.assertEqual(m2.loss_rate(), 0.0)

    def test_case_2_total_2_delivered_2(self):
        from metrics import SessionMetrics
        # Case 2: delivered_packets = 2, failed_packets = 0 -> total = 2
        m = SessionMetrics(msg_uuid="case2")
        m.acks_received = 2
        m.packets_lost = 0
        self.assertEqual(m.pdr(), 100.0)
        self.assertEqual(m.loss_rate(), 0.0)

    def test_case_3_total_10_delivered_8(self):
        from metrics import SessionMetrics
        # Case 3: delivered_packets = 8, failed_packets = 2 -> total = 10
        m = SessionMetrics(msg_uuid="case3")
        m.acks_received = 8
        m.packets_lost = 2
        self.assertEqual(m.pdr(), 80.0)
        self.assertEqual(m.loss_rate(), 20.0)

    def test_zero_total_packets_avoids_division_by_zero(self):
        from metrics import SessionMetrics
        m = SessionMetrics(msg_uuid="case-zero")
        m.acks_received = 0
        m.packets_lost = 0
        self.assertEqual(m.pdr(), 0.0)
        self.assertEqual(m.loss_rate(), 0.0)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    unittest.main(verbosity=2)
