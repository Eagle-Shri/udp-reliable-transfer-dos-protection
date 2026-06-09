"""
server.py
=========
UDP Server for the Reliable and Secure Data Transfer Protocol.

Architecture
------------
┌─────────────────────────────────────────────────────────────────┐
#  Main thread   - binds socket, runs receive loop
#  Worker pool   - per-datagram processing (ThreadPoolExecutor)
#  DoS Manager   - filters IPs before any packet parsing
#  Session store - ReceiveBuffer per active msg_uuid
#  Heartbeat     - periodic keep-alive detector
#  Status thread - prints real-time statistics to console
└─────────────────────────────────────────────────────────────────┘

Features
--------
* Checksum validation on every DATA packet
* ACK for every valid DATA packet
* NACK for corrupted packets (requests retransmission)
* Duplicate detection and silent ACK (idempotent)
* Out-of-order buffering with correct in-order reassembly
* Full DoS protection integration
* Real-time console status display
* Graceful shutdown via SIGINT / SIGTERM

Run
---
    python server.py
    python server.py --host 0.0.0.0 --port 9999
"""

import argparse
import os
import signal
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from protocol import (
    Packet, PacketType, PacketFactory, PacketParser,
    ReceiveBuffer, HEADER_SIZE,
)
from dos_protection import DoSProtectionManager
from metrics import get_metrics
from logger import (
    get_logger,
    log_packet_received, log_ack_sent, log_duplicate,
    log_out_of_order, log_reassembly, log_packet_loss,
)
from utils import get_config_section, wall_clock, format_bytes

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
_srv_cfg   = get_config_section("server")
_prot_cfg  = get_config_section("protocol")

DEFAULT_HOST   = _srv_cfg.get("host", "127.0.0.1")
DEFAULT_PORT   = _srv_cfg.get("port", 9999)
BUFFER_SIZE    = _srv_cfg.get("buffer_size", 4096)
MAX_WORKERS    = 8
HB_INTERVAL    = _prot_cfg.get("heartbeat_interval", 10)
STATUS_INTERVAL = 5   # seconds between real-time status prints

_log     = get_logger("server")
_metrics = get_metrics()


# ---------------------------------------------------------------------------
# Session store
# ---------------------------------------------------------------------------

class SessionStore:
    """
    Thread-safe registry of active receive sessions.

    Maps msg_uuid → ReceiveBuffer.
    """

    def __init__(self):
        self._lock     = threading.Lock()
        self._sessions: dict[str, ReceiveBuffer] = {}

    def get_or_create(self, msg_uuid: str, total_packets: int) -> ReceiveBuffer:
        with self._lock:
            if msg_uuid not in self._sessions:
                self._sessions[msg_uuid] = ReceiveBuffer(msg_uuid, total_packets)
                _metrics.start_session(msg_uuid, total_packets)
                _log.info(f"NEW_SESSION  | uuid={msg_uuid} total={total_packets}")
            return self._sessions[msg_uuid]

    def get(self, msg_uuid: str) -> Optional[ReceiveBuffer]:
        with self._lock:
            return self._sessions.get(msg_uuid)

    def remove(self, msg_uuid: str) -> None:
        with self._lock:
            self._sessions.pop(msg_uuid, None)

    def all_uuids(self) -> list:
        with self._lock:
            return list(self._sessions.keys())


# ---------------------------------------------------------------------------
# UDP Server
# ---------------------------------------------------------------------------

class UDPServer:
    """
    The main UDP server.

    Parameters
    ----------
    host : str
        Interface to bind to (e.g. "0.0.0.0" or "127.0.0.1").
    port : int
        UDP port number.
    """

    def __init__(self, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT):
        self.host   = host
        self.port   = port
        self._sock: Optional[socket.socket] = None
        self._running     = threading.Event()
        self._dos         = DoSProtectionManager()
        self._sessions    = SessionStore()
        self._executor    = ThreadPoolExecutor(max_workers=MAX_WORKERS,
                                               thread_name_prefix="worker")
        self._status_thread: Optional[threading.Thread] = None

        # Counters for real-time display
        self._pkt_count   = 0
        self._pkt_lock    = threading.Lock()

        # Reassembled message callback (override if needed)
        self.on_message_complete = self._default_message_handler

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Bind socket, start DoS manager, and begin receive loop."""
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.settimeout(1.0)   # Non-blocking receive with 1s timeout

        self._running.set()
        self._dos.start()

        # Register signal handlers for graceful shutdown
        signal.signal(signal.SIGINT,  self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

        # Start real-time status display thread
        self._status_thread = threading.Thread(
            target=self._status_loop,
            name="status",
            daemon=True,
        )
        self._status_thread.start()

        _log.info(f"Server started on {self.host}:{self.port}")
        self._print_banner()

        self._receive_loop()

    def stop(self) -> None:
        """Gracefully shut down the server."""
        _log.info("Server shutting down ...")
        self._running.clear()

        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass

        self._executor.shutdown(wait=False)
        self._dos.stop()

        _metrics.print_report()
        _metrics.save_report()
        self._dos.print_statistics()
        _log.info("Server stopped.")

    # ------------------------------------------------------------------
    # Receive loop
    # ------------------------------------------------------------------

    def _receive_loop(self) -> None:
        """Main receive loop – runs on the main thread."""
        while self._running.is_set():
            try:
                raw, addr = self._sock.recvfrom(BUFFER_SIZE)
            except socket.timeout:
                continue
            except OSError:
                break

            # Submit datagram processing to worker thread pool
            self._executor.submit(self._handle_datagram, raw, addr)

    # ------------------------------------------------------------------
    # Datagram handler (runs on a worker thread)
    # ------------------------------------------------------------------

    def _handle_datagram(self, raw: bytes, addr: tuple) -> None:
        """
        Process a single incoming datagram.

        Steps:
        1. DoS check
        2. Parse packet
        3. Checksum verification
        4. Dispatch by type
        """
        client_ip, client_port = addr
        client_str = f"{client_ip}:{client_port}"

        # ── Step 1: DoS check ──────────────────────────────────────────
        allowed, reason = self._dos.check(client_ip)
        if not allowed:
            _metrics.record_blocked()
            _log.debug(f"DROPPED      | {client_str} reason={reason}")
            return

        # ── Step 2: Parse ─────────────────────────────────────────────
        pkt = PacketParser.from_bytes(raw)
        if pkt is None:
            _log.warning(f"BAD_PACKET   | {client_str} invalid datagram (len={len(raw)})")
            return

        with self._pkt_lock:
            self._pkt_count += 1

        pkt_size = len(raw)
        log_packet_received(_log, pkt.seq_num, pkt.pkt_type.name, pkt_size, client_str)

        # ── Step 3: Dispatch ──────────────────────────────────────────
        if pkt.pkt_type == PacketType.SYN:
            self._handle_syn(pkt, addr)
        elif pkt.pkt_type == PacketType.DATA:
            self._handle_data(pkt, addr)
        elif pkt.pkt_type == PacketType.FIN:
            self._handle_fin(pkt, addr)
        elif pkt.pkt_type == PacketType.HEARTBEAT:
            self._handle_heartbeat(pkt, addr)
        elif pkt.pkt_type == PacketType.ACK:
            pass   # Server does not expect ACKs in this flow
        else:
            _log.debug(f"IGNORED      | type={pkt.pkt_type.name} from {client_str}")

    # ------------------------------------------------------------------
    # Packet type handlers
    # ------------------------------------------------------------------

    def _handle_syn(self, pkt: Packet, addr: tuple) -> None:
        """Respond to a SYN with SYN-ACK and create a session."""
        msg_uuid = pkt.msg_uuid
        total    = pkt.total_packets

        self._sessions.get_or_create(msg_uuid, total)

        # Send SYN-ACK
        syn_ack = PacketFactory.syn_ack_packet(msg_uuid)
        self._send(syn_ack.to_bytes(), addr)
        _log.info(f"SYN_ACK      | uuid={msg_uuid} -> {addr[0]}:{addr[1]}")

    def _handle_data(self, pkt: Packet, addr: tuple) -> None:
        """
        Process a DATA packet:
        1. Verify checksum
        2. Add fragment to session buffer
        3. Send ACK (or NACK on corruption)
        4. Reassemble if complete
        """
        msg_uuid = pkt.msg_uuid
        seq      = pkt.seq_num
        client_str = f"{addr[0]}:{addr[1]}"

        # ── Checksum verification ─────────────────────────────────────
        if not pkt.verify():
            _log.error(
                f"CHECKSUM_ERR | seq={seq} uuid={msg_uuid} from {client_str} - "
                f"expected={pkt.checksum:#010x}"
            )
            log_packet_loss(_log, seq, "checksum_failure")
            # Send NACK so client retransmits
            nack = PacketFactory.nack_packet(seq, msg_uuid)
            self._send(nack.to_bytes(), addr)
            return

        # ── Get / create session buffer ───────────────────────────────
        buf = self._sessions.get(msg_uuid)
        if buf is None:
            # Session was not opened with SYN – create it implicitly
            buf = self._sessions.get_or_create(msg_uuid, pkt.total_packets)

        # ── Add fragment ──────────────────────────────────────────────
        is_new = buf.add_fragment(seq, pkt.payload)

        if not is_new:
            # Duplicate packet
            log_duplicate(_log, seq, client_str)
            _metrics.record_duplicate(msg_uuid, seq)
            _log.debug(f"DUP_ACK      | seq={seq} uuid={msg_uuid} (duplicate, re-ACKing)")
        else:
            _metrics.record_received(msg_uuid, seq, len(pkt.payload))

            # Check for out-of-order
            recv_count = buf.received_count()
            if seq != recv_count - 1:   # Simple heuristic
                log_out_of_order(_log, seq, recv_count - 1)
                _metrics.record_out_of_order(msg_uuid, seq)

        # ── Send ACK ─────────────────────────────────────────────────
        ack = PacketFactory.ack_packet(seq, msg_uuid)
        self._send(ack.to_bytes(), addr)
        log_ack_sent(_log, seq, client_str)
        _metrics.record_ack_sent(msg_uuid)

        # ── Check for reassembly ──────────────────────────────────────
        if buf.is_complete():
            self._reassemble_and_deliver(msg_uuid, buf, addr)

    def _handle_fin(self, pkt: Packet, addr: tuple) -> None:
        """Handle session teardown FIN packet."""
        msg_uuid = pkt.msg_uuid
        _log.info(f"FIN_RECV     | uuid={msg_uuid} from {addr[0]}:{addr[1]}")

        # Send FIN-ACK
        fin_ack = PacketFactory.fin_ack_packet(msg_uuid)
        self._send(fin_ack.to_bytes(), addr)

        # End metrics session
        _metrics.end_session(msg_uuid)
        self._sessions.remove(msg_uuid)
        _log.info(f"SESSION_DONE | uuid={msg_uuid}")

    def _handle_heartbeat(self, pkt: Packet, addr: tuple) -> None:
        """Respond to HEARTBEAT probes."""
        hb_ack = PacketFactory.hb_ack_packet(pkt.msg_uuid)
        self._send(hb_ack.to_bytes(), addr)
        _log.debug(f"HB_ACK       | -> {addr[0]}:{addr[1]}")

    # ------------------------------------------------------------------
    # Reassembly and delivery
    # ------------------------------------------------------------------

    def _reassemble_and_deliver(self, msg_uuid: str, buf: ReceiveBuffer,
                                addr: tuple) -> None:
        """Reassemble the complete message and call the application handler."""
        data = buf.reassemble()
        if data is None:
            return

        total_bytes = len(data)
        log_reassembly(_log, msg_uuid, buf.total_packets, total_bytes)
        _log.info(
            f"MSG_READY    | uuid={msg_uuid} size={format_bytes(total_bytes)} "
            f"from {addr[0]}:{addr[1]}"
        )

        # Deliver to application layer
        self.on_message_complete(msg_uuid, data, addr)

    def _default_message_handler(self, msg_uuid: str, data: bytes,
                                 addr: tuple) -> None:
        """
        Default application-layer handler.

        Tries to decode the data as UTF-8 text; falls back to a hex preview.
        """
        try:
            text = data.decode("utf-8")
            _log.info(f"MSG_CONTENT  | uuid={msg_uuid} [{len(text)} chars]: {text[:120]}")
            print(f"\n[Server] Received message from {addr[0]}:{addr[1]}:")
            print(f"  UUID : {msg_uuid}")
            print(f"  Size : {format_bytes(len(data))}")
            print(f"  Data : {text[:200]}{'...' if len(text)>200 else ''}\n")
        except UnicodeDecodeError:
            hex_preview = data[:32].hex()
            _log.info(
                f"MSG_CONTENT  | uuid={msg_uuid} binary "
                f"[{len(data)}B] hex={hex_preview}..."
            )

    # ------------------------------------------------------------------
    # Sending
    # ------------------------------------------------------------------

    def _send(self, raw: bytes, addr: tuple) -> None:
        """Send raw bytes to *addr* via the UDP socket."""
        try:
            self._sock.sendto(raw, addr)
        except Exception as exc:
            _log.error(f"SEND_ERROR   | addr={addr} err={exc}")

    # ------------------------------------------------------------------
    # Status display
    # ------------------------------------------------------------------

    def _status_loop(self) -> None:
        """Periodically print a one-line status summary."""
        while self._running.is_set():
            time.sleep(STATUS_INTERVAL)
            if not self._running.is_set():
                break
            with self._pkt_lock:
                pkt_count = self._pkt_count

            dos_stats = self._dos.get_statistics()
            active    = len(self._sessions.all_uuids())

            print(
                f"[{wall_clock()}] STATUS | "
                f"pkts={pkt_count} active_sessions={active} "
                f"blocked_ips={len(dos_stats['blocked_ips'])} "
                f"total_blocked_reqs={dos_stats['total_blocked']}"
            )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _signal_handler(self, signum, frame) -> None:
        """Handle SIGINT / SIGTERM for graceful shutdown."""
        print("\n[Server] Shutdown signal received ...")
        self.stop()
        sys.exit(0)

    def _print_banner(self) -> None:
        print("\n" + "=" * 60)
        print("  UDP Reliable Transfer Protocol - SERVER")
        print("=" * 60)
        print(f"  Listening on   : {self.host}:{self.port}")
        print(f"  Buffer size    : {BUFFER_SIZE} bytes")
        print(f"  Worker threads : {MAX_WORKERS}")
        print(f"  DoS threshold  : {self._dos.request_threshold} req/{self._dos.monitoring_window}s")
        print(f"  Block duration : {self._dos.block_duration}s")
        print("=" * 60)
        print("  Press Ctrl+C to stop.\n")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="UDP Reliable Transfer Protocol – Server"
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help="Bind host")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Bind port")
    return parser.parse_args()


if __name__ == "__main__":
    args   = parse_args()
    server = UDPServer(host=args.host, port=args.port)
    server.start()
